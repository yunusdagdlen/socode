//! "Fill passwords saved in Chrome" (Settings → Browser): sign-in fields
//! also offer the logins Google Chrome saved, from all its profiles, read
//! where Chrome keeps them, never imported or written back.
//!
//! - Chrome's `Login Data` databases are read off the main thread, and read
//!   again when they change (checked at most every [`CHECK_EVERY`], when a
//!   sign-in field gets the focus). Site and user name are plain there, so
//!   listing a site's logins needs no Keychain.
//! - A password stays as Chrome encrypted it until the user fills it
//!   ([`open`]): after Touch ID (`browser_passwords.rs`), then Chrome's
//!   "Chrome Safe Storage" key from the Keychain, asked once per run (macOS
//!   asks the user once; "Always Allow" keeps it).
//! - Agents never fill these: `browser_fill_login` keeps to SOCode's own
//!   vault.
use super::*;
use socode_core::browser::import::{
    self as core_import, ImportError, KeychainError, SafeStorage, SafeStorageKey, SealedLogin,
    SourceBrowser, Unopened, live,
};

/// How often a focus may look whether Chrome's databases changed.
const CHECK_EVERY: Duration = Duration::from_secs(2);

/// Where Chrome's logins and key come from: Chrome itself, or a test's.
pub(crate) trait Source: Send + Sync {
    fn stamp(&self) -> live::Stamp;
    fn read(&self) -> Result<(Vec<SealedLogin>, live::Stamp), ImportError>;
    fn key(&self) -> Result<SafeStorageKey, KeychainError>;
}

/// The user's Chrome and login Keychain.
struct SystemChrome {
    home: Option<PathBuf>,
}

impl Source for SystemChrome {
    fn stamp(&self) -> live::Stamp {
        match &self.home {
            Some(home) => live::Stamp::of(&live::login_files(SourceBrowser::Chrome, home)),
            None => live::Stamp::default(),
        }
    }

    fn read(&self) -> Result<(Vec<SealedLogin>, live::Stamp), ImportError> {
        match &self.home {
            Some(home) => live::read_all(SourceBrowser::Chrome, home),
            None => Err(ImportError::Unsupported),
        }
    }

    fn key(&self) -> Result<SafeStorageKey, KeychainError> {
        let password = core_import::Keychain.password(SourceBrowser::Chrome)?;
        Ok(SafeStorageKey::derive(&password))
    }
}

struct ChromeLogins {
    source: Arc<dyn Source>,
    logins: Arc<Vec<SealedLogin>>,
    /// What the logins were read from; `None` before the first read.
    stamp: Option<live::Stamp>,
    checked: Option<Instant>,
    reading: bool,
    /// Chrome's key, once the Keychain gave it this run.
    key: Option<SafeStorageKey>,
    /// Who waits for the Keychain's answer under way.
    asking: Vec<async_channel::Sender<Result<SafeStorageKey, String>>>,
}

struct ChromeGlobal(Rc<RefCell<ChromeLogins>>);
impl Global for ChromeGlobal {}

fn global(cx: &mut App) -> Rc<RefCell<ChromeLogins>> {
    if !cx.has_global::<ChromeGlobal>() {
        let home = std::env::var_os("HOME")
            .filter(|_| cfg!(target_os = "macos") && !cfg!(test))
            .map(PathBuf::from);
        set_source(Arc::new(SystemChrome { home }), cx);
    }
    cx.global::<ChromeGlobal>().0.clone()
}

fn set_source(source: Arc<dyn Source>, cx: &mut App) {
    cx.set_global(ChromeGlobal(Rc::new(RefCell::new(ChromeLogins {
        source,
        logins: Arc::default(),
        stamp: None,
        checked: None,
        reading: false,
        key: None,
        asking: Vec::new(),
    }))));
}

/// Chrome's logins and key come from `source` (tests).
#[cfg(test)]
pub(crate) fn use_source_for_test(source: Arc<dyn Source>, cx: &mut App) {
    set_source(source, cx);
}

/// Whether sign-in fields offer Chrome's logins (Settings → Browser, "Fill
/// passwords saved in Chrome"; off by default).
pub(crate) fn enabled(cx: &App) -> bool {
    cx.try_global::<crate::settings::Preferences>()
        .is_some_and(|p| p.browser_fill_from_chrome)
}

/// Reads Chrome's logins now when the setting is on (Chromium started, or
/// the setting was just turned on).
pub(crate) fn warm(cx: &mut App) {
    if enabled(cx) {
        refresh(cx).detach();
    }
}

/// Reads Chrome's logins again if its databases changed since the last
/// read, at most every [`CHECK_EVERY`]. The task answers whether the
/// logins changed.
pub(crate) fn refresh(cx: &mut App) -> gpui::Task<bool> {
    let chrome = global(cx);
    let (source, known) = {
        let mut c = chrome.borrow_mut();
        let fresh = c.checked.is_some_and(|at| at.elapsed() < CHECK_EVERY);
        if c.reading || fresh {
            return gpui::Task::ready(false);
        }
        c.reading = true;
        c.checked = Some(Instant::now());
        (c.source.clone(), c.stamp.clone())
    };
    let read = cx.background_executor().spawn(async move {
        if known.as_ref() == Some(&source.stamp()) {
            return None;
        }
        Some(source.read())
    });
    cx.spawn(async move |cx| {
        let read = read.await;
        cx.update(|cx| {
            let mut c = chrome.borrow_mut();
            c.reading = false;
            match read {
                None => false,
                Some(Ok((logins, stamp))) => {
                    let changed = *c.logins != logins;
                    c.logins = Arc::new(logins);
                    c.stamp = Some(stamp);
                    drop(c);
                    if changed {
                        cx.refresh_windows();
                    }
                    changed
                }
                Some(Err(error)) => {
                    // Not installed is no news; the rest is worth a line.
                    if !matches!(error, ImportError::NotInstalled(_)) {
                        log::warn!("browser: Chrome's saved passwords: {error}");
                    }
                    let had = !c.logins.is_empty();
                    c.logins = Arc::default();
                    c.stamp = None;
                    had
                }
            }
        })
    })
}

/// Opens System Settings at Full Disk Access unless SOCode has it, so the
/// user can let it read Chrome's data. Only that access opens macOS's own
/// privacy database, which tells.
pub(crate) fn ask_full_disk_access(cx: &mut App) {
    let Some(home) = std::env::var_os("HOME").filter(|_| cfg!(target_os = "macos") && !cfg!(test))
    else {
        return;
    };
    let tcc = PathBuf::from(home).join("Library/Application Support/com.apple.TCC/TCC.db");
    if std::fs::File::open(tcc).is_err() {
        cx.open_url("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles");
    }
}

/// Chrome's logins for `origin` (`scheme://host[:port]`), by user name,
/// as last read; empty while the setting is off.
pub(crate) fn logins_for(origin: &str, cx: &mut App) -> Vec<SealedLogin> {
    if !enabled(cx) {
        return Vec::new();
    }
    let logins = global(cx).borrow().logins.clone();
    let mut found: Vec<SealedLogin> = (logins.iter())
        .filter(|login| login.origin == origin)
        .cloned()
        .collect();
    found.sort_by_key(|login| login.username.to_lowercase());
    found
}

/// `login`'s password, decrypted with Chrome's key: from the Keychain the
/// first time this run (macOS may ask the user), off the main thread.
pub(crate) fn open(login: &SealedLogin, cx: &mut App) -> gpui::Task<Result<String, String>> {
    let login = login.clone();
    let key = chrome_key(cx);
    let chrome = global(cx);
    cx.spawn(async move |_| {
        let key = key.await?;
        login.open(&key).map_err(|why| {
            if why == Unopened::Failed {
                // Chrome's key may have changed: ask again next time.
                chrome.borrow_mut().key = None;
            }
            unopened_text(why)
        })
    })
}

fn chrome_key(cx: &mut App) -> gpui::Task<Result<SafeStorageKey, String>> {
    let chrome = global(cx);
    let (answer, answered) = async_channel::bounded(1);
    let source = {
        let mut c = chrome.borrow_mut();
        if let Some(key) = &c.key {
            return gpui::Task::ready(Ok(key.clone()));
        }
        c.asking.push(answer);
        (c.asking.len() == 1).then(|| c.source.clone())
    };
    if let Some(source) = source {
        let read = cx.background_executor().spawn(async move { source.key() });
        let done = chrome.clone();
        cx.spawn(async move |_| {
            let key = read.await.map_err(keychain_text);
            let waiting = {
                let mut c = done.borrow_mut();
                if let Ok(key) = &key {
                    c.key = Some(key.clone());
                }
                std::mem::take(&mut c.asking)
            };
            for tx in waiting {
                let _ = tx.try_send(key.clone());
            }
        })
        .detach();
    }
    cx.spawn(async move |_| {
        (answered.recv().await).unwrap_or_else(|_| Err("Chrome's key was not read".into()))
    })
}

fn keychain_text(error: KeychainError) -> String {
    match error {
        KeychainError::Denied => "Keychain access to \"Chrome Safe Storage\" was denied; fill again and choose Always Allow".into(),
        KeychainError::NotFound => "the Keychain has no \"Chrome Safe Storage\" item, so Chrome's passwords cannot be decrypted".into(),
        KeychainError::Unsupported => "Chrome's passwords can only be filled on macOS".into(),
        KeychainError::Other(why) => format!("could not read Chrome's key from the Keychain ({why})"),
    }
}

fn unopened_text(why: Unopened) -> String {
    match why {
        Unopened::AppBound => {
            "Chrome sealed this password to itself, so only Chrome can fill it".into()
        }
        Unopened::Failed => "the password would not decrypt with Chrome's key".into(),
        Unopened::Empty => "Chrome's saved password is empty".into(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) const PASSWORD: &[u8] = b"chrome-safe-storage";

    /// A Chrome with fixed logins, and a Keychain that counts its prompts.
    #[derive(Default)]
    pub(crate) struct FakeChrome {
        pub logins: std::sync::Mutex<Vec<(String, String, String)>>,
        pub reads: AtomicUsize,
        pub prompts: AtomicUsize,
        pub deny: bool,
        /// A file whose size follows the logins' count: the stamp.
        file: Option<tempfile::NamedTempFile>,
    }

    impl FakeChrome {
        pub(crate) fn with(logins: &[(&str, &str, &str)]) -> Arc<Self> {
            let chrome = FakeChrome {
                file: Some(tempfile::NamedTempFile::new().unwrap()),
                ..Default::default()
            };
            *chrome.logins.lock().unwrap() = (logins.iter())
                .map(|(o, u, p)| ((*o).into(), (*u).into(), (*p).into()))
                .collect();
            Arc::new(chrome)
        }

        fn stamp_now(&self) -> live::Stamp {
            let Some(file) = &self.file else {
                return live::Stamp::default();
            };
            let n = self.logins.lock().unwrap().len() as u64;
            if file.as_file().metadata().unwrap().len() != n {
                file.as_file().set_len(n).unwrap();
            }
            live::Stamp::of(&[file.path().to_path_buf()])
        }
    }

    impl Source for FakeChrome {
        fn stamp(&self) -> live::Stamp {
            self.stamp_now()
        }

        fn read(&self) -> Result<(Vec<SealedLogin>, live::Stamp), ImportError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let key = SafeStorageKey::derive(PASSWORD);
            let logins = (self.logins.lock().unwrap().iter())
                .map(|(origin, user, password)| {
                    SealedLogin::new(
                        origin.clone(),
                        user.clone(),
                        key.encrypt_v10(password.as_bytes()),
                        0,
                    )
                })
                .collect();
            Ok((logins, self.stamp_now()))
        }

        fn key(&self) -> Result<SafeStorageKey, KeychainError> {
            self.prompts.fetch_add(1, Ordering::SeqCst);
            if self.deny {
                return Err(KeychainError::Denied);
            }
            Ok(SafeStorageKey::derive(PASSWORD))
        }
    }

    pub(crate) fn turn_on(cx: &mut App) {
        let mut prefs = cx
            .try_global::<crate::settings::Preferences>()
            .cloned()
            .unwrap_or_default();
        prefs.browser_fill_from_chrome = true;
        cx.set_global(prefs);
    }

    #[gpui::test]
    fn chromes_logins_list_by_site_and_open_with_one_keychain_read(cx: &mut gpui::TestAppContext) {
        let chrome = FakeChrome::with(&[
            ("https://example.com", "bob", "pw-bob"),
            ("https://example.com", "alice", "pw-alice"),
            ("https://other.example", "carol", "pw-carol"),
        ]);
        cx.update(|cx| {
            use_source_for_test(chrome.clone(), cx);
            assert!(!enabled(cx), "off by default");
            warm(cx);
        });
        cx.run_until_parked();
        assert_eq!(chrome.reads.load(Ordering::SeqCst), 0, "off reads nothing");
        cx.update(|cx| {
            turn_on(cx);
            warm(cx);
        });
        cx.run_until_parked();
        let logins = cx.update(|cx| logins_for("https://example.com", cx));
        let users: Vec<&str> = logins.iter().map(|l| l.username.as_str()).collect();
        assert_eq!(users, ["alice", "bob"]);
        assert_eq!(
            chrome.prompts.load(Ordering::SeqCst),
            0,
            "listing asks nothing"
        );

        let opened = Rc::new(RefCell::new(Vec::new()));
        cx.update(|cx| {
            for login in &logins {
                let task = open(login, cx);
                let opened = opened.clone();
                cx.spawn(async move |_| {
                    let password = task.await;
                    opened.borrow_mut().push(password);
                })
                .detach();
            }
        });
        cx.run_until_parked();
        assert_eq!(
            *opened.borrow(),
            [Ok("pw-alice".to_owned()), Ok("pw-bob".to_owned())]
        );
        assert_eq!(
            chrome.prompts.load(Ordering::SeqCst),
            1,
            "one Keychain read"
        );
    }

    #[gpui::test]
    fn chrome_is_read_again_only_when_its_logins_change(cx: &mut gpui::TestAppContext) {
        let chrome = FakeChrome::with(&[("https://example.com", "alice", "pw")]);
        cx.update(|cx| {
            use_source_for_test(chrome.clone(), cx);
            turn_on(cx);
            warm(cx);
        });
        cx.run_until_parked();
        assert_eq!(chrome.reads.load(Ordering::SeqCst), 1);
        // Within CHECK_EVERY, and then unchanged: no new read.
        cx.update(|cx| refresh(cx).detach());
        cx.run_until_parked();
        cx.update(|cx| global(cx).borrow_mut().checked = None);
        cx.update(|cx| refresh(cx).detach());
        cx.run_until_parked();
        assert_eq!(chrome.reads.load(Ordering::SeqCst), 1);

        chrome.logins.lock().unwrap().push((
            "https://example.com".into(),
            "bob".into(),
            "pw".into(),
        ));
        cx.update(|cx| global(cx).borrow_mut().checked = None);
        let changed = cx.update(refresh);
        cx.run_until_parked();
        assert_eq!(chrome.reads.load(Ordering::SeqCst), 2);
        assert!(cx.foreground_executor().block_on(changed));
        assert_eq!(
            cx.update(|cx| logins_for("https://example.com", cx)).len(),
            2
        );
    }

    #[gpui::test]
    fn a_denied_keychain_says_how_to_allow_it(cx: &mut gpui::TestAppContext) {
        let chrome = Arc::new(FakeChrome {
            deny: true,
            ..Default::default()
        });
        let login = SealedLogin::new("https://example.com".into(), "a".into(), Vec::new(), 0);
        let answer = cx.update(|cx| {
            use_source_for_test(chrome.clone(), cx);
            open(&login, cx)
        });
        cx.run_until_parked();
        let why = cx.foreground_executor().block_on(answer).unwrap_err();
        assert!(why.contains("Always Allow"), "{why}");
    }
}
