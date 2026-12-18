//! Settings → Browser → Passwords:
//! "Offer to save passwords", the saved logins of every browser profile
//! with a search, a form that adds one by hand, and the sites never saved
//! for. Each login names its browser user (a project's own profile and
//! other profiles get a label of their own); with two users or more a
//! select shows one user's logins only. Showing or copying a password asks
//! for Touch ID (or the account password) first, at most once in five
//! minutes; a copied one leaves the clipboard after two.
use crate::{
    browser::passwords::{self as vaults, VaultState},
    input::{self, Input},
    modes::{BrowseTint, BrowseUser},
    settings::{
        SettingsView,
        widgets::{icon_action, note, primary_button, red, secondary_button},
    },
    theme::*,
};
use gpui::{
    AnyElement, ClipboardItem, Context, Entity, Focusable, SharedString, Window, div, prelude::*,
    px,
};
use socode_browser::profiles::UserProfileId;
use socode_core::browser::passwords::{origin_of, vault::DEFAULT_PROFILE};
use std::{collections::HashMap, time::Duration};

#[cfg(test)]
#[path = "passwords_tests.rs"]
mod tests;

/// A copied password leaves the clipboard after this long.
const CLIPBOARD_FOR: Duration = Duration::from_secs(120);

/// A login: its profile's vault and its id there.
type LoginKey = (String, i64);

struct Editing {
    key: LoginKey,
    username: Entity<Input>,
    password: Entity<Input>,
}

/// The login being added by hand ("Add Password…").
struct NewLogin {
    site: Entity<Input>,
    username: Entity<Input>,
    password: Entity<Input>,
    /// The password shows as typed.
    shown: bool,
    /// The vault it goes into: a browser user's.
    store: String,
    error: Option<String>,
    /// Waiting for the vaults to unlock.
    busy: bool,
}

/// Whose logins the list shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::settings) enum LoginFilter {
    #[default]
    All,
    /// One vault's: a browser user's.
    Store(String),
    /// The vaults of no browser user (projects' own profiles, and others).
    Other,
}

impl LoginFilter {
    fn value(&self) -> String {
        match self {
            LoginFilter::All => "all".into(),
            LoginFilter::Other => "other".into(),
            LoginFilter::Store(store) => format!("store:{store}"),
        }
    }

    fn from_value(value: &str) -> LoginFilter {
        match value {
            "other" => LoginFilter::Other,
            _ => match value.strip_prefix("store:") {
                Some(store) => LoginFilter::Store(store.to_owned()),
                None => LoginFilter::All,
            },
        }
    }

    /// The filter as it applies with these users: none with fewer than two
    /// users, nor for a user that is gone.
    pub(in crate::settings) fn effective(&self, users: &[BrowseUser]) -> LoginFilter {
        if users.len() < 2 {
            return LoginFilter::All;
        }
        match self {
            LoginFilter::Store(store) if !users.iter().any(|u| user_store(u) == *store) => {
                LoginFilter::All
            }
            filter => filter.clone(),
        }
    }

    /// Whether the logins of vault `store` show.
    pub(in crate::settings) fn shows(&self, store: &str, users: &[BrowseUser]) -> bool {
        match self {
            LoginFilter::All => true,
            LoginFilter::Store(chosen) => chosen == store,
            LoginFilter::Other => !users.iter().any(|u| user_store(u) == store),
        }
    }
}

#[derive(Default)]
pub(in crate::settings) struct PasswordsState {
    search: Option<Entity<Input>>,
    /// Passwords shown after Touch ID, until the page closes.
    revealed: HashMap<LoginKey, String>,
    editing: Option<Editing>,
    adding: Option<NewLogin>,
    pub(in crate::settings) filter: LoginFilter,
    copied: Option<LoginKey>,
    error: Option<String>,
}

/// The vault a browser user's pages save to: its profile's store name
/// (`browser::passwords::store_name` of `modes::user_engine_profile`).
pub(in crate::settings) fn user_store(user: &BrowseUser) -> String {
    profile_store(user.profile)
}

fn profile_store(profile: UserProfileId) -> String {
    profile
        .storage_key()
        .unwrap_or_else(|| DEFAULT_PROFILE.to_owned())
}

/// What a vault is called in the list: its browser user's name and colour,
/// or a label for a profile no user has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::settings) struct ProfileLabel {
    pub name: String,
    pub tint: Option<BrowseTint>,
}

/// The label of vault `store`. `projects` pairs the open projects' vaults
/// with their names.
pub(in crate::settings) fn profile_label(
    store: &str,
    users: &[BrowseUser],
    projects: &[(String, String)],
) -> ProfileLabel {
    let named = |name: String| ProfileLabel { name, tint: None };
    if let Some(user) = users.iter().find(|u| user_store(u) == store) {
        return ProfileLabel {
            name: user.name.clone(),
            tint: Some(user.tint),
        };
    }
    if let Some((_, project)) = projects.iter().find(|(s, _)| s == store) {
        return named(format!("{project} (project)"));
    }
    if store == DEFAULT_PROFILE {
        return named("Default profile".into());
    }
    if store.starts_with("user-profile-") {
        return named("Removed user".into());
    }
    if store.starts_with("plugin-") {
        return named("Plugin pages".into());
    }
    // A project's own profile: its folder's name and a 16-digit hash
    // (`socode_cef::profile_id`).
    if let Some((name, hash)) = store.rsplit_once('-')
        && hash.len() == 16
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return named(if name.is_empty() || name == "project" {
            "A project".into()
        } else {
            format!("{name} (project)")
        });
    }
    named(format!("{store} profile"))
}

/// The vaults of the open projects' own profiles, with the projects' names.
fn project_stores(projects: &[(String, String)]) -> Vec<(String, String)> {
    (projects.iter())
        .filter_map(|(path, label)| {
            let profile = crate::browser::Profile::for_project(&socode_core::files::path_key(path));
            Some((vaults::store_name(&profile)?, label.clone()))
        })
        .collect()
}

/// The origin a hand-added login is saved for: the site as typed, `https`
/// when it names no scheme. An error says what to fix.
pub(crate) fn new_login_origin(site: &str, password: &str) -> Result<String, &'static str> {
    let site = site.trim();
    if site.is_empty() {
        return Err("Enter the site's address.");
    }
    let url = if site.contains("://") {
        site.to_owned()
    } else {
        format!("https://{site}")
    };
    // A user name in the address ("me@example.com", "mailto:me@...") is a
    // mistake, not a site.
    let credentials = url::Url::parse(&url)
        .is_ok_and(|parsed| !parsed.username().is_empty() || parsed.password().is_some());
    let origin = origin_of(&url).filter(|_| !credentials).ok_or(
        "Enter a web address that starts with http:// or https://, such as https://example.com.",
    )?;
    if password.is_empty() {
        return Err("Enter the password.");
    }
    Ok(origin)
}

/// A user's colour as a dot.
fn dot(tint: BrowseTint) -> AnyElement {
    div()
        .size(px(8.))
        .flex_shrink_0()
        .rounded_full()
        .bg(tint.swatch())
        .into_any_element()
}

/// A login's profile beside its site: the user's dot and name.
fn profile_chip(label: &ProfileLabel) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap(px(5.))
        .text_size(px(11.))
        .font_weight(gpui::FontWeight::NORMAL)
        .text_color(content(0.5))
        .when_some(label.tint, |d, tint| d.child(dot(tint)))
        .child(label.name.clone())
        .into_any_element()
}

/// A field in a rounded box, as the edit row draws one.
fn boxed(input: Entity<Input>, selector: &'static str) -> gpui::Div {
    div()
        .debug_selector(move || selector.into())
        .h(px(32.))
        .flex_1()
        .min_w_0()
        .rounded_lg()
        .border_1()
        .border_color(content(0.15))
        .bg(content(0.03))
        .px_3()
        .flex()
        .items_center()
        .gap_2()
        .child(div().flex_1().min_w_0().child(input))
}

impl SettingsView {
    fn password_search(&mut self, cx: &mut Context<Self>) -> Entity<Input> {
        if let Some(search) = &self.passwords.search {
            return search.clone();
        }
        let search = cx.new(|cx| {
            let mut field = Input::field(
                "Search passwords",
                "Search sites and user names",
                content(0.35),
                cx,
            );
            field.set_font_size(13.);
            field
        });
        self._subscriptions
            .push(cx.subscribe(&search, |_, _, _: &input::Changed, cx| cx.notify()));
        self.passwords.search = Some(search.clone());
        search
    }

    /// Brings the saved passwords into view (a page's key icon →
    /// "Manage passwords").
    pub(crate) fn open_browser_passwords(&mut self, cx: &mut Context<Self>) {
        self.go(
            crate::settings::model::SearchResult {
                section: crate::settings::Section::Browser,
                setting: Some("browser-saved-passwords"),
                label: "Saved passwords",
            },
            cx,
        );
    }

    /// Brings the saved passwords of browser user `profile` into view (the
    /// sidebar user card's "Passwords…").
    pub(crate) fn open_browser_passwords_of(
        &mut self,
        profile: UserProfileId,
        cx: &mut Context<Self>,
    ) {
        self.passwords.filter = LoginFilter::Store(profile_store(profile));
        self.open_browser_passwords(cx);
    }

    /// The vault the list is filtered to, if one.
    #[cfg(test)]
    pub(crate) fn password_filter_for_test(&self) -> Option<String> {
        match &self.passwords.filter {
            LoginFilter::Store(store) => Some(store.clone()),
            _ => None,
        }
    }

    /// Escape: closes the form being filled (adding or editing a login).
    pub(in crate::settings) fn dismiss_password_form(&mut self, cx: &mut Context<Self>) -> bool {
        if self.passwords.adding.take().is_some() || self.passwords.editing.take().is_some() {
            cx.notify();
            return true;
        }
        false
    }

    pub(in crate::settings) fn password_groups(
        &mut self,
        first: bool,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let offer = self.prefs.browser_offer_passwords;
        let fill_touch_id = self.prefs.browser_fill_touch_id;
        let from_chrome = self.prefs.browser_fill_from_chrome;
        let settings = vec![self.row(
            Some("browser-offer-passwords"),
            true,
            "Offer to save passwords",
            Some("After you sign in on a site, the browser offers to save the password, and suggests saved logins on sign-in forms. Agents can fill a saved login but never see it. Off, the browser neither saves nor fills passwords.".into()),
            vec![self.toggle(
                "browser-offer-passwords",
                "Offer to save passwords",
                offer,
                false,
                cx,
                |this, on, cx| this.update(cx, |p| p.browser_offer_passwords = on),
            )],
        ), self.row(
            Some("browser-fill-touch-id"),
            false,
            "Use Touch ID when filling passwords",
            Some("Filling a saved password into a page, yours or an agent's, asks for Touch ID or your Mac's password first, every time.".into()),
            vec![self.toggle(
                "browser-fill-touch-id",
                "Use Touch ID when filling passwords",
                fill_touch_id,
                !offer,
                cx,
                |this, on, cx| this.update(cx, |p| p.browser_fill_touch_id = on),
            )],
        ), self.row(
            Some("browser-fill-from-chrome"),
            false,
            "Fill passwords saved in Chrome",
            Some("Sign-in fields also offer the logins Google Chrome saved, from all its profiles, read from Chrome as they are now; nothing is imported, and nothing is written to Chrome. Turning it on asks for Full Disk Access in System Settings, unless SOCode has it. The first fill asks the Keychain once for \"Chrome Safe Storage\": choose Always Allow. Agents cannot fill these.".into()),
            vec![self.toggle(
                "browser-fill-from-chrome",
                "Fill passwords saved in Chrome",
                from_chrome,
                !offer,
                cx,
                |this, on, cx| {
                    this.update(cx, |p| p.browser_fill_from_chrome = on);
                    // Chrome's logins are ready by the next sign-in field.
                    if on {
                        crate::browser::chrome_passwords::ask_full_disk_access(cx);
                        crate::browser::chrome_passwords::refresh(cx).detach();
                    }
                },
            )],
        )];
        let mut page = vec![self.group(None, first, "Passwords", None, None, settings)];
        page.extend(self.saved_password_groups(cx));
        page
    }

    /// The saved passwords group's "Add Password…".
    fn add_password_button(&self, cx: &mut Context<Self>) -> AnyElement {
        let adding = self.passwords.adding.is_some();
        secondary_button("browser-password-add", "Add Password…", false, adding)
            .debug_selector(|| "browser-password-add".into())
            .child(icon("plus", 12.))
            .child("Add Password…")
            .when(!adding, |d| {
                d.on_click(cx.listener(|this, _, window, cx| this.open_password_form(window, cx)))
            })
            .into_any_element()
    }

    fn saved_password_groups(&mut self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let state = vaults::state(cx);
        let saved_any = vaults::saved_any(cx);
        let locked = |text: String, button: Option<&'static str>, danger: bool| {
            let mut row = div()
                .px_4()
                .py(px(14.))
                .flex()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.))
                        .line_height(px(17.))
                        .text_color(if danger { red(1.) } else { content(0.55) })
                        .child(text),
                );
            if let Some(label) = button {
                row = row.child(
                    secondary_button("browser-passwords-unlock", label, false, false)
                        .child(label)
                        .on_click(cx.listener(|_, _, _, cx| {
                            let unlocking = vaults::unlock(cx);
                            cx.spawn(async move |this, cx| {
                                unlocking.await;
                                let _ = this.update(cx, |_, cx| cx.notify());
                            })
                            .detach();
                            cx.notify();
                        })),
                );
            }
            row.into_any_element()
        };
        let body = match &state {
            VaultState::Open => None,
            VaultState::Unlocking => Some(locked(
                "Unlocking your saved passwords… macOS may ask you to allow SOCode to use its Keychain item.".into(),
                None,
                false,
            )),
            VaultState::Unavailable(why) => Some(locked(why.clone(), Some("Try again"), true)),
            VaultState::Locked if saved_any => Some(locked(
                "Your saved passwords are locked until SOCode reads their key from the Keychain.".into(),
                Some("Unlock"),
                false,
            )),
            VaultState::Locked => Some(note(
                "No passwords saved yet. Sign in on a site in a browser tab and choose Save, or choose Add Password.",
            )),
        };
        let add = self.add_password_button(cx);
        if let Some(body) = body {
            let mut rows: Vec<AnyElement> = self.new_login_form(cx).into_iter().collect();
            rows.push(body);
            return vec![self.group(
                Some("browser-saved-passwords"),
                false,
                "Saved passwords",
                None,
                Some(add),
                rows,
            )];
        }
        let Some(open) = vaults::vaults(cx) else {
            return Vec::new();
        };
        let users = self.ctx.browser_users.clone();
        let projects = project_stores(&self.ctx.projects);
        let filter = self.passwords.filter.effective(&users);
        let search = self.password_search(cx);
        let query = search.read(cx).content.to_lowercase();
        let (profiles, logins, never) = {
            let mut open = open.borrow_mut();
            let profiles = open.profiles();
            let mut logins = Vec::new();
            let mut never = Vec::new();
            for profile in &profiles {
                let Ok(vault) = open.vault(profile) else {
                    continue;
                };
                for login in vault.logins(None).unwrap_or_default() {
                    logins.push((profile.clone(), login));
                }
                for origin in vault.never_list().unwrap_or_default() {
                    never.push((profile.clone(), origin));
                }
            }
            (profiles, logins, never)
        };
        // Name each login's profile while more than one could be shown.
        let several = filter == LoginFilter::Other
            || (filter == LoginFilter::All && (profiles.len() > 1 || users.len() > 1));
        let labels: HashMap<String, ProfileLabel> = (profiles.iter())
            .map(|store| (store.clone(), profile_label(store, &users, &projects)))
            .collect();
        let label_of = |store: &str| {
            (labels.get(store).cloned()).unwrap_or_else(|| profile_label(store, &users, &projects))
        };
        let logins: Vec<_> = (logins.into_iter())
            .filter(|(store, _)| filter.shows(store, &users))
            .collect();
        let never: Vec<_> = (never.into_iter())
            .filter(|(store, _)| filter.shows(store, &users))
            .collect();
        let total = logins.len();
        let shown: Vec<_> = logins
            .into_iter()
            .filter(|(_, l)| {
                query.trim().is_empty()
                    || query.split_whitespace().all(|word| {
                        l.origin.to_lowercase().contains(word)
                            || l.username.to_lowercase().contains(word)
                    })
            })
            .collect();
        let filter_select = (users.len() > 1).then(|| self.login_filter_select(&users, cx));
        let mut rows: Vec<AnyElement> = self.new_login_form(cx).into_iter().collect();
        rows.push(
            div()
                .px_4()
                .py_2()
                .flex()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h(px(32.))
                        .rounded_lg()
                        .border_1()
                        .border_color(content(0.15))
                        .bg(content(0.03))
                        .px_3()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(icon("search", 13.))
                        .child(div().flex_1().min_w_0().child(search.clone())),
                )
                .children(filter_select)
                .into_any_element(),
        );
        if let Some(error) = &self.passwords.error {
            rows.push(
                div()
                    .px_4()
                    .text_size(px(12.))
                    .text_color(red(1.))
                    .child(error.clone())
                    .into_any_element(),
            );
        }
        if shown.is_empty() {
            let none = match &filter {
                LoginFilter::Store(store) if total == 0 => {
                    format!("No passwords saved for {} yet.", label_of(store).name)
                }
                _ if total == 0 => {
                    "No passwords saved yet. Sign in on a site in a browser tab and choose Save, or choose Add Password.".into()
                }
                _ => "No saved password matches.".to_owned(),
            };
            rows.push(note(none));
        }
        for (ix, (profile, login)) in shown.iter().enumerate() {
            let label = several.then(|| label_of(profile));
            rows.push(self.login_row(ix, profile, login, label, cx));
        }
        let description = format!(
            "{total} saved login{}. Showing or copying a password asks for Touch ID or your Mac's password first.",
            if total == 1 { "" } else { "s" }
        );
        let mut groups = vec![self.group(
            Some("browser-saved-passwords"),
            false,
            "Saved passwords",
            Some(description.into()),
            Some(add),
            rows,
        )];
        let never_rows: Vec<AnyElement> = if never.is_empty() {
            vec![note(
                "When you choose \"Never for this site\", the site shows here.",
            )]
        } else {
            never
                .iter()
                .enumerate()
                .map(|(ix, (profile, origin))| {
                    let label = several.then(|| label_of(profile));
                    let (profile, origin) = (profile.clone(), origin.clone());
                    let id =
                        gpui::ElementId::NamedInteger("browser-never-remove".into(), ix as u64);
                    let site = div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(socode_core::browser::sites::host_of(&origin))
                        .when_some(label.as_ref(), |d, label| d.child(profile_chip(label)));
                    self.row(
                        None,
                        ix == 0,
                        site,
                        None,
                        vec![
                            crate::modal::ghost_button(id, "Remove")
                                .cursor_pointer()
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    let _ = vaults::with_vault(&profile, cx, |v| {
                                        v.allow_saving(&origin)
                                    });
                                    vaults::changed(cx);
                                }))
                                .into_any_element(),
                        ],
                    )
                })
                .collect()
        };
        groups.push(self.group(
            Some("browser-never-saved"),
            false,
            "Never saved",
            Some("Sites the browser does not offer to save passwords for.".into()),
            None,
            never_rows,
        ));
        groups
    }

    /// "All users" or one user's logins (and the profiles of no user's,
    /// when there are any).
    fn login_filter_select(&mut self, users: &[BrowseUser], cx: &mut Context<Self>) -> AnyElement {
        let mut options: Vec<(String, SharedString, Option<AnyElement>)> =
            vec![(LoginFilter::All.value(), "All users".into(), None)];
        options.extend(users.iter().map(|user| {
            (
                LoginFilter::Store(user_store(user)).value(),
                SharedString::from(user.name.clone()),
                Some(dot(user.tint)),
            )
        }));
        let others = (vaults::vaults(cx))
            .map(|open| open.borrow().profiles())
            .unwrap_or_default()
            .into_iter()
            .any(|store| !users.iter().any(|u| user_store(u) == store));
        if others {
            options.push((LoginFilter::Other.value(), "Other profiles".into(), None));
        }
        let value = self.passwords.filter.effective(users).value();
        div()
            .debug_selector(|| "browser-passwords-filter".into())
            .flex_shrink_0()
            .child(self.select(
                "browser-passwords-user",
                "Show the passwords of",
                &value,
                options,
                Some(160.),
                cx,
                |this, value, cx| {
                    this.passwords.filter = LoginFilter::from_value(&value);
                    cx.notify();
                },
            ))
            .into_any_element()
    }

    fn login_row(
        &mut self,
        ix: usize,
        profile: &str,
        login: &socode_core::browser::passwords::Login,
        profile_label: Option<ProfileLabel>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let key: LoginKey = (profile.to_owned(), login.id);
        if self
            .passwords
            .editing
            .as_ref()
            .is_some_and(|e| e.key == key)
        {
            return self.edit_row(ix, login, cx);
        }
        let revealed = self.passwords.revealed.get(&key).cloned();
        let site = socode_core::browser::sites::host_of(&login.origin);
        let description = if login.username.is_empty() {
            "(no user name)".to_owned()
        } else {
            login.username.clone()
        };
        let copied = self.passwords.copied.as_ref() == Some(&key);
        let id = |name: &'static str| gpui::ElementId::NamedInteger(name.into(), ix as u64);
        let (k1, k2, k3, k4) = (key.clone(), key.clone(), key.clone(), key.clone());
        let selector = format!("browser-password-login-{profile}-{site}");
        let label = div()
            .debug_selector(move || selector)
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(site)
                    .when_some(profile_label.as_ref(), |d, label| {
                        d.child(profile_chip(label))
                    }),
            )
            .when_some(revealed.clone(), |d, password| {
                d.child(
                    div()
                        .mt_1()
                        .font_family("Menlo")
                        .text_size(px(12.))
                        .text_color(content(0.85))
                        .child(password),
                )
            });
        let reveal_label = if revealed.is_some() {
            "Hide password"
        } else {
            "Show password"
        };
        let copy_label = if copied { "Copied" } else { "Copy password" };
        self.row(
            None,
            ix == 0,
            label,
            Some(description.into()),
            vec![
                icon_action(
                    id("browser-password-reveal"),
                    reveal_label,
                    "eye",
                    26.,
                    14.,
                    if revealed.is_some() { 0.9 } else { 0.55 },
                    false,
                )
                .tooltip(tip(reveal_label))
                .debug_selector(move || format!("browser-password-reveal-{ix}"))
                .on_click(cx.listener(move |this, _, _, cx| {
                    if this.passwords.revealed.remove(&k1).is_some() {
                        cx.notify();
                        return;
                    }
                    let key = k1.clone();
                    this.with_password(
                        key.clone(),
                        "show a saved password",
                        cx,
                        move |this, password, cx| {
                            this.passwords.revealed.insert(key, password);
                            cx.notify();
                        },
                    );
                }))
                .into_any_element(),
                icon_action(
                    id("browser-password-copy"),
                    copy_label,
                    if copied { "check" } else { "response-copy" },
                    26.,
                    14.,
                    0.55,
                    false,
                )
                .tooltip(tip(copy_label))
                .debug_selector(move || format!("browser-password-copy-{ix}"))
                .on_click(cx.listener(move |this, _, _, cx| {
                    let key = k2.clone();
                    this.with_password(
                        key.clone(),
                        "copy a saved password",
                        cx,
                        move |this, password, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(password.clone()));
                            this.passwords.copied = Some(key);
                            cx.spawn(async move |this, cx| {
                                cx.background_executor().timer(CLIPBOARD_FOR).await;
                                let _ = this.update(cx, |this, cx| {
                                    let still = cx
                                        .read_from_clipboard()
                                        .and_then(|c| c.text())
                                        .is_some_and(|t| t == password);
                                    if still {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            String::new(),
                                        ));
                                    }
                                    this.passwords.copied = None;
                                    cx.notify();
                                });
                            })
                            .detach();
                            cx.notify();
                        },
                    );
                }))
                .into_any_element(),
                icon_action(
                    id("browser-password-edit"),
                    "Edit",
                    "pencil-edit-02",
                    26.,
                    14.,
                    0.55,
                    false,
                )
                .tooltip(tip("Edit"))
                .debug_selector(move || format!("browser-password-edit-{ix}"))
                .on_click(cx.listener(move |this, _, window, cx| {
                    let key = k3.clone();
                    let window = window.window_handle();
                    this.with_password(
                        key.clone(),
                        "edit a saved password",
                        cx,
                        move |this, password, cx| {
                            this.start_editing(key, password, window, cx);
                        },
                    );
                }))
                .into_any_element(),
                icon_action(
                    id("browser-password-delete"),
                    "Delete",
                    "delete-02",
                    26.,
                    14.,
                    0.55,
                    false,
                )
                .tooltip(tip("Delete"))
                .debug_selector(move || format!("browser-password-delete-{ix}"))
                .on_click(cx.listener(move |this, _, _, cx| {
                    let (profile, id) = k4.clone();
                    if let Some(Err(error)) = vaults::with_vault(&profile, cx, |v| v.delete(id)) {
                        this.passwords.error = Some(error);
                    }
                    this.passwords.revealed.remove(&k4);
                    vaults::changed(cx);
                }))
                .into_any_element(),
            ],
        )
    }

    /// Runs `then` with login `key`'s password once the user proved it is
    /// them.
    fn with_password(
        &mut self,
        key: LoginKey,
        reason: &str,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, String, &mut Context<Self>) + 'static,
    ) {
        let check = vaults::authenticate(reason, cx);
        cx.spawn(async move |this, cx| {
            if !check.await {
                return;
            }
            let _ = this.update(cx, |this, cx| {
                match vaults::with_vault(&key.0, cx, |v| v.password(key.1)) {
                    Some(Ok(password)) => {
                        this.passwords.error = None;
                        then(this, password, cx);
                    }
                    Some(Err(error)) => {
                        this.passwords.error = Some(error);
                        cx.notify();
                    }
                    None => {}
                }
            });
        })
        .detach();
    }

    /// A field of the login forms; Enter in it runs `submit`.
    fn password_field(
        &mut self,
        name: &'static str,
        placeholder: &'static str,
        text: String,
        secret: bool,
        cx: &mut Context<Self>,
        submit: fn(&mut Self, &mut Context<Self>),
    ) -> Entity<Input> {
        let input = cx.new(|cx| {
            let mut input = Input::field(name, placeholder, content(0.35), cx);
            input.set_font_size(13.);
            input.set_secret(secret);
            input.set_text(text, cx);
            input
        });
        self._subscriptions
            .push(cx.subscribe(&input, |_, _, _: &input::Changed, cx| cx.notify()));
        self._subscriptions.push(
            cx.subscribe(&input, move |this, _, _: &input::Submitted, cx| {
                submit(this, cx)
            }),
        );
        input
    }

    fn start_editing(
        &mut self,
        key: LoginKey,
        password: String,
        window: gpui::AnyWindowHandle,
        cx: &mut Context<Self>,
    ) {
        let username = vaults::with_vault(&key.0, cx, |v| v.get(key.1))
            .and_then(Result::ok)
            .flatten()
            .map(|l| l.username)
            .unwrap_or_default();
        let save: fn(&mut Self, &mut Context<Self>) = Self::save_edit;
        let username = self.password_field("User name", "User name", username, false, cx, save);
        let password = self.password_field("Password", "Password", password, false, cx, save);
        let focus = username.focus_handle(cx);
        let _ = window.update(cx, |_, window, cx| window.focus(&focus, cx));
        self.passwords.adding = None;
        self.passwords.editing = Some(Editing {
            key,
            username,
            password,
        });
        cx.notify();
    }

    fn edit_row(
        &mut self,
        ix: usize,
        login: &socode_core::browser::passwords::Login,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(editing) = &self.passwords.editing else {
            return div().into_any_element();
        };
        let (username, password) = (editing.username.clone(), editing.password.clone());
        div()
            .id(("browser-password-editing", ix))
            .px_4()
            .py_3()
            .flex()
            .flex_col()
            .gap_2()
            .when(ix > 0, |d| d.border_t_1().border_color(content(0.08)))
            .child(
                div()
                    .text_size(px(13.))
                    .child(socode_core::browser::sites::host_of(&login.origin)),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(boxed(username, "browser-password-edit-username"))
                    .child(boxed(password, "browser-password-edit-password")),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        secondary_button("browser-password-edit-cancel", "Cancel", false, false)
                            .child("Cancel")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.passwords.editing = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        primary_button("browser-password-edit-save", "Save", false)
                            .child("Save")
                            .on_click(cx.listener(|this, _, _, cx| this.save_edit(cx))),
                    ),
            )
            .into_any_element()
    }

    fn save_edit(&mut self, cx: &mut Context<Self>) {
        let Some(editing) = self.passwords.editing.take() else {
            return;
        };
        let username = editing.username.read(cx).content.trim().to_owned();
        let password = editing.password.read(cx).content.to_string();
        let now = socode_core::time::now_ms() as i64;
        let (profile, id) = editing.key.clone();
        match vaults::with_vault(&profile, cx, |v| v.edit(id, &username, &password, now)) {
            Some(Err(error)) => {
                self.passwords.error = Some(error);
                self.passwords.editing = Some(editing);
            }
            _ => {
                self.passwords.error = None;
                self.passwords.revealed.remove(&editing.key);
            }
        }
        vaults::changed(cx);
        cx.notify();
    }

    // ---- Adding a login by hand ----

    /// The vault a new login goes into unless another user is chosen: the
    /// user the list shows, else the user on screen in Browser mode.
    fn new_login_store(&self) -> String {
        let users = &self.ctx.browser_users;
        if let LoginFilter::Store(store) = self.passwords.filter.effective(users) {
            return store;
        }
        (users.get(self.ctx.browser_active_user))
            .or(users.first())
            .map_or_else(|| DEFAULT_PROFILE.to_owned(), user_store)
    }

    /// "Add Password…": the form at the top of the saved passwords, its
    /// site field focused.
    pub(in crate::settings) fn open_password_form(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.passwords.adding.is_none() {
            let save: fn(&mut Self, &mut Context<Self>) = Self::save_new_login;
            let site = self.password_field(
                "Site",
                "Site, such as example.com",
                String::new(),
                false,
                cx,
                save,
            );
            let username =
                self.password_field("User name", "User name", String::new(), false, cx, save);
            let password =
                self.password_field("Password", "Password", String::new(), true, cx, save);
            self.passwords.editing = None;
            self.passwords.adding = Some(NewLogin {
                site,
                username,
                password,
                shown: false,
                store: self.new_login_store(),
                error: None,
                busy: false,
            });
        }
        if let Some(form) = &self.passwords.adding {
            window.focus(&form.site.focus_handle(cx), cx);
        }
        cx.notify();
    }

    fn new_login_form(&mut self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let form = self.passwords.adding.as_ref()?;
        let (site, username, password) = (
            form.site.clone(),
            form.username.clone(),
            form.password.clone(),
        );
        let (shown, busy, error, store) = (
            form.shown,
            form.busy,
            form.error.clone(),
            form.store.clone(),
        );
        let users = self.ctx.browser_users.clone();
        let toggle_label = if shown {
            "Hide password"
        } else {
            "Show password"
        };
        let toggle = icon_action(
            "browser-password-new-toggle",
            toggle_label,
            "eye",
            22.,
            13.,
            if shown { 0.9 } else { 0.5 },
            false,
        )
        .debug_selector(|| "browser-password-new-toggle".into())
        .tooltip(tip(toggle_label))
        .on_click(cx.listener(|this, _, _, cx| {
            if let Some(form) = &mut this.passwords.adding {
                form.shown = !form.shown;
                let secret = !form.shown;
                form.password.update(cx, |input, cx| {
                    input.set_secret(secret);
                    cx.notify();
                });
            }
            cx.notify();
        }));
        let user = (users.len() > 1).then(|| {
            let options = (users.iter())
                .map(|user| {
                    (
                        user_store(user),
                        SharedString::from(user.name.clone()),
                        Some(dot(user.tint)),
                    )
                })
                .collect();
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_size(px(12.))
                .text_color(content(0.55))
                .child("Save for")
                .child(self.select(
                    "browser-password-new-user",
                    "Save the password for",
                    &store,
                    options,
                    Some(160.),
                    cx,
                    |this, store, cx| {
                        if let Some(form) = &mut this.passwords.adding {
                            form.store = store;
                        }
                        cx.notify();
                    },
                ))
        });
        Some(
            div()
                .id("browser-password-new")
                .debug_selector(|| "browser-password-new".into())
                .px_4()
                .py_3()
                .flex()
                .flex_col()
                .gap_2()
                .border_b_1()
                .border_color(content(0.08))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .child("Add a password"),
                )
                .child(div().flex().child(boxed(site, "browser-password-new-site")))
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(boxed(username, "browser-password-new-username"))
                        .child(boxed(password, "browser-password-new-password").child(toggle)),
                )
                .when_some(error, |d, error| {
                    d.child(div().text_size(px(12.)).text_color(red(1.)).child(error))
                })
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .children(user)
                        .child(div().flex_1())
                        .child(
                            secondary_button("browser-password-new-cancel", "Cancel", false, false)
                                .debug_selector(|| "browser-password-new-cancel".into())
                                .child("Cancel")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.passwords.adding = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            primary_button("browser-password-new-save", "Save", busy)
                                .debug_selector(|| "browser-password-new-save".into())
                                .child("Save")
                                .when(!busy, |d| {
                                    d.on_click(
                                        cx.listener(|this, _, _, cx| this.save_new_login(cx)),
                                    )
                                }),
                        ),
                )
                .into_any_element(),
        )
    }

    /// Saves the form's login into its user's vault as a saved sign-in is
    /// saved (unlocking the vaults first when they are locked), and closes
    /// the form; or says what to fix.
    pub(in crate::settings) fn save_new_login(&mut self, cx: &mut Context<Self>) {
        let Some(form) = &mut self.passwords.adding else {
            return;
        };
        if form.busy {
            return;
        }
        let site = form.site.read(cx).content.to_string();
        let username = form.username.read(cx).content.trim().to_owned();
        let password = form.password.read(cx).content.to_string();
        let origin = match new_login_origin(&site, &password) {
            Ok(origin) => origin,
            Err(error) => {
                form.error = Some(error.into());
                cx.notify();
                return;
            }
        };
        if vaults::state(cx) != VaultState::Open {
            form.busy = true;
            form.error = None;
            let unlocking = vaults::unlock(cx);
            cx.spawn(async move |this, cx| {
                let state = unlocking.await;
                let _ = this.update(cx, |this, cx| {
                    let Some(form) = &mut this.passwords.adding else {
                        return;
                    };
                    form.busy = false;
                    match state {
                        VaultState::Open => this.save_new_login(cx),
                        VaultState::Unavailable(why) => form.error = Some(why),
                        _ => {}
                    }
                    cx.notify();
                });
            })
            .detach();
            cx.notify();
            return;
        }
        let store = form.store.clone();
        let now = socode_core::time::now_ms() as i64;
        let saved = vaults::with_vault(&store, cx, |vault| {
            if (vault.logins(Some(&origin))?.iter()).any(|login| login.username == username) {
                return Err(
                    "A password for this user name and site is saved already. Edit it in the list instead."
                        .into(),
                );
            }
            vault.save(&origin, &username, &password, now)
        });
        match saved {
            Some(Ok(_)) => {
                self.passwords.adding = None;
                let users = self.ctx.browser_users.clone();
                if !self
                    .passwords
                    .filter
                    .effective(&users)
                    .shows(&store, &users)
                {
                    self.passwords.filter = LoginFilter::All;
                }
                vaults::changed(cx);
            }
            Some(Err(error)) => {
                if let Some(form) = &mut self.passwords.adding {
                    form.error = Some(error);
                }
            }
            None => {
                if let Some(form) = &mut self.passwords.adding {
                    form.error = Some("Your saved passwords are locked.".into());
                }
            }
        }
        cx.notify();
    }
}
