use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Mutex;

use tauri::AppHandle;
use vpn_i18n::tr;
use vpn_server::api::{Account, ProtocolUser};

use crate::ops::OpError;
use crate::progress::Progress;
use crate::remote::{Client, RemoteError, ServerUrl, Snapshot};
use crate::store::{LastTunnel, RemoteServer, Store};
#[cfg(target_os = "android")]
use crate::tunnel::TunnelConfig;
#[cfg(target_os = "android")]
use crate::view;
use crate::view::{AppView, Session};
use crate::{lock, CmdResult, Done};
/// The app's state: saved logins, and the open vpn-server.
pub struct App {
    pub(crate) store: Mutex<Store>,
    pub(crate) store_path: PathBuf,
    /// SSH host keys trusted while setting up vpn-servers, by `host:port`. Not saved: the
    /// app keeps no SSH logins.
    pub(crate) known_hosts: Mutex<BTreeMap<String, String>>,
    /// The open vpn-server, if any.
    pub(crate) session: Mutex<Option<Session>>,
    /// Why the saved state could not be read, reported once.
    pub(crate) load_error: Mutex<Option<String>>,
}

impl App {
    /// Load the saved state under `data_dir`. An unreadable file is moved aside, so the next
    /// save doesn't overwrite it.
    /// Messages are in the saved language from now on.
    pub(crate) fn load(data_dir: PathBuf) -> Self {
        let store_path = data_dir.join("state.json");
        let (store, load_error) = match Store::load(&store_path) {
            Ok(store) => (store, None),
            Err(e) => {
                let backup = store_path.with_extension("json.broken");
                if let Err(moving) = std::fs::rename(&store_path, &backup) {
                    // The next save overwrites it then.
                    crate::logs::error(&format!(
                        "could not move the unreadable saved state to {}: {moving}",
                        backup.display()
                    ));
                }
                (
                    Store::default(),
                    Some(tr!(
                        "could not read saved state: {e}; moved it to {backup}",
                        backup = backup.display()
                    )),
                )
            }
        };
        if let Some(e) = &load_error {
            crate::logs::error(e);
        }
        if let Some(locale) = store.locale.as_deref().and_then(vpn_i18n::Locale::from_tag) {
            vpn_i18n::set_locale(locale);
        }
        Self {
            store: Mutex::new(store),
            store_path,
            known_hosts: Mutex::default(),
            session: Mutex::new(None),
            load_error: Mutex::new(load_error),
        }
    }

    pub(crate) fn save(&self) -> Option<String> {
        lock(&self.store).save(&self.store_path).err()
    }

    pub(crate) fn view(&self) -> AppView {
        let store = lock(&self.store);
        let session = lock(&self.session);
        AppView::new(&store, session.as_ref())
    }

    pub(crate) fn done<T>(
        &self,
        value: T,
        info: impl Into<Option<String>>,
        error: Option<String>,
    ) -> Done<T> {
        let info = info.into();
        if let Some(info) = &info {
            crate::logs::info(info);
        }
        if let Some(error) = &error {
            crate::logs::warn(error);
        }
        Done {
            view: self.view(),
            value,
            info,
            error,
        }
    }

    /// Read the open session.
    pub(crate) fn session<R>(&self, f: impl FnOnce(&Session) -> R) -> CmdResult<R> {
        lock(&self.session)
            .as_ref()
            .map(f)
            .ok_or_else(|| tr!("log in to a vpn-server first").into())
    }

    /// Read the protocol user `id` of the open session.
    pub(crate) fn user<R>(
        &self,
        id: &str,
        f: impl FnOnce(&Session, &ProtocolUser) -> R,
    ) -> CmdResult<R> {
        self.session(|s| s.user(id).map(|u| f(s, u)))?
            .ok_or_else(|| tr!("that user is gone").into())
    }

    /// Read the account `id` of the open session.
    pub(crate) fn account<R>(
        &self,
        id: &str,
        f: impl FnOnce(&Session, &Account) -> R,
    ) -> CmdResult<R> {
        self.session(|s| s.account(id).map(|a| f(s, a)))?
            .ok_or_else(|| tr!("that account is gone").into())
    }

    /// The saved login, if it is still `id`.
    pub(crate) fn saved_remote(&self, id: &str) -> CmdResult<RemoteServer> {
        lock(&self.store)
            .remote(id)
            .cloned()
            .ok_or_else(|| tr!("that login is gone").into())
    }

    /// The saved login.
    pub(crate) fn saved_login(&self) -> CmdResult<RemoteServer> {
        lock(&self.store)
            .remote
            .clone()
            .ok_or_else(|| tr!("no vpn-server login is saved").into())
    }

    /// Keep `remote` as the login without opening it (setting up its server succeeded, but
    /// logging in did not): it replaces the login saved before, and closes that one's
    /// session. Returns why saving failed, if it did.
    pub(crate) fn keep_login(&self, remote: RemoteServer) -> Option<String> {
        *lock(&self.session) = None;
        lock(&self.store).set_remote(remote);
        self.save()
    }

    /// A client for the open server, and the session's login id.
    pub(crate) fn client(&self) -> CmdResult<(Client, String)> {
        let (url, key, id) = self.session(|s| {
            (
                s.server.url.clone(),
                s.server.key.clone(),
                s.server.id.clone(),
            )
        })?;
        let client = Client::new(&url, &key, &lock(&self.store).known_certs)?;
        Ok((client, id))
    }

    /// Take a new snapshot of the session `id` (unless another server was opened since).
    pub(crate) fn apply(&self, id: &str, snapshot: Snapshot) {
        if let Some(s) = lock(&self.session).as_mut() {
            if s.server.id == id {
                s.snapshot = snapshot;
            }
        }
    }

    /// Reload everything of the session `id` through `client`. A failure comes back as the
    /// error message, saying `what` was done first.
    pub(crate) async fn reload(&self, client: &Client, id: &str, what: &str) -> Option<String> {
        match client.snapshot().await {
            Ok(snapshot) => {
                self.apply(id, snapshot);
                None
            }
            Err(e) => Some(tr!(
                "{what}, but reloading from the server failed: {}",
                OpError::from(e)
            )),
        }
    }

    /// Run `op` against the open server, then reload everything from it. A failed reload
    /// comes back as the error message: the change itself is made.
    pub(crate) async fn remote<T, F, Fut>(&self, op: F) -> CmdResult<(T, Option<String>)>
    where
        F: FnOnce(Client) -> Fut,
        Fut: Future<Output = Result<T, RemoteError>>,
    {
        let (client, id) = self.client()?;
        let value = op(client.clone()).await?;
        let reload = self.reload(&client, &id, &tr!("done")).await;
        Ok((value, reload))
    }

    /// [`App::remote`] in two steps for the busy overlay: `what`, then the reload.
    pub(crate) async fn remote_steps<T, F, Fut>(
        &self,
        app: AppHandle,
        what: impl Into<String>,
        op: F,
    ) -> CmdResult<(T, Option<String>)>
    where
        F: FnOnce(Client) -> Fut,
        Fut: Future<Output = Result<T, RemoteError>>,
    {
        let progress = Progress::to_window(app, 2);
        let (client, id) = self.client()?;
        progress.step(what);
        let value = op(client.clone()).await?;
        progress.step(tr!("Reloading from the server"));
        let reload = self.reload(&client, &id, &tr!("done")).await;
        Ok((value, reload))
    }

    // korsai-ignore[blocking-in-async]: the blocking part is `Store::save` writing state.json (a few KB, in the app's own data folder) under the store lock, which keeps concurrent saves in order; moving it off this thread would need an ordered async save
    pub(crate) async fn login(&self, remote: RemoteServer) -> CmdResult<Done<()>> {
        let client = Client::new(&remote.url, &remote.key, &lock(&self.store).known_certs)?;
        let snapshot = client.snapshot().await?;
        Ok(self.enter(remote, snapshot))
    }

    /// Open `remote` with its first `snapshot`, and save the login in place of the one saved
    /// before.
    pub(crate) fn enter(&self, mut remote: RemoteServer, snapshot: Snapshot) -> Done<()> {
        let account = &snapshot.me.account;
        remote.account_id = account.id.clone();
        if remote.name.trim().is_empty() {
            let host =
                ServerUrl::parse(&remote.url).map_or_else(|_| remote.url.clone(), |u| u.host);
            remote.name = format!("{}@{host}", account.name);
        }
        let info = tr!(
            "logged in to {} as {}{}",
            remote.name,
            account.name,
            if account.admin {
                tr!(" (admin)")
            } else {
                String::new()
            }
        );
        let server = {
            let mut store = lock(&self.store);
            store.set_remote(remote);
            store.remote.clone().expect("just saved")
        };
        let error = self.save();
        *lock(&self.session) = Some(Session { server, snapshot });
        self.done((), info, error)
    }

    /// Change the saved state with `f`, which says whether it changed anything, and save it
    /// if it did.
    pub(crate) fn change_store(&self, f: impl FnOnce(&mut Store) -> bool) {
        let changed = f(&mut lock(&self.store));
        if changed {
            // Nothing important is lost if this fails.
            let _ = self.save();
        }
    }

    /// The UI's language, to start in next time.
    pub(crate) fn remember_locale(&self, locale: vpn_i18n::Locale) {
        self.change_store(|store| {
            let tag = Some(locale.tag().to_string());
            let changed = store.locale != tag;
            store.locale = tag;
            changed
        });
    }

    /// Whether the VPN's notification leaves out the connection's details (the UI's setting).
    pub(crate) fn remember_plain_notification(&self, plain: bool) {
        self.change_store(|store| {
            let changed = store.plain_notification != plain;
            store.plain_notification = plain;
            changed
        });
    }

    /// Whether AmneziaWG hops UDP ports (the UI's setting), from the next connection on.
    pub(crate) fn remember_awg_port_hopping(&self, on: bool) {
        self.change_store(|store| {
            let changed = store.awg_port_hopping != on;
            store.awg_port_hopping = on;
            changed
        });
    }

    /// Whether AmneziaWG connections hop UDP ports.
    #[cfg(any(desktop, target_os = "android"))]
    pub(crate) fn awg_port_hopping(&self) -> bool {
        lock(&self.store).awg_port_hopping
    }

    /// Android: what the VPN's notification is shown with now: whether with the connection's
    /// details, and the UI's language (empty for the device's).
    #[cfg(target_os = "android")]
    pub(crate) fn notification_settings(&self) -> (bool, String) {
        let store = lock(&self.store);
        (
            !store.plain_notification,
            store.locale.clone().unwrap_or_default(),
        )
    }

    /// Android: `last` is the VPN connected through last, for the widget.
    pub(crate) fn remember_tunnel(&self, last: LastTunnel) {
        if cfg!(target_os = "android") {
            self.change_store(|store| {
                let changed = store.last_tunnel.as_ref() != Some(&last);
                store.last_tunnel = Some(last);
                changed
            });
        }
    }

    /// The protocol user (or local connector) `id` is gone: so is the VPN connected through
    /// last, if it was through them.
    pub(crate) fn forget_tunnel(&self, id: &str) {
        self.change_store(|store| {
            let gone = store.last_tunnel.as_ref().is_some_and(|t| t.user == id);
            if gone {
                store.last_tunnel = None;
            }
            gone
        });
    }

    /// The VPN connected through last, as the open vpn-server has it now when it is open
    /// there (its config may have changed), else as saved.
    #[cfg(target_os = "android")]
    pub(crate) fn last_tunnel(&self) -> Result<Option<LastTunnel>, String> {
        let Some(mut last) = lock(&self.store).last_tunnel.clone() else {
            return Ok(None);
        };
        let fresh = lock(&self.session)
            .as_ref()
            .filter(|s| s.server.id == last.remote)
            .map(|s| fresh_tunnel(s, &last));
        match fresh {
            Some(Some((label, config))) => {
                last.label = label;
                last.config = config;
            }
            Some(None) => {
                self.forget_tunnel(&last.user);
                return Err(tr!(
                    "{label} is no longer on its vpn-server",
                    label = last.label
                ));
            }
            None => {}
        }
        Ok(Some(last))
    }

    /// Close the open vpn-server and forget its login, with its key. Nothing changes on the
    /// server.
    pub(crate) fn log_out(&self) -> Done<()> {
        *lock(&self.session) = None;
        let gone = lock(&self.store).forget_remote();
        let error = self.save();
        let info = gone.map(|r| tr!("logged out of {name}", name = r.name));
        self.done((), info, error)
    }
}

/// The label and config `last` has in the session `s` now, `None` when it is gone there:
/// built again from its local connector when it went through one, else from its protocol user.
#[cfg(target_os = "android")]
fn fresh_tunnel(s: &Session, last: &LastTunnel) -> Option<(String, TunnelConfig)> {
    if s.local_connector(&last.user).is_some() {
        return crate::commands::local_tunnel(s, &last.user).ok();
    }
    match &last.config {
        TunnelConfig::Single(_) => s.user(&last.user).map(|u| {
            (
                view::user_title(&u.name, &s.user_label(u)),
                TunnelConfig::Single(u.config.clone()),
            )
        }),
        // Only local connectors split, and that one is gone.
        TunnelConfig::Split(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view;

    pub(crate) fn app() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        let app = App::load(dir.path().to_path_buf());
        (dir, app)
    }

    /// Opening a server saves the login; logging out forgets it and empties the session.
    #[test]
    pub(crate) fn enter_and_log_out() {
        let (dir, app) = app();
        assert!(app.view().session.is_none());
        let login = RemoteServer {
            id: "r1".into(),
            name: String::new(),
            url: "https://203.0.113.10:8443".into(),
            key: "vpns_x".into(),
            account_id: String::new(),
        };
        let done = app.enter(login, view::tests::snapshot());
        assert_eq!(done.error, None);
        assert_eq!(
            done.info.as_deref(),
            Some("logged in to admin@203.0.113.10 as admin (admin)")
        );
        let session = done.view.session.unwrap();
        assert_eq!(session.name, "admin@203.0.113.10");
        assert!(session.admin);
        assert!(done.view.remote.as_ref().unwrap().active);
        assert_eq!(lock(&app.store).remote.as_ref().unwrap().account_id, "a1");
        assert_eq!(app.client().unwrap().1, "r1");
        let saved = Store::load(&dir.path().join("state.json")).unwrap();
        assert_eq!(saved.remote.unwrap().id, "r1");

        // Another server replaces it.
        let other = RemoteServer {
            id: "r2".into(),
            url: "https://198.51.100.7:8443".into(),
            ..lock(&app.store).remote.clone().unwrap()
        };
        let done = app.enter(other, view::tests::snapshot());
        assert_eq!(done.view.remote.as_ref().unwrap().id, "r2");
        assert_eq!(app.client().unwrap().1, "r2");

        let done = app.log_out();
        assert_eq!(
            done.info.as_deref(),
            Some("logged out of admin@203.0.113.10")
        );
        assert!(done.view.session.is_none());
        assert!(done.view.remote.is_none());
        assert!(app.client().is_err());
        let saved = Store::load(&dir.path().join("state.json")).unwrap();
        assert_eq!(saved.remote, None);
    }

    /// A login kept without opening it closes the open one.
    #[test]
    fn keep_login_closes_the_session() {
        let (_dir, app) = app();
        app.enter(
            RemoteServer::new("a", "https://203.0.113.10:8443", "k"),
            view::tests::snapshot(),
        );
        assert_eq!(
            app.keep_login(RemoteServer::new("b", "https://198.51.100.7:8443", "k")),
            None
        );
        let view = app.view();
        assert!(view.session.is_none());
        let remote = view.remote.unwrap();
        assert_eq!(remote.name, "b");
        assert!(!remote.active);
    }

    #[test]
    pub(crate) fn broken_state_is_kept_aside() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("state.json"), "{not json").unwrap();
        let app = App::load(dir.path().to_path_buf());
        assert!(lock(&app.load_error).is_some());
        assert!(dir.path().join("state.json.broken").exists());
    }
}
