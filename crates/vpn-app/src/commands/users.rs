use tauri::{AppHandle, State};
use vpn_api::{AddUserRequest, Protocol};
use vpn_i18n::tr;
use vpn_server::api::NewProtocolUser;

use crate::forms::AddUserForm;
use crate::view::{self, Shown};
use crate::{widget_changed, App, CmdResult, Done};
// ---- protocol users -----------------------------------------------------------------------

/// The `protocol` of `node`: its backend and `node · protocol`.
pub(crate) fn protocol_of(
    state: &App,
    node: &str,
    protocol: &str,
) -> CmdResult<(Protocol, String)> {
    state
        .session(|s| {
            s.protocol(node, protocol)
                .map(|(n, p)| (p.protocol, format!("{} · {}", n.name, p.label())))
        })?
        .ok_or_else(|| tr!("choose a node and a protocol installed on it").into())
}

/// Add the protocol user `body` to `label` (`node · protocol`); returns its name and config.
pub(crate) async fn add_protocol_user(
    app: AppHandle,
    state: &App,
    body: NewProtocolUser,
    label: &str,
) -> CmdResult<(String, Shown, Option<String>)> {
    let what = tr!("Adding the user to {label}");
    let (user, error) = state
        .remote_steps(app, what, |c| async move { c.add_user(&body).await })
        .await?;
    let shown = Shown::client_config(&view::user_title(&user.name, label), &user.config);
    Ok((user.name, shown, error))
}

/// Add a subscription to a protocol; shows its config.
#[tauri::command]
pub(crate) async fn add_user(
    app: AppHandle,
    state: State<'_, App>,
    form: AddUserForm,
) -> CmdResult<Done<Shown>> {
    let (protocol, label) = protocol_of(&state, &form.node, &form.protocol)?;
    let (account, name) = match &form.account {
        Some(id) => (id.clone(), state.account(id, |_, a| a.name.clone())?),
        None => state.session(|s| {
            let me = &s.snapshot.me.account;
            (me.id.clone(), me.name.clone())
        })?,
    };
    let body = NewProtocolUser {
        node: form.node.clone(),
        protocol: form.protocol.clone(),
        account,
        request: form.request(protocol, &name)?,
    };
    let (name, shown, error) = add_protocol_user(app, &state, body, &label).await?;
    Ok(state.done(shown, tr!("{name} added to {label}"), error))
}

/// Subscribe the logged-in account to `protocol` of `node`.
#[tauri::command]
pub(crate) async fn subscribe(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    protocol: String,
) -> CmdResult<Done<Shown>> {
    let (backend, label) = protocol_of(&state, &node, &protocol)?;
    let me = state.session(|s| s.snapshot.me.account.clone())?;
    let body = NewProtocolUser {
        node,
        protocol,
        request: AddUserRequest::new(backend, me.name),
        account: me.id,
    };
    let (_, shown, error) = add_protocol_user(app, &state, body, &label).await?;
    Ok(state.done(shown, tr!("subscribed to {label}"), error))
}

/// A protocol user's share link and config.
#[tauri::command]
pub(crate) fn user_config(state: State<'_, App>, id: String) -> CmdResult<Shown> {
    // Titled `user · protocol`, without the node (unlike `add_user` and `connect`).
    state.user(&id, |s, u| {
        let label = s.protocol_label(&u.node, &u.protocol);
        Shown::client_config(&view::user_title(&u.name, &label), &u.config)
    })
}

/// Remove a protocol user from its node.
#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` writing state.json (a few KB, in the app's own data folder) under the store lock, which keeps concurrent saves in order; moving it off this thread would need an ordered async save
pub(crate) async fn delete_user(
    app: AppHandle,
    state: State<'_, App>,
    id: String,
) -> CmdResult<Done<()>> {
    let name = state.user(&id, |_, u| u.name.clone())?;
    let ((), error) = state
        .remote(|c| {
            let id = id.clone();
            async move { c.delete_user(&id).await }
        })
        .await?;
    state.forget_tunnel(&id);
    widget_changed(&app);
    Ok(state.done((), tr!("{name} removed"), error))
}
