use tauri::State;
use vpn_i18n::tr;

use crate::forms::AccountForm;
use crate::view::Shown;
use crate::{lock, App, CmdResult, Done};
// ---- accounts, keys and subscription URLs -------------------------------------------------

/// An account's subscription URL, with a QR code.
#[tauri::command]
pub(crate) fn subscription(state: State<'_, App>, account: String) -> CmdResult<Shown> {
    state.account(&account, Shown::subscription)
}

/// Issue a new subscription URL for `account`; the old one stops working.
#[tauri::command]
pub(crate) async fn new_subscription_url(
    state: State<'_, App>,
    account: String,
) -> CmdResult<Done<Shown>> {
    let (account, error) = state
        .remote(|c| async move { c.new_subscription_token(&account).await })
        .await?;
    let shown = state.session(|s| Shown::subscription(s, &account))?;
    Ok(state.done(
        shown,
        tr!("new subscription URL for {}", account.name),
        error,
    ))
}

/// Forget the traffic counted for an account (at the start of a period, say).
#[tauri::command]
pub(crate) async fn reset_account_usage(
    state: State<'_, App>,
    account: String,
) -> CmdResult<Done<()>> {
    let name = state.account(&account, |_, a| a.name.clone())?;
    let (_, error) = state
        .remote(|c| async move { c.reset_account_usage(&account).await })
        .await?;
    Ok(state.done((), tr!("usage of {name:?} reset"), error))
}

/// Issue a new API key for `account`. For one's own account the saved login switches to it.
#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` writing state.json (a few KB, in the app's own data folder) under the store lock, which keeps concurrent saves in order; moving it off this thread would need an ordered async save
pub(crate) async fn new_key(state: State<'_, App>, account: String) -> CmdResult<Done<Shown>> {
    let (name, mine, url) = state.account(&account, |s, a| {
        (
            a.name.clone(),
            a.id == s.snapshot.me.account.id,
            s.server.url.clone(),
        )
    })?;
    let (client, id) = state.client()?;
    let key = client.new_key(&account).await?.key;
    let save_error = if mine {
        if let Some(r) = lock(&state.store).remote.as_mut().filter(|r| r.id == id) {
            r.key = key.clone();
        }
        if let Some(s) = lock(&state.session).as_mut() {
            if s.server.id == id {
                s.server.key = key.clone();
            }
        }
        state.save()
    } else {
        None
    };
    // The old key is gone now: keep the new one even if reloading fails.
    let client = if mine { client.with_key(&key) } else { client };
    let error = state
        .reload(&client, &id, &tr!("new key issued"))
        .await
        .or(save_error);
    Ok(state.done(
        Shown::key(&url, &name, &key),
        tr!("new API key for {name}"),
        error,
    ))
}

/// Create an account (`id: None`; shows its key) or change one.
#[tauri::command]
pub(crate) async fn save_account(
    state: State<'_, App>,
    id: Option<String>,
    form: AccountForm,
) -> CmdResult<Done<Option<Shown>>> {
    let spec = form.spec()?;
    let name = spec.name.clone();
    match id {
        None => {
            let (created, error) = state
                .remote(|c| async move { c.create_account(&spec).await })
                .await?;
            let url = state.session(|s| s.server.url.clone())?;
            let shown = Shown::key(&url, &created.account.name, &created.key);
            Ok(state.done(Some(shown), tr!("account {name:?} created"), error))
        }
        Some(id) => {
            let (_, error) = state
                .remote(|c| async move { c.update_account(&id, &spec).await })
                .await?;
            Ok(state.done(None, tr!("account {name:?} saved"), error))
        }
    }
}

/// Delete an account and its subscriptions.
#[tauri::command]
pub(crate) async fn delete_account(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let name = state.account(&id, |_, a| a.name.clone())?;
    let ((), error) = state
        .remote(|c| async move { c.delete_account(&id).await })
        .await?;
    Ok(state.done((), tr!("account {name:?} deleted"), error))
}
