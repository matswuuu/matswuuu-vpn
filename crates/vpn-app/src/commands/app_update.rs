use tauri::{AppHandle, State};

use crate::app_update::{AppUpdateStatus, Updater};
use crate::CmdResult;
// ---- updating this app ----------------------------------------------------------------------

/// What is known about new versions of this app (changes come as `app_update` events).
#[tauri::command]
pub(crate) fn app_update_status(updater: State<'_, Updater>) -> AppUpdateStatus {
    updater.status()
}

/// Look for a new version of this app.
#[tauri::command]
pub(crate) async fn check_app_update(
    app: AppHandle,
    updater: State<'_, Updater>,
) -> CmdResult<AppUpdateStatus> {
    Ok(updater.check(&app).await)
}

/// Look for a new version of this app and download it (and put it in place, where the app can
/// do that by itself). Failures are in the status.
#[tauri::command]
pub(crate) async fn download_app_update(
    app: AppHandle,
    updater: State<'_, Updater>,
) -> CmdResult<AppUpdateStatus> {
    Ok(updater.download(&app).await)
}

/// Install the downloaded version if it still needs that, and restart into it.
#[tauri::command]
pub(crate) async fn apply_app_update(
    app: AppHandle,
    updater: State<'_, Updater>,
) -> CmdResult<()> {
    updater.apply(&app).await.map_err(Into::into)
}
