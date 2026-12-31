//! Android: the plugin's commands that need no activity, called over JNI on the Kotlin
//! `TunnelBridge` with the application's context.
//!
//! Tauri's plugin calls go through the app's activity. Once the app is closed (swiped away
//! from the recents screen, or backed out of) there is none, and every call fails, while the
//! process lives on with the VPN in the foreground. The connection needs these calls the whole
//! time: AmneziaWG's new sockets are protected through them, the VPN being taken away is
//! noticed through them, and disconnecting stops the VPN service through them.

use std::sync::OnceLock;

use jni::objects::{GlobalRef, JClass, JObject, JString};
use jni::JavaVM;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::Prepared;

const CLASS: &str = "dev.matswuuu.vpn.tunnel.TunnelBridge";

/// `TunnelBridge.call(context, command, args)`: JSON in, JSON out.
const CALL_SIGNATURE: &str =
    "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";

/// What `prepare` finds without asking anything.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Quick {
    #[serde(flatten)]
    pub prepared: Prepared,
    /// Showing the notification would be asked for first (Android 13+, once).
    pub ask: bool,
}

/// Run `command` with `args` in `TunnelBridge`, on a blocking thread (`start` waits for the
/// VPN service).
pub(crate) async fn call<T: DeserializeOwned>(
    command: &'static str,
    args: impl Serialize,
) -> Result<T, String> {
    // `()` serializes as `null`, which `TunnelBridge` would not take as an object.
    let args = match serde_json::to_value(&args).map_err(|e| e.to_string())? {
        serde_json::Value::Null => "{}".to_owned(),
        value => value.to_string(),
    };
    let reply = tauri::async_runtime::spawn_blocking(move || call_blocking(command, &args))
        .await
        .map_err(|e| format!("{command}: {e}"))??;
    parse(command, &reply)
}

/// `{"ok": result}` as the result, `{"error": message}` as the error.
fn parse<T: DeserializeOwned>(command: &str, reply: &str) -> Result<T, String> {
    #[derive(Deserialize)]
    struct Reply {
        #[serde(default)]
        ok: serde_json::Value,
        error: Option<String>,
    }
    let reply: Reply =
        serde_json::from_str(reply).map_err(|e| format!("{command}: {e}, data: {reply}"))?;
    if let Some(error) = reply.error {
        return Err(error);
    }
    serde_json::from_value(reply.ok).map_err(|e| format!("{command}: {e}"))
}

fn call_blocking(command: &str, args: &str) -> Result<String, String> {
    let android = ndk_context::android_context();
    // SAFETY: tao sets the VM and the application's context (a global reference, kept for the
    // process's life) when the first activity is created, before the app's Rust side runs.
    let vm = unsafe { JavaVM::from_raw(android.vm().cast()) }.map_err(|e| e.to_string())?;
    // SAFETY: as above; borrowed, never deleted here.
    let context = unsafe { JObject::from_raw(android.context().cast()) };
    let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
    let reply = env.with_local_frame(8, |env| -> jni::errors::Result<String> {
        let class = bridge_class(env, &context)?;
        let command = env.new_string(command)?;
        let args = env.new_string(args)?;
        let reply = env
            .call_static_method(
                <&JClass<'_>>::from(class.as_obj()),
                "call",
                CALL_SIGNATURE,
                &[(&context).into(), (&command).into(), (&args).into()],
            )?
            .l()?;
        Ok(env.get_string(&JString::from(reply))?.into())
    });
    reply.map_err(|e| {
        // A Java exception stays pending until cleared, and fails every later call on this
        // thread: describe it in the log, and clear it.
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_describe();
            let _ = env.exception_clear();
        }
        format!("{command}: {e}")
    })
}

/// `TunnelBridge`, loaded through the app's class loader: a thread attached from native code
/// finds only the system's classes by name.
fn bridge_class(
    env: &mut jni::JNIEnv<'_>,
    context: &JObject<'_>,
) -> jni::errors::Result<GlobalRef> {
    static LOADED: OnceLock<GlobalRef> = OnceLock::new();
    if let Some(class) = LOADED.get() {
        return Ok(class.clone());
    }
    let loader = env
        .call_method(context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
        .l()?;
    let name = env.new_string(CLASS)?;
    let class = env
        .call_method(
            &loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[(&name).into()],
        )?
        .l()?;
    let class = env.new_global_ref(class)?;
    Ok(LOADED.get_or_init(|| class).clone())
}
