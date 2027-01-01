//! Android Keystore and JobScheduler spikes over JNI.
//!
//! The Java glue classes live in `java/src/dev/kolimi/android/glue` and are
//! compiled into `java/build/kolimi-android-glue.jar` in CI. They are loaded
//! through the application context's class loader because Rust threads only
//! see the system loader.

#![allow(unsafe_code)]

use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jni::objects::{JObject, JString, JValue};
use jni::{JNIEnv, JavaVM};

use super::secrets::SecretStore;

const KEYSTORE_BRIDGE: &str = "dev.kolimi.android.glue.KeystoreBridge";
const SYNC_SCHEDULER: &str = "dev.kolimi.android.glue.SyncScheduler";
const PROBE_ALIAS: &str = "dev.kolimi.android.a0.probe";

/// Android Keystore implementation: AES-256-GCM keys stay in
/// `AndroidKeyStore`; ciphertext is written under the app's private data dir.
pub struct AndroidKeystoreStore;

impl SecretStore for AndroidKeystoreStore {
    fn put(&self, alias: &str, secret: &[u8]) -> Result<(), String> {
        let plaintext = STANDARD.encode(secret);
        let blob = call_static_string(
            KEYSTORE_BRIDGE,
            "encrypt",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
            &[alias, &plaintext],
        )?;
        let path = secret_file(alias)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create secret dir: {error}"))?;
        }
        std::fs::write(&path, blob.as_bytes()).map_err(|error| format!("write secret: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn get(&self, alias: &str) -> Result<Option<Vec<u8>>, String> {
        let path = secret_file(alias)?;
        let blob = match std::fs::read_to_string(&path) {
            Ok(blob) => blob,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("read secret: {error}")),
        };
        let plaintext = call_static_string(
            KEYSTORE_BRIDGE,
            "decrypt",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
            &[alias, blob.trim()],
        )?;
        let bytes = STANDARD
            .decode(plaintext.trim())
            .map_err(|error| format!("decode secret: {error}"))?;
        Ok(Some(bytes))
    }

    fn remove(&self, alias: &str) -> Result<(), String> {
        let path = secret_file(alias)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("remove secret file: {error}")),
        }
        call_static_void(
            KEYSTORE_BRIDGE,
            "deleteKey",
            "(Ljava/lang/String;)V",
            &[alias],
        )
    }
}

fn secret_file(alias: &str) -> Result<PathBuf, String> {
    let dir = nsh_core::data_dir()
        .ok_or_else(|| "no app data directory".to_string())?
        .join("secrets");
    let name = URL_SAFE_NO_PAD.encode(alias.as_bytes());
    Ok(dir.join(format!("{name}.enc")))
}

pub fn run_probes() -> (String, String) {
    let keystore = match keystore_roundtrip() {
        Ok(()) => "ok (Android Keystore AES-GCM)".to_string(),
        Err(error) => format!("error: {error}"),
    };
    let sync_job = match schedule_job() {
        Ok(true) => "scheduled (id 1001)".to_string(),
        Ok(false) => "error: schedule returned false".to_string(),
        Err(error) => format!("error: {error}"),
    };
    log::info!(
        target: "KolimiProbe",
        "probes: keystore={keystore}; sync_job={sync_job}"
    );
    (keystore, sync_job)
}

fn keystore_roundtrip() -> Result<(), String> {
    let store = AndroidKeystoreStore;
    let secret = b"kolimi-a0-keystore-probe";
    store.put(PROBE_ALIAS, secret)?;
    let read = store
        .get(PROBE_ALIAS)?
        .ok_or_else(|| "keystore probe value missing".to_string())?;
    store.remove(PROBE_ALIAS)?;
    if read != secret {
        return Err("keystore roundtrip mismatch".to_string());
    }
    Ok(())
}

fn with_env<R>(
    f: impl for<'local> FnOnce(&mut JNIEnv<'local>, &JObject<'static>) -> Result<R, jni::errors::Error>,
) -> Result<R, String> {
    let context = ndk_context::android_context();
    // SAFETY: NSH initializes ndk-context with the process JavaVM and a
    // global application Context reference before the app root runs.
    let vm = unsafe { JavaVM::from_raw(context.vm().cast()) }
        .map_err(|error| format!("JavaVM unavailable: {error}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|error| format!("attach JNI thread: {error}"))?;
    // SAFETY: the context is a global reference kept for the process lifetime.
    let app_context: JObject<'static> = unsafe { JObject::from_raw(context.context().cast()) };
    match f(&mut env, &app_context) {
        Ok(value) => Ok(value),
        Err(error) => {
            let _ = env.exception_clear();
            Err(format!("JNI call failed: {error}"))
        }
    }
}

fn app_class(
    env: &mut JNIEnv<'_>,
    context: &JObject<'static>,
    name: &str,
) -> Result<jni::objects::GlobalRef, jni::errors::Error> {
    let loader = env
        .call_method(context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
        .l()?;
    let jname = env.new_string(name)?;
    let class = env
        .call_method(
            loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(jname.as_ref())],
        )?
        .l()?;
    env.new_global_ref(class)
}

fn call_static_string(
    class_name: &str,
    method: &str,
    signature: &str,
    args: &[&str],
) -> Result<String, String> {
    with_env(|env, context| {
        let class = app_class(env, context, class_name)?;
        let jargs = args
            .iter()
            .map(|arg| env.new_string(arg))
            .collect::<Result<Vec<_>, _>>()?;
        let values = jargs
            .iter()
            .map(|arg| {
                let object: &JObject = arg.as_ref();
                JValue::Object(object)
            })
            .collect::<Vec<_>>();
        let returned = env
            .call_static_method(&class, method, signature, &values)?
            .l()?;
        let text: String = env.get_string(&JString::from(returned))?.into();
        Ok(text)
    })
}

fn call_static_void(
    class_name: &str,
    method: &str,
    signature: &str,
    args: &[&str],
) -> Result<(), String> {
    with_env(|env, context| {
        let class = app_class(env, context, class_name)?;
        let jargs = args
            .iter()
            .map(|arg| env.new_string(arg))
            .collect::<Result<Vec<_>, _>>()?;
        let values = jargs
            .iter()
            .map(|arg| {
                let object: &JObject = arg.as_ref();
                JValue::Object(object)
            })
            .collect::<Vec<_>>();
        let _ = env.call_static_method(&class, method, signature, &values)?;
        Ok(())
    })
}

fn schedule_job() -> Result<bool, String> {
    with_env(|env, context| {
        let class = app_class(env, context, SYNC_SCHEDULER)?;
        let scheduled = env
            .call_static_method(
                &class,
                "schedule",
                "(Landroid/content/Context;)Z",
                &[JValue::Object(context)],
            )?
            .z()?;
        Ok(scheduled)
    })
}

/// Called by `SyncJobService.onStartJob()` through the Java glue: proves a
/// system-started `JobService` can reach the app's Rust code.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_kolimi_android_glue_SyncJobService_nativeOnStart(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
) {
    log::info!(target: "KolimiProbe", "nativeSyncJobStart");
}
