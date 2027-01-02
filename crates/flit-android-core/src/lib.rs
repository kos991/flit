//! Panic-safe JNI entrypoint exposing `flit-lane` + `ipstack` to the Android Kotlin app
//! (`im.wwa.flit.core.FlitNative`).

pub mod dns;
pub mod engine;
pub mod sub;
pub mod tun_fd;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jstring};
use serde_json::json;
use tokio::runtime::Runtime;

use crate::engine::{AndroidStartConfig, AndroidVpnEngine, RoutingMode, test_node_latency};
use crate::sub::parse_nodes_text;

static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build flit android tokio runtime")
});

static ENGINE: LazyLock<Mutex<Option<AndroidVpnEngine>>> = LazyLock::new(|| Mutex::new(None));

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn from_jstring(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s)
        .map(|js| js.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn safe_json<F>(env: &mut JNIEnv, f: F) -> jstring
where
    F: FnOnce(&mut JNIEnv) -> serde_json::Value,
{
    let val = catch_unwind(AssertUnwindSafe(|| f(env))).unwrap_or_else(|_| {
        json!({
            "ok": false,
            "error": "native panic caught in flit-android-core"
        })
    });
    to_jstring(env, &val.to_string())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeStartVpn(
    mut env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
    config_json: JString,
) -> jstring {
    safe_json(&mut env, |env| {
        let raw_cfg = from_jstring(env, &config_json);
        let cfg: AndroidStartConfig = match serde_json::from_str(&raw_cfg) {
            Ok(c) => c,
            Err(e) => return json!({"ok": false, "error": format!("invalid config json: {e}")}),
        };

        #[cfg(unix)]
        {
            let mut slot = ENGINE.lock().unwrap();
            if let Some(prev) = slot.take() {
                prev.stop();
            }
            let res = RUNTIME.block_on(async move {
                let tun = tun_fd::AsyncTunFd::from_raw_fd(tun_fd)?;
                AndroidVpnEngine::start(tun, cfg)
            });
            match res {
                Ok(eng) => {
                    *slot = Some(eng);
                    json!({"ok": true})
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (tun_fd, cfg);
            json!({"ok": false, "error": "Android TUN fd requires Unix target"})
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeStopVpn(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_json(&mut env, |_| {
        if let Some(eng) = ENGINE.lock().unwrap().take() {
            eng.stop();
        }
        json!({"ok": true})
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeSwitchNode(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) -> jstring {
    safe_json(&mut env, |env| {
        let raw_cfg = from_jstring(env, &config_json);
        let cfg: AndroidStartConfig = match serde_json::from_str(&raw_cfg) {
            Ok(c) => c,
            Err(e) => return json!({"ok": false, "error": format!("invalid config json: {e}")}),
        };
        let guard = ENGINE.lock().unwrap();
        let Some(ref eng) = *guard else {
            return json!({"ok": true, "note": "engine stopped; will apply on next start"});
        };
        match RUNTIME.block_on(eng.switch_node(cfg)) {
            Ok(()) => json!({"ok": true}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeSetMode(
    mut env: JNIEnv,
    _class: JClass,
    mode: JString,
) -> jstring {
    safe_json(&mut env, |env| {
        let m = RoutingMode::parse(&from_jstring(env, &mode));
        if let Some(ref eng) = *ENGINE.lock().unwrap() {
            eng.set_mode(m);
        }
        json!({"ok": true, "mode": m.as_str()})
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeTestLatency(
    mut env: JNIEnv,
    _class: JClass,
    link: JString,
    timeout_ms: jint,
) -> jint {
    let raw_link = from_jstring(&mut env, &link);
    let ms = (timeout_ms.clamp(500, 15_000)) as u64;
    let res = catch_unwind(AssertUnwindSafe(|| {
        RUNTIME.block_on(test_node_latency(&raw_link, Duration::from_millis(ms)))
    }));
    match res {
        Ok(Ok(rtt)) => rtt as jint,
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeGetStats(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_json(&mut env, |_| {
        if let Some(ref eng) = *ENGINE.lock().unwrap() {
            serde_json::to_value(eng.stats()).unwrap_or_else(|_| json!({"running": false}))
        } else {
            json!({
                "running": false,
                "uptime_secs": 0,
                "routing_mode": "rule",
                "active_node_name": "",
                "active_node_protocol": "",
                "up_bps": 0,
                "down_bps": 0,
                "total_tx_bytes": 0,
                "total_rx_bytes": 0,
                "active_connections": 0,
                "total_connections": 0,
                "flit_lane": null,
                "speed_history": []
            })
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeGetConnections(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_json(&mut env, |_| {
        if let Some(ref eng) = *ENGINE.lock().unwrap() {
            serde_json::to_value(eng.recent_connections()).unwrap_or_else(|_| json!([]))
        } else {
            json!([])
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeClearConnections(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(ref eng) = *ENGINE.lock().unwrap() {
            eng.clear_connections();
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeParseLinks(
    mut env: JNIEnv,
    _class: JClass,
    raw: JString,
) -> jstring {
    safe_json(&mut env, |env| {
        let text = from_jstring(env, &raw);
        let parsed = parse_nodes_text(&text);
        serde_json::to_value(parsed).unwrap_or_else(|_| json!([]))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_im_wwa_flit_core_FlitNative_nativeOnNetworkChange(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_json(&mut env, |_| {
        let guard = ENGINE.lock().unwrap();
        if let Some(ref eng) = *guard {
            RUNTIME.block_on(eng.on_network_change());
        }
        json!({"ok": true})
    })
}
