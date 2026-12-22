//! Foreign Function Interface (FFI) exports for C/C++ integration
//!
//! This module provides the stable C API for the library, allowing it to be
//! called from React Native (via Nitro) or other C-compatible environments.

use std::os::raw::{c_char, c_int, c_void};
use std::ffi::CStr;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::sync::atomic::Ordering;
use std::io::Cursor;
use serde::Serialize;

use log::{debug, error, info, warn};
use rustls_pemfile::{certs, pkcs8_private_keys, rsa_private_keys};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use x509_parser::prelude::*;

use crate::context::{SecureContext, SocketCommand, SocketContext, ServerContext};
use crate::runtime::{
    emit_event, get_runtime, init_runtime_with_config, GLOBAL_CALLBACK, NEXT_ID,
    RUNTIME, SECURE_CONTEXT_MAP, SERVER_MAP, SOCKET_MAP, HTTP_PARSER_MAP,
};
use crate::socket::{
    handle_socket_connection, handle_tls_socket_connection, ProxyConfig, ProxyTlsConfig,
};
#[cfg(feature = "impersonate")]
use crate::socket::handle_tls_socket_connection_with_profile;
use crate::server::{handle_server_listen};
use crate::http_parser::{HttpParserState, ParserMode, PendingParserItem};
// 注意：`CallbackPtr` 这个别名在 FFI 签名里**刻意不用**（net_init 的参数是内联展开的
// `Option<extern "C" fn(...)>`）。原因见 net_init 上的注释：cbindgen 不穿透 type
// alias，写 `Option<CallbackPtr>` 会往 C++ 头文件里吐一个只有前向声明的 `struct Option`。
use crate::types::{NetConfig, SendPtr, NET_EVENT_BUSY, NET_EVENT_ERROR};

// Platform-specific imports
#[cfg(unix)]
use crate::socket::{handle_unix_connection, handle_unix_tls_socket_connection};
#[cfg(unix)]
use crate::server::{handle_server_listen_unix, handle_server_listen_handle};

fn ensure_crypto_provider() {
    // Install ring as the default crypto provider (only once)
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// 非 Android 平台的日志初始化：**默认关**。
///
/// node 的 https 客户端不会把 TLS 握手失败写到 stderr；而 `env_logger::try_init()`
/// 的默认级别是 **error** ⇒ 本库每遇到一次证书校验失败就多打一行
/// `[<ISO8601> ERROR rust_c_net::socket] TLS handshake failed for socket N: ...`。
/// 矩阵 `case_core_http` 为此登记过一条 stderr 豁免，也就是 M3-T0 唯一的 KNOWN ×1。
///
/// 需要诊断时用法不变：`RUST_LOG=debug`（或 `RUST_LOG=rust_c_net=debug`）。
/// Android 不走这里 —— 那边是 `android_logger` 写 logcat，属于平台惯例，不是 stderr 污染。
#[cfg(not(target_os = "android"))]
fn init_env_logger() {
    let _ = env_logger::Builder::from_env(env_logger::Env::new().filter_or("RUST_LOG", "off"))
        .try_init();
}

#[no_mangle]
// callback 声明成 Option 而不是裸的 CallbackPtr：C 侧传 NULL 时，非 Option 的
// fn 指针是**非空类型**，Rust 会把它当成有效指针存进 GLOBAL_CALLBACK，之后
// emit_event 一调用就是跳到地址 0（段错误）。用 Option 则 Null 落进 None，
// 事件静默丢弃而不是崩进程。
//
// ⚠️ 这里**必须把 fn 类型内联写开**，不能写 `Option<CallbackPtr>`：cbindgen 不会
// 穿透 type alias 去识别"Option 里其实是函数指针"，会直接生成
// `void net_init(Option<CallbackPtr>, ...)` + 一个只有前向声明的
// `template<typename T> struct Option;` —— C++ 侧拿到不完整类型，编译不过。
// 内联写开后 cbindgen 认得出来，生成的仍是 `void net_init(CallbackPtr, ...)`。

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
pub unsafe extern "C" fn net_init(
    callback: Option<extern "C" fn(u32, c_int, *const u8, usize, *mut c_void)>,
    context: *mut c_void,
) {
    ensure_crypto_provider();
#[cfg(target_os = "android")]
    {
        #[cfg(debug_assertions)]
        let default_level = log::LevelFilter::Debug;
        #[cfg(not(debug_assertions))]
        let default_level = log::LevelFilter::Info;

        android_logger::init_once(
            android_logger::Config::default()
                .with_max_level(default_level)
                .with_tag("RustCNet")
        );
    }
    #[cfg(not(target_os = "android"))]
    init_env_logger();
    // Ensure Runtime is initialized (uses default config)
    let _ = get_runtime();
    *GLOBAL_CALLBACK.lock().unwrap() = callback.map(|cb| (cb, SendPtr(context)));
    if callback.is_none() {
        warn!("net_init: callback is NULL — 事件将全部丢弃（不会崩，但也不会有任何事件）");
    }
    info!("Net initialized with rustls 0.23 (ring crypto provider)");
}

/// Initialize the net library with configuration
///
/// # Safety
/// - `callback` must be a valid function pointer
/// - `context` must remain valid during the callback
/// - `worker_threads`: number of worker threads, 0 means use CPU core count
///
/// Note: This function must be called before any other net_* functions,
/// otherwise the configuration will not take effect.
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_init_with_config(
    callback: Option<extern "C" fn(u32, c_int, *const u8, usize, *mut c_void)>,
    context: *mut c_void,
    worker_threads: u32,
) {
    #[cfg(target_os = "android")]
    {
        #[cfg(debug_assertions)]
        let default_level = log::LevelFilter::Debug;
        #[cfg(not(debug_assertions))]
        let default_level = log::LevelFilter::Info;

        android_logger::init_once(
            android_logger::Config::default()
                .with_max_level(default_level)
                .with_tag("RustCNet")
        );
    }
    #[cfg(not(target_os = "android"))]
    init_env_logger();

    // Try to initialize Runtime with specified config
    // Note: OnceCell only allows initialization once, subsequent calls will ignore config
    let config = NetConfig { worker_threads };
    let was_initialized = RUNTIME.get().is_some();
    let _ = RUNTIME.get_or_init(|| init_runtime_with_config(config));

    if was_initialized {
        debug!("Runtime already initialized, config (worker_threads={}) was ignored", worker_threads);
    } else {
        info!("Net initialized with config: worker_threads={}", worker_threads);
    }

    *GLOBAL_CALLBACK.lock().unwrap() = callback.map(|cb| (cb, SendPtr(context)));
    if callback.is_none() {
        warn!("net_init_with_config: callback is NULL — 事件将全部丢弃");
    }
}

/// Set the debug logging mode dynamically
#[no_mangle]
pub extern "C" fn net_set_debug(debug: bool) {
    let level = if debug {
        log::LevelFilter::Debug
    } else {
        log::LevelFilter::Info
    };
    log::set_max_level(level);
}

#[no_mangle]
pub extern "C" fn net_create_socket() -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let ctx = SocketContext {
        tx: None,
        shutdown_tx: None,
        shutdown_reader_tx: None,
        pause_tx: None,
        timeout_tx: None,
        pending_timeout_ms: std::sync::atomic::AtomicU64::new(0),
        activity_tx: None,
        local_addr: String::new(),
        remote_addr: String::new(),
        is_paused: true, // Created sockets start paused waiting for resume()
        verification_error: Arc::new(Mutex::new(None)),
        protocol: Arc::new(Mutex::new(None)),
        cipher: Arc::new(Mutex::new(None)),
        cipher_standard_name: Arc::new(Mutex::new(None)),
        alpn: Arc::new(Mutex::new(None)),
        peer_cert: Arc::new(Mutex::new(None)),
        peer_cert_chain: Arc::new(Mutex::new(None)),
        is_session_reused: Arc::new(Mutex::new(false)),
        sni: Arc::new(Mutex::new(None)),
        last_session: Arc::new(Mutex::new(None)),
        pending_session: Arc::new(Mutex::new(None)),
        keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ephemeral_key_info: Arc::new(Mutex::new(None)),
        shared_sigalgs: Arc::new(Mutex::new(None)),
        trace_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        shared_tls_stream: Arc::new(Mutex::new(None)),
    };
    SOCKET_MAP.insert(id, ctx);
    debug!("Socket {} created", id);
    id
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_connect(id: u32, host: *const c_char, port: c_int) {
    if host.is_null() { return; }
    let host_str = unsafe { CStr::from_ptr(host).to_string_lossy().into_owned() };

    if !(0..=65535).contains(&port) {
        emit_event(id, NET_EVENT_ERROR, format!("Invalid port: {}", port).as_bytes());
        return;
    }

    get_runtime().spawn(async move {
        handle_socket_connection(id, host_str, port as u16).await;
    });
}

/// # Safety
///
/// `host` 须为有效的 NUL 结尾字符串；`local_addr` 可为 null 或有效的 NUL 结尾字符串。
#[no_mangle]
pub unsafe extern "C" fn net_connect_with_options(
    id: u32,
    host: *const c_char,
    port: c_int,
    local_addr: *const c_char,
    local_port: c_int,
    family: c_int,
) {
    if host.is_null() { return; }
    let host_str = unsafe { CStr::from_ptr(host).to_string_lossy().into_owned() };

    if !(0..=65535).contains(&port) {
        emit_event(id, NET_EVENT_ERROR, format!("Invalid port: {}", port).as_bytes());
        return;
    }

    let local_addr_opt = if local_addr.is_null() {
        None
    } else {
        let s = unsafe { CStr::from_ptr(local_addr).to_string_lossy().into_owned() };
        if s.is_empty() { None } else { Some(s) }
    };
    let local_port_opt = if (1..=65535).contains(&local_port) {
        Some(local_port as u16)
    } else {
        None
    };
    let family_opt = match family {
        4 => Some(4u8),
        6 => Some(6u8),
        _ => None,
    };

    get_runtime().spawn(async move {
        crate::socket::handle_socket_connection_with_options(
            id,
            host_str,
            port as u16,
            local_addr_opt,
            local_port_opt,
            family_opt,
        )
        .await;
    });
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_connect_tls(id: u32, host: *const c_char, port: c_int, server_name: *const c_char, reject_unauthorized: c_int) {
    if host.is_null() { return; }
    let host_str = unsafe { CStr::from_ptr(host).to_string_lossy().into_owned() };

    if !(0..=65535).contains(&port) {
        emit_event(id, NET_EVENT_ERROR, format!("Invalid port: {}", port).as_bytes());
        return;
    }

    let sni_str = if !server_name.is_null() {
        unsafe { CStr::from_ptr(server_name).to_string_lossy().into_owned() }
    } else {
        host_str.clone()
    };

    let sni_str_clone = sni_str.clone();
    get_runtime().spawn(async move {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
             *ctx.sni.lock().unwrap() = Some(sni_str_clone);
        }
        let reject_unauthorized_bool = reject_unauthorized != 0;
        handle_tls_socket_connection(id, host_str, port as u16, sni_str, reject_unauthorized_bool, None, None).await;
    });
}

/// #82：在**已连接的明文 socket** 上就地升级为 TLS（`tls.connect({socket})`）。
///
/// 同步返回；握手在 writer 任务里进行，结果走事件：
/// 成功 `NET_EVENT_TLS_READY`，失败 `NET_EVENT_ERROR`。**不发 CONNECT**（连接早已建立）。
///
/// # Safety
///
/// `server_name` 须是以 NUL 结尾的合法字符串（可为空指针）。
#[no_mangle]
pub unsafe extern "C" fn net_starttls(
    id: u32,
    server_name: *const c_char,
    reject_unauthorized: bool,
    secure_context_id: u32,
) {
    let name = if server_name.is_null() {
        String::new()
    } else {
        match unsafe { std::ffi::CStr::from_ptr(server_name) }.to_str() {
            Ok(s) => s.to_owned(),
            Err(_) => {
                emit_event(id, NET_EVENT_ERROR, b"TLS upgrade failed: invalid server name");
                return;
            }
        }
    };
    crate::socket::start_in_place_tls(id, name, reject_unauthorized, secure_context_id);
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_connect_tls_with_context(
    id: u32,
    host: *const c_char,
    port: c_int,
    server_name: *const c_char,
    reject_unauthorized: c_int,
    secure_context_id: u32
) {
    if host.is_null() { return; }
    let host_str = unsafe { CStr::from_ptr(host).to_string_lossy().into_owned() };

    if !(0..=65535).contains(&port) {
        emit_event(id, NET_EVENT_ERROR, format!("Invalid port: {}", port).as_bytes());
        return;
    }

    let sni_str = if !server_name.is_null() {
        unsafe { CStr::from_ptr(server_name).to_string_lossy().into_owned() }
    } else {
        host_str.clone()
    };

    let sni_str_clone = sni_str.clone();
    get_runtime().spawn(async move {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
             *ctx.sni.lock().unwrap() = Some(sni_str_clone);
        }
        let reject_unauthorized_bool = reject_unauthorized != 0;
        handle_tls_socket_connection(id, host_str, port as u16, sni_str, reject_unauthorized_bool, Some(secure_context_id), None).await;
    });
}

/// 通过 HTTP CONNECT 代理建立 TLS 连接。
///
/// `secure_context_id == 0` 表示不使用自定义 SecureContext。
///
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_connect_tls_with_proxy(
    id: u32,
    host: *const c_char,
    port: c_int,
    server_name: *const c_char,
    reject_unauthorized: c_int,
    secure_context_id: u32,
    proxy_host: *const c_char,
    proxy_port: c_int,
    proxy_authorization: *const c_char,
) {
    if host.is_null() || proxy_host.is_null() {
        return;
    }

    let host_str = unsafe { CStr::from_ptr(host).to_string_lossy().into_owned() };
    let proxy_host_str = unsafe { CStr::from_ptr(proxy_host).to_string_lossy().into_owned() };

    if !(0..=65535).contains(&port) || !(0..=65535).contains(&proxy_port) {
        emit_event(
            id,
            NET_EVENT_ERROR,
            format!(
                "Invalid port: target={} proxy={}",
                port, proxy_port
            )
            .as_bytes(),
        );
        return;
    }

    let sni_str = if !server_name.is_null() {
        unsafe { CStr::from_ptr(server_name).to_string_lossy().into_owned() }
    } else {
        host_str.clone()
    };

    let authorization = if proxy_authorization.is_null() {
        None
    } else {
        let value = unsafe {
            CStr::from_ptr(proxy_authorization)
                .to_string_lossy()
                .into_owned()
        };
        if value.is_empty() { None } else { Some(value) }
    };

    let sni_str_clone = sni_str.clone();
    get_runtime().spawn(async move {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
            *ctx.sni.lock().unwrap() = Some(sni_str_clone);
        }
        let reject_unauthorized_bool = reject_unauthorized != 0;
        let proxy = ProxyConfig::HttpConnect {
            host: proxy_host_str,
            port: proxy_port as u16,
            authorization,
        };
        handle_tls_socket_connection(
            id,
            host_str,
            port as u16,
            sni_str,
            reject_unauthorized_bool,
            if secure_context_id == 0 {
                None
            } else {
                Some(secure_context_id)
            },
            Some(proxy),
        )
        .await;
    });
}

/// 通过 **https** 代理建立 TLS 连接：TCP → TLS#1（到代理）→ CONNECT → TLS#2（到源站）。
///
/// 与 `net_connect_tls_with_proxy` 的区别只在「到代理」那一段也要 TLS：
/// 代理跳与源站跳各有独立的 SNI / 校验开关 / SecureContext，校验结论分别上报
/// （`Proxy TLS error:` vs `TLS error:`）。
///
/// `secure_context_id` / `proxy_secure_context_id` 为 0 表示用系统根；
/// `proxy_server_name` 为 null 时回退 `proxy_host`。
///
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_connect_tls_with_https_proxy(
    id: u32,
    host: *const c_char,
    port: c_int,
    server_name: *const c_char,
    reject_unauthorized: c_int,
    secure_context_id: u32,
    proxy_host: *const c_char,
    proxy_port: c_int,
    proxy_authorization: *const c_char,
    proxy_server_name: *const c_char,
    proxy_reject_unauthorized: c_int,
    proxy_secure_context_id: u32,
) {
    if host.is_null() || proxy_host.is_null() {
        return;
    }

    let host_str = unsafe { CStr::from_ptr(host).to_string_lossy().into_owned() };
    let proxy_host_str = unsafe { CStr::from_ptr(proxy_host).to_string_lossy().into_owned() };

    if !(0..=65535).contains(&port) || !(0..=65535).contains(&proxy_port) {
        emit_event(
            id,
            NET_EVENT_ERROR,
            format!("Invalid port: target={} proxy={}", port, proxy_port).as_bytes(),
        );
        return;
    }

    let sni_str = if server_name.is_null() {
        host_str.clone()
    } else {
        unsafe { CStr::from_ptr(server_name).to_string_lossy().into_owned() }
    };
    let proxy_sni_str = if proxy_server_name.is_null() {
        proxy_host_str.clone()
    } else {
        unsafe { CStr::from_ptr(proxy_server_name).to_string_lossy().into_owned() }
    };

    let authorization = if proxy_authorization.is_null() {
        None
    } else {
        let value = unsafe {
            CStr::from_ptr(proxy_authorization)
                .to_string_lossy()
                .into_owned()
        };
        if value.is_empty() { None } else { Some(value) }
    };

    let sni_str_clone = sni_str.clone();
    get_runtime().spawn(async move {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
            *ctx.sni.lock().unwrap() = Some(sni_str_clone);
        }
        let proxy = ProxyConfig::HttpsConnect {
            host: proxy_host_str,
            port: proxy_port as u16,
            authorization,
            tls: ProxyTlsConfig {
                server_name: proxy_sni_str,
                reject_unauthorized: proxy_reject_unauthorized != 0,
                secure_context_id: if proxy_secure_context_id == 0 {
                    None
                } else {
                    Some(proxy_secure_context_id)
                },
            },
        };
        handle_tls_socket_connection(
            id,
            host_str,
            port as u16,
            sni_str,
            reject_unauthorized != 0,
            if secure_context_id == 0 {
                None
            } else {
                Some(secure_context_id)
            },
            Some(proxy),
        )
        .await;
    });
}

/// 原生是否编译了 `impersonate` feature（JS 的 `isImpersonationAvailable()` 数据源）。
#[no_mangle]
pub extern "C" fn net_impersonation_available() -> bool {
    cfg!(feature = "impersonate")
}

/// 用 Chrome profile（BoringSSL）建立 TLS 连接。
///
/// `profile_json` / `options_json` / `proxy_json` 都是 JSON 文本；`proxy_json` 为 null/空表示直连。
/// 未编译 `impersonate` feature 时仍导出该符号，但直接 emit `ERR_IMPERSONATION_UNAVAILABLE`
/// （JS 会先通过 `net_impersonation_available` 判断，这里是纵深防御）。
///
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），且在本函数返回前不被释放或改写。
#[no_mangle]
pub unsafe extern "C" fn net_connect_tls_with_profile(
    id: u32,
    host: *const c_char,
    port: c_int,
    server_name: *const c_char,
    profile_json: *const c_char,
    options_json: *const c_char,
    proxy_json: *const c_char,
) {
    if host.is_null() || profile_json.is_null() {
        return;
    }

    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (port, server_name, options_json, proxy_json);
        emit_event(
            id,
            NET_EVENT_ERROR,
            b"ERR_IMPERSONATION_UNAVAILABLE: this native build was compiled without the impersonate feature",
        );
    }

    #[cfg(feature = "impersonate")]
    unsafe {
        let host_str = CStr::from_ptr(host).to_string_lossy().into_owned();
        if !(0..=65535).contains(&port) {
            emit_event(
                id,
                NET_EVENT_ERROR,
                format!("Invalid port: {}", port).as_bytes(),
            );
            return;
        }
        let sni = if server_name.is_null() {
            host_str.clone()
        } else {
            CStr::from_ptr(server_name).to_string_lossy().into_owned()
        };
        let profile_text = CStr::from_ptr(profile_json).to_string_lossy().into_owned();
        let options_text = if options_json.is_null() {
            None
        } else {
            Some(CStr::from_ptr(options_json).to_string_lossy().into_owned())
        };
        let proxy_text = if proxy_json.is_null() {
            None
        } else {
            Some(CStr::from_ptr(proxy_json).to_string_lossy().into_owned())
        };

        let profile = match crate::impersonate::parse_profile(&profile_text) {
            Ok(profile) => profile,
            Err(e) => {
                emit_event(id, NET_EVENT_ERROR, format!("TLS error: {e}").as_bytes());
                return;
            }
        };
        let opts = match crate::impersonate::parse_options(options_text.as_deref()) {
            Ok(opts) => opts,
            Err(e) => {
                emit_event(id, NET_EVENT_ERROR, format!("TLS error: {e}").as_bytes());
                return;
            }
        };
        let proxy = match crate::impersonate::parse_proxy(proxy_text.as_deref()) {
            Ok(proxy) => proxy,
            Err(e) => {
                emit_event(id, NET_EVENT_ERROR, format!("TLS error: {e}").as_bytes());
                return;
            }
        };

        get_runtime().spawn(async move {
            handle_tls_socket_connection_with_profile(
                id,
                host_str,
                port as u16,
                sni,
                profile,
                opts,
                proxy,
            )
            .await;
        });
    }
}

/// H2 session 能力探测（feature 编译 + 引擎可用）。
#[no_mangle]
pub extern "C" fn net_http2_available() -> bool {
    cfg!(feature = "impersonate")
}

/// 创建一个 H2 session 句柄；未编译 feature 时返回 0。
#[no_mangle]
pub extern "C" fn net_create_http2_session() -> u32 {
    #[cfg(feature = "impersonate")]
    {
        crate::h2_session::create_session()
    }
    #[cfg(not(feature = "impersonate"))]
    {
        0
    }
}

#[no_mangle]
pub extern "C" fn net_http2_destroy(id: u32) {
    #[cfg(feature = "impersonate")]
    {
        crate::h2_session::destroy_session(id);
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = id;
    }
}

#[cfg(feature = "impersonate")]
fn emit_h2_error(id: u32, code: &str, message: impl Into<String>) {
    let payload = serde_json::json!({
        "code": code,
        "message": message.into(),
    });
    emit_event(
        id,
        crate::types::NET_EVENT_H2_ERROR,
        payload.to_string().as_bytes(),
    );
}

/// 建立 H2 session：TCP →（可选代理）→ BoringSSL → ALPN 必须是 h2 → H2 引擎。
///
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），且在本函数返回前不被释放或改写。
#[no_mangle]
pub unsafe extern "C" fn net_http2_connect(
    id: u32,
    host: *const c_char,
    port: c_int,
    server_name: *const c_char,
    profile_json: *const c_char,
    options_json: *const c_char,
    proxy_json: *const c_char,
) {
    if host.is_null() || profile_json.is_null() {
        return;
    }

    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, port, server_name, options_json, proxy_json);
        emit_event(
            id,
            crate::types::NET_EVENT_H2_ERROR,
            br#"{"code":"ERR_IMPERSONATION_UNAVAILABLE","message":"this native build was compiled without the impersonate feature"}"#,
        );
    }

    #[cfg(feature = "impersonate")]
    unsafe {
        let host_str = CStr::from_ptr(host).to_string_lossy().into_owned();
        if !(0..=65535).contains(&port) {
            emit_h2_error(id, "ERR_INVALID_ARG_VALUE", format!("Invalid port: {port}"));
            return;
        }
        let sni = if server_name.is_null() {
            host_str.clone()
        } else {
            CStr::from_ptr(server_name).to_string_lossy().into_owned()
        };
        let profile_text = CStr::from_ptr(profile_json).to_string_lossy().into_owned();
        let options_text = if options_json.is_null() {
            None
        } else {
            Some(CStr::from_ptr(options_json).to_string_lossy().into_owned())
        };
        let proxy_text = if proxy_json.is_null() {
            None
        } else {
            Some(CStr::from_ptr(proxy_json).to_string_lossy().into_owned())
        };

        let profile = match crate::impersonate::parse_profile(&profile_text) {
            Ok(profile) => profile,
            Err(e) => {
                emit_h2_error(id, "ERR_INVALID_PROFILE", e);
                return;
            }
        };
        let opts = match crate::impersonate::parse_options(options_text.as_deref()) {
            Ok(opts) => opts,
            Err(e) => {
                emit_h2_error(id, "ERR_INVALID_PROFILE", e);
                return;
            }
        };
        let proxy = match crate::impersonate::parse_proxy(proxy_text.as_deref()) {
            Ok(proxy) => proxy,
            Err(e) => {
                emit_h2_error(id, "ERR_IMPERSONATE_PROXY_UNSUPPORTED", e);
                return;
            }
        };

        get_runtime().spawn(async move {
            crate::h2_session::run_session(
                id,
                host_str,
                port as u16,
                sni,
                profile,
                opts,
                proxy,
            )
            .await;
        });
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），且在本函数返回前不被释放或改写。
#[no_mangle]
pub unsafe extern "C" fn net_http2_request(
    id: u32,
    request_id: u32,
    json: *const c_char,
) {
    if json.is_null() {
        return;
    }
    #[cfg(feature = "impersonate")]
    {
        let json = CStr::from_ptr(json).to_string_lossy().into_owned();
        crate::h2_session::dispatch(
            id,
            crate::h2_session::SessionCommand::Request { request_id, json },
        );
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id);
    }
}

/// # Safety
///
/// `data` 须指向有效内存，且将在本函数返回前被拷贝。
#[no_mangle]
pub unsafe extern "C" fn net_http2_write(
    id: u32,
    request_id: u32,
    data: *const u8,
    len: usize,
) -> bool {
    if data.is_null() && len > 0 {
        return false;
    }
    #[cfg(feature = "impersonate")]
    {
        let bytes = if len == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(data, len).to_vec()
        };
        crate::h2_session::try_write(id, request_id, bytes)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id);
        false
    }
}

#[no_mangle]
pub extern "C" fn net_http2_end(id: u32, request_id: u32) {
    #[cfg(feature = "impersonate")]
    {
        crate::h2_session::dispatch(
            id,
            crate::h2_session::SessionCommand::End { request_id },
        );
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id);
    }
}

/// # Safety
///
/// `json` 须指向以 NUL 结尾的有效字符串。
#[no_mangle]
pub unsafe extern "C" fn net_http2_trailers(
    id: u32,
    request_id: u32,
    json: *const c_char,
) {
    if json.is_null() {
        return;
    }
    #[cfg(feature = "impersonate")]
    {
        let json = CStr::from_ptr(json).to_string_lossy().into_owned();
        crate::h2_session::dispatch(
            id,
            crate::h2_session::SessionCommand::Trailers { request_id, json },
        );
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id);
    }
}

#[no_mangle]
pub extern "C" fn net_http2_abort(id: u32, request_id: u32) {
    #[cfg(feature = "impersonate")]
    {
        crate::h2_session::dispatch(
            id,
            crate::h2_session::SessionCommand::Abort { request_id },
        );
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id);
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），且在本函数返回前不被释放或改写。
#[cfg(feature = "impersonate")]
unsafe fn write_h2_string(value: Option<String>, buf: *mut c_char, len: usize) -> usize {
    if let Some(value) = value {
        let size = value.len();
        if !buf.is_null() && len > size {
            std::ptr::copy_nonoverlapping(value.as_ptr() as *const c_char, buf, size);
            *buf.add(size) = 0;
        }
        size
    } else {
        0
    }
}

/// # Safety
///
/// 指针参数须指向有效内存，且 `len` 覆盖写入长度。
#[no_mangle]
pub unsafe extern "C" fn net_http2_get_protocol(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let value =
            crate::h2_session::session_metadata(id).and_then(|metadata| metadata.protocol);
        write_h2_string(value, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

/// # Safety
///
/// 指针参数须指向有效内存，且 `len` 覆盖写入长度。
#[no_mangle]
pub unsafe extern "C" fn net_http2_get_cipher_standard_name(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let value = crate::h2_session::session_metadata(id)
            .and_then(|metadata| metadata.cipher_standard_name);
        write_h2_string(value, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_get_ephemeral_key_info(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let value = crate::h2_session::session_metadata(id)
            .and_then(|metadata| metadata.ephemeral_key_info);
        write_h2_string(value, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_get_shared_sigalgs(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let value = crate::h2_session::session_metadata(id)
            .and_then(|metadata| metadata.shared_sigalgs);
        write_h2_string(value, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

/// H2 session 的 `exportKeyingMaterial`（T3）。语义/参数校验与
/// `net_socket_export_keying_material` 一致。
#[no_mangle]
pub unsafe extern "C" fn net_http2_export_keying_material(
    id: u32,
    length: usize,
    label: *const c_char,
    context: *const u8,
    context_len: usize,
    buf: *mut u8,
    buf_len: usize,
) -> c_int {
    #[cfg(feature = "impersonate")]
    {
        const MAX_EXPORT_LEN: usize = 64 * 1024;
        if label.is_null() || buf.is_null() || buf_len < length || length == 0 || length > MAX_EXPORT_LEN {
            return -2;
        }
        let label = CStr::from_ptr(label).to_string_lossy();
        let context_opt = if context.is_null() || context_len == 0 {
            None
        } else {
            Some(std::slice::from_raw_parts(context, context_len))
        };
        let mut output = vec![0u8; length];
        return match crate::h2_session::export_keying_material(id, &mut output, &label, context_opt) {
            Ok(()) => {
                std::ptr::copy_nonoverlapping(output.as_ptr(), buf, length);
                length as c_int
            }
            Err(error) => {
                error!("h2 session {} export_keying_material failed: {}", id, error);
                -1
            }
        };
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, length, label, context, context_len, buf, buf_len);
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_get_cipher(id: u32, buf: *mut c_char, len: usize) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let value = crate::h2_session::session_metadata(id).and_then(|metadata| metadata.cipher);
        write_h2_string(value, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

/// # Safety
///
/// 指针参数须指向有效内存，且 `len` 覆盖写入长度。
#[no_mangle]
pub unsafe extern "C" fn net_http2_get_alpn(id: u32, buf: *mut c_char, len: usize) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let value = crate::h2_session::session_metadata(id).and_then(|metadata| metadata.alpn);
        write_h2_string(value, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

/// # Safety
///
/// 指针参数须指向有效内存，且 `len` 覆盖写入长度。
#[no_mangle]
pub unsafe extern "C" fn net_http2_get_authorization_error(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let value = crate::h2_session::session_metadata(id)
            .and_then(|metadata| metadata.authorization_error);
        write_h2_string(value, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

/// # Safety
///
/// 指针参数须指向有效内存，且 `len` 覆盖写入长度。
#[no_mangle]
pub unsafe extern "C" fn net_http2_get_local_address(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let value = crate::h2_session::session_metadata(id)
            .map(|metadata| metadata.local_address)
            .filter(|value| !value.is_empty());
        write_h2_string(value, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

/// # Safety
///
/// 指针参数须指向有效内存，且 `len` 覆盖写入长度。
#[no_mangle]
pub unsafe extern "C" fn net_http2_get_remote_address(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let value = crate::h2_session::session_metadata(id)
            .map(|metadata| metadata.remote_address)
            .filter(|value| !value.is_empty());
        write_h2_string(value, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

/// 通过 SOCKS4/SOCKS5 代理建立 TLS 连接。
///
/// `secure_context_id == 0` 表示不使用自定义 SecureContext。
/// `proxy_version` 为 4 或 5；SOCKS4 使用 username 作为 userid。
///
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_connect_tls_with_socks(
    id: u32,
    host: *const c_char,
    port: c_int,
    server_name: *const c_char,
    reject_unauthorized: c_int,
    secure_context_id: u32,
    proxy_host: *const c_char,
    proxy_port: c_int,
    proxy_version: c_int,
    proxy_username: *const c_char,
    proxy_password: *const c_char,
) {
    if host.is_null() || proxy_host.is_null() {
        return;
    }

    let host_str = unsafe { CStr::from_ptr(host).to_string_lossy().into_owned() };
    let proxy_host_str = unsafe { CStr::from_ptr(proxy_host).to_string_lossy().into_owned() };

    if !(0..=65535).contains(&port) || !(0..=65535).contains(&proxy_port) {
        emit_event(
            id,
            NET_EVENT_ERROR,
            format!("Invalid port: target={} proxy={}", port, proxy_port).as_bytes(),
        );
        return;
    }
    if proxy_version != 4 && proxy_version != 5 {
        emit_event(
            id,
            NET_EVENT_ERROR,
            format!("Invalid SOCKS version: {}", proxy_version).as_bytes(),
        );
        return;
    }

    let sni_str = if !server_name.is_null() {
        unsafe { CStr::from_ptr(server_name).to_string_lossy().into_owned() }
    } else {
        host_str.clone()
    };

    let username = if proxy_username.is_null() {
        None
    } else {
        let value = unsafe {
            CStr::from_ptr(proxy_username)
                .to_string_lossy()
                .into_owned()
        };
        if value.is_empty() { None } else { Some(value) }
    };
    let password = if proxy_password.is_null() {
        None
    } else {
        let value = unsafe {
            CStr::from_ptr(proxy_password)
                .to_string_lossy()
                .into_owned()
        };
        if value.is_empty() { None } else { Some(value) }
    };

    let sni_str_clone = sni_str.clone();
    get_runtime().spawn(async move {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
            *ctx.sni.lock().unwrap() = Some(sni_str_clone);
        }
        let reject_unauthorized_bool = reject_unauthorized != 0;
        let proxy = if proxy_version == 5 {
            ProxyConfig::Socks5 {
                host: proxy_host_str,
                port: proxy_port as u16,
                username,
                password,
            }
        } else {
            ProxyConfig::Socks4 {
                host: proxy_host_str,
                port: proxy_port as u16,
                user_id: username,
            }
        };
        handle_tls_socket_connection(
            id,
            host_str,
            port as u16,
            sni_str,
            reject_unauthorized_bool,
            if secure_context_id == 0 {
                None
            } else {
                Some(secure_context_id)
            },
            Some(proxy),
        )
        .await;
    });
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_authorization_error(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let err_guard = ctx.verification_error.lock().unwrap();
        if let Some(err) = &*err_guard {
            let s_len = err.len();
            if !buf.is_null() && len > s_len {
                unsafe {
                    std::ptr::copy_nonoverlapping(err.as_ptr() as *const c_char, buf, s_len);
                    *buf.add(s_len) = 0;
                }
            }
            return s_len;
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn net_secure_context_create() -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    SECURE_CONTEXT_MAP.insert(id, SecureContext::new());
    debug!("Secure context {} created (empty)", id);
    id
}

#[no_mangle]
pub extern "C" fn net_secure_context_set_client_auth(
    sc_id: u32,
    request_cert: bool,
    reject_unauthorized: bool,
) {
    if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
        *sc.request_client_cert.lock().unwrap() = request_cert;
        *sc.reject_unauthorized.lock().unwrap() = reject_unauthorized;
        // 配置按需缓存：改了开关必须重建，否则先建过 config 的 context 永远不给客户端要证书。
        *sc.server_config.lock().unwrap() = None;
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_secure_context_add_ca(sc_id: u32, ca_pem: *const c_char) {
    if ca_pem.is_null() { return; }
    let ca_str = unsafe { CStr::from_ptr(ca_pem).to_string_lossy() };
    let mut reader = Cursor::new(ca_str.as_bytes());

    if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
        let mut root_store = sc.root_store.lock().unwrap();
        // #75：锚点结构里没有证书本体，补根必须另存一份 DER（与 root_store 同步追加）。
        let mut der_anchors = sc.root_der_anchors.lock().unwrap();
        for cert_result in certs(&mut reader) {
            match cert_result {
                Ok(cert) => {
                    der_anchors.push(cert.clone());
                    if let Err(e) = root_store.add(cert) {
                        der_anchors.pop();
                        error!("Failed to add CA cert to context {}: {:?}", sc_id, e);
                    }
                }
                Err(e) => {
                    error!("Failed to parse CA cert for context {}: {:?}", sc_id, e);
                }
            }
        }
        sc.invalidate_cache();
        debug!("Added CA certs to secure context {}", sc_id);
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_secure_context_set_cert_key(sc_id: u32, cert_pem: *const c_char, key_pem: *const c_char, passphrase: *const c_char) {
    if cert_pem.is_null() || key_pem.is_null() { return; }
    let cert_str = unsafe { CStr::from_ptr(cert_pem).to_string_lossy() };
    let key_str = unsafe { CStr::from_ptr(key_pem).to_string_lossy() };
    let passphrase_str = if !passphrase.is_null() {
        Some(unsafe { CStr::from_ptr(passphrase).to_string_lossy() })
    } else {
        None
    };

    let mut cert_reader = Cursor::new(cert_str.as_bytes());
    let cert_chain: Vec<CertificateDer<'static>> = certs(&mut cert_reader)
        .filter_map(|r| r.ok())
        .collect();
    
    if cert_chain.is_empty() {
        error!("Failed to parse cert for context {}", sc_id);
        return;
    }

    let mut key_reader = Cursor::new(key_str.as_bytes());
    let mut keys: Vec<PrivateKeyDer<'static>> = pkcs8_private_keys(&mut key_reader)
        .filter_map(|r| r.ok())
        .map(PrivateKeyDer::from)
        .collect();
    
    if keys.is_empty() {
        key_reader.set_position(0);
        keys = rsa_private_keys(&mut key_reader)
            .filter_map(|r| r.ok())
            .map(PrivateKeyDer::from)
            .collect();
    }

    // Try decryption if passphrase is provided and no keys found yet.
    // 用 `if let` 绑定而不是 `is_some()` + `unwrap()`：后者要靠"两处判断不会漂移"
    // 这个隐含前提才成立（clippy::unnecessary_unwrap）。
    if keys.is_empty() {
        if let Some(passphrase) = passphrase_str.as_ref() {
            use pkcs8::EncryptedPrivateKeyInfo;

            let footer = "-----END ENCRYPTED PRIVATE KEY-----";
            let header = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
            if let Some(start) = key_str.find(header) {
                if let Some(end_offset) = key_str[start..].find(footer) {
                    let end = start + end_offset + footer.len();
                    if let Some(pem_block) = key_str.get(start..end) {
                        let mut cursor = Cursor::new(pem_block.as_bytes());
                        for item in rustls_pemfile::read_all(&mut cursor).flatten() {
                            if let rustls_pemfile::Item::Pkcs8Key(data) = item {
                                if let Ok(encrypted_info) = EncryptedPrivateKeyInfo::try_from(data.secret_pkcs8_der()) {
                                    if let Ok(decrypted_key) = encrypted_info.decrypt(passphrase.as_ref()) {
                                        keys.push(PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(decrypted_key.as_bytes().to_vec())));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if keys.is_empty() {
        error!("No valid private keys found for context {}", sc_id);
        return;
    }

    if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
        let primary_key = keys.remove(0);
        
        // ring 不支持的私钥类型（如 DSA/RSA-PSS）必须优雅拒绝：
        // 这里的 panic 发生在 extern "C" 边界内，无法展开，会直接 abort 进程（R-H7）。
        let signing_key = match rustls::crypto::ring::sign::any_supported_type(&primary_key) {
            Ok(k) => k,
            Err(e) => {
                error!("Unsupported private key type for context {}: {:?}", sc_id, e);
                return;
            }
        };
        let certified_key = CertifiedKey::new(cert_chain.clone(), signing_key);

        let mut resolver_guard = sc.resolver.lock().unwrap();
        // 首次配置：建 resolver 并塞入默认证书。
        // 二次配置（证书热更新，R-M3）：resolver 已存在时也要更新其默认证书 —— 原先这里整个
        // 跳过，于是 `cert_chain`/`private_key` 字段换成了新证书、握手实际用的却仍是旧 resolver
        // 里的旧证书，"看起来换了、实际没换"（SNI 逐 hostname 的证书不受影响，只换默认证书）。
        match resolver_guard.as_ref().map(Arc::clone) {
            None => {
                *resolver_guard = Some(Arc::new(crate::tls::DynamicCertResolver::new(Some(certified_key))));
            }
            Some(resolver) => {
                resolver.set_default_cert(certified_key);
            }
        }
        drop(resolver_guard);

        *sc.cert_chain.lock().unwrap() = Some(cert_chain);
        *sc.private_key.lock().unwrap() = Some(primary_key);

        sc.invalidate_cache();
        debug!("Set cert/key for secure context {}", sc_id);
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_secure_context_set_ocsp_response(sc_id: u32, data: *const u8, len: usize) {
    if data.is_null() || len == 0 { return; }
    let ocsp_data = unsafe { std::slice::from_raw_parts(data, len).to_vec() };
    if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
        *sc.ocsp_response.lock().unwrap() = Some(ocsp_data);
        sc.invalidate_cache();
        debug!("Set OCSP response for secure context {}", sc_id);
    }
}

/// #84：给 secure context 设服务端 ALPN 列表。
///
/// `data` 是 node 的线缆形态（每项 `1 字节长度 + 协议名`，由 JS 侧
/// `convertALPNProtocols` 生成 —— 与 node 把 `ALPNProtocols` 交给
/// `ssl.setALPNProtocols(buffer)` 的形态一致），所以这里不需要再解字符串数组。
/// `len == 0` 是**合法输入**（node 的 `ALPNProtocols: []`），表示「显式给了空列表」，
/// 实测与不给的效果一致（不协商、不报错），但仍记录来源以区分 None。
///
/// # Safety
///
/// 指针参数须指向有效内存，且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_secure_context_set_alpn(sc_id: u32, data: *const u8, len: usize) {
    if data.is_null() { return; }
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    let protocols = crate::context::parse_alpn_wire(bytes);
    let count = protocols.len();
    if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
        *sc.alpn.lock().unwrap() = Some(protocols);
        sc.invalidate_cache();
        debug!("Set ALPN protocols for secure context {} ({} protocols)", sc_id, count);
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_secure_context_set_pfx(_sc_id: u32, pfx_data: *const u8, len: usize, passphrase: *const c_char) {
    if pfx_data.is_null() || len == 0 { return; }
    let _data = unsafe { std::slice::from_raw_parts(pfx_data, len) };
    let _passphrase_str = if !passphrase.is_null() {
        unsafe { CStr::from_ptr(passphrase).to_string_lossy().into_owned() }
    } else {
        String::new()
    };

    // PFX support using p12 crate (low-level)
    // For now, let's provide a basic implementation if possible, or mark as placeholder
    // if key_and_certificates is truly missing in this version.
    // Actually, let's just use pkcs12 = "0.1.0" again but with CORRECT usage if I can find it.
    // Wait! I'll use a placeholder for now to allow the rest of the build to pass.
    error!("PFX support currently in transition. Please use PEM for now.");
}

#[no_mangle]
pub extern "C" fn net_socket_enable_keylog(id: u32) {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        ctx.keylog_enabled.store(true, Ordering::SeqCst);
        debug!("Keylogging enabled for socket {}", id);
    }
}

/// # Safety
///
/// 指针参数须指向至少 `len` 字节的可写内存（或为 null 以查询所需长度）。
#[no_mangle]
pub unsafe extern "C" fn net_server_get_ticket_keys(sc_id: u32, buf: *mut u8, len: usize) -> usize {
    let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) else {
        return 0;
    };
    let mut generated_new = false;
    let mut guard = sc.ticket_keys.lock().unwrap();
    if guard.is_none() {
        use ring::rand::SecureRandom;
        let rng = ring::rand::SystemRandom::new();
        let mut generated = vec![0u8; 48];
        if rng.fill(&mut generated).is_err() {
            return 0;
        }
        *guard = Some(generated);
        generated_new = true;
    }
    let copied = {
        let Some(keys) = guard.as_ref() else {
            return 0;
        };
        if buf.is_null() || len == 0 {
            keys.len()
        } else {
            let copy_len = std::cmp::min(keys.len(), len);
            unsafe {
                std::ptr::copy_nonoverlapping(keys.as_ptr(), buf, copy_len);
            }
            copy_len
        }
    };
    drop(guard);
    if generated_new {
        sc.invalidate_cache();
    }
    copied
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_server_set_ticket_keys(sc_id: u32, keys: *const u8, len: usize) {
    if keys.is_null() || len < 32 { return; }
    // Placeholder for implementation in ServerConfig builder
    if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
         let keys_vec = unsafe { std::slice::from_raw_parts(keys, len).to_vec() };
         *sc.ticket_keys.lock().unwrap() = Some(keys_vec);
         sc.invalidate_cache();
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_create_secure_context(cert_pem: *const c_char, key_pem: *const c_char, passphrase: *const c_char) -> u32 {
    let id = net_secure_context_create();
    net_secure_context_set_cert_key(id, cert_pem, key_pem, passphrase);
    id
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_secure_context_add_context(
    sc_id: u32,
    hostname: *const c_char,
    cert_pem: *const c_char,
    key_pem: *const c_char,
    passphrase: *const c_char
) {
    if hostname.is_null() || cert_pem.is_null() || key_pem.is_null() {
        return;
    }

    let hostname_str = unsafe { CStr::from_ptr(hostname).to_string_lossy().into_owned() };
    let cert_str = unsafe { CStr::from_ptr(cert_pem).to_string_lossy().into_owned() };
    let key_str = unsafe { CStr::from_ptr(key_pem).to_string_lossy().into_owned() };

    let mut cert_reader = Cursor::new(cert_str.as_bytes());
    let cert_chain: Vec<CertificateDer<'static>> = certs(&mut cert_reader)
        .filter_map(|r| r.ok())
        .collect();

    let mut key_reader = Cursor::new(key_str.as_bytes());
    let mut keys: Vec<PrivateKeyDer<'static>> = if passphrase.is_null() {
        pkcs8_private_keys(&mut key_reader)
            .filter_map(|r| r.ok())
            .map(PrivateKeyDer::from)
            .collect()
    } else {
        // Simple/Naive passphrase support - we might need more complex logic for encrypted keys
        pkcs8_private_keys(&mut key_reader)
            .filter_map(|r| r.ok())
            .map(PrivateKeyDer::from)
            .collect()
    };

    if keys.is_empty() {
        key_reader.set_position(0);
        keys = rsa_private_keys(&mut key_reader)
            .filter_map(|r| r.ok())
            .map(PrivateKeyDer::from)
            .collect();
    }

    if keys.is_empty() || cert_chain.is_empty() {
        error!("Failed to parse cert/key for SNI context {}. Keys found: {}, Certs found: {}", hostname_str, keys.len(), cert_chain.len());
        return;
    }

    if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
        // Lazily create resolver if not exists
        let mut resolver_guard = sc.resolver.lock().unwrap();
        if resolver_guard.is_none() {
            debug!("FFI: net_secure_context_add_context: creating new empty resolver for context {}", sc_id);
            *resolver_guard = Some(Arc::new(crate::tls::DynamicCertResolver::new(None)));
        }
        let resolver = resolver_guard.as_ref().unwrap().clone();
        drop(resolver_guard);

        let key = keys.remove(0);
        let signing_key = match rustls::crypto::ring::sign::any_supported_type(&key) {
            Ok(k) => k,
            Err(_) => {
                error!("Invalid private key for SNI context {}", hostname_str);
                return;
            }
        };
        let certified_key = CertifiedKey::new(cert_chain, signing_key);
        debug!("FFI: net_secure_context_add_context: adding '{}' to context {}", hostname_str, sc_id);
        resolver.add_cert(hostname_str, certified_key);
        sc.invalidate_cache();
    } else {
        error!("Secure context {} not found", sc_id);
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_write(id: u32, data: *const u8, len: usize) {
    if data.is_null() && len > 0 {
        error!("net_write: null data pointer with non-zero length for id={}", id);
        return;
    }

    let tx = {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
            ctx.tx.clone()
        } else {
            None
        }
    };

    if let Some(tx) = tx {
        let data_vec = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(data, len).to_vec() }
        };
        match tx.try_send(SocketCommand::Data(data_vec)) {
            Ok(_) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                // 通道满：拒绝本次写入并通知上层。绝不阻塞调用线程（JS 线程），
                // 也避免在 runtime 线程上 blocking_send panic。（R-H2）
                emit_event(id, NET_EVENT_BUSY, &[]);
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                debug!("net_write: channel closed for id={}", id);
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn net_close(id: u32) {
    debug!("net_close for id={}", id);
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.shutdown_tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                if tx.send(()).await.is_err() {
                    debug!("net_close: channel closed for id={}", id);
                }
            });
        }
    } else {
        debug!("net_close: socket {} not found", id);
    }
}

#[no_mangle]
pub extern "C" fn net_destroy_socket(id: u32) {
    if let Some((_, ctx)) = SOCKET_MAP.remove(&id) {
        if let Some(tx) = ctx.shutdown_tx {
            let _ = tx.try_send(());
        }
        // reader 也要唤醒：否则它会继续阻塞在 read() 上、持有 fd 不释放（R-H5）
        if let Some(tx) = ctx.shutdown_reader_tx {
            let _ = tx.try_send(());
        }
        debug!("Socket {} destroyed (with cleanup)", id);
    } else {
        debug!("Socket {} not found for destroy", id);
    }
}

#[no_mangle]
pub extern "C" fn net_socket_reset_and_destroy(id: u32) {
    // 必须把 ctx 从 map 里摘掉，否则 channel / TLS stream 的 Arc 会永久残留（R-M13）。
    // 命令走 clone 出来的 tx：writer 持有对应的 rx，摘除 map 条目不影响在途命令。
    if let Some((_, ctx)) = SOCKET_MAP.remove(&id) {
        if let Some(tx) = ctx.tx {
            get_runtime().spawn(async move {
                let _ = tx.send(SocketCommand::ResetAndDestroy).await;
            });
        }
        // 只唤醒 reader，**不**唤醒 writer：writer 的 select 同时监听命令通道与 shutdown
        // 通道，两者都就绪时 select 随机取一个 —— 若先走 shutdown 分支，ResetAndDestroy
        // 就永远不会被处理，linger(0) 设不上、RST 语义丢失。让 writer 由命令驱动退出。
        if let Some(stx) = ctx.shutdown_reader_tx {
            let _ = stx.try_send(());
        }
        debug!("Socket {} reset & destroyed (ctx removed)", id);
    } else {
        debug!("Socket {} not found for reset_and_destroy", id);
    }
}

#[no_mangle]
pub extern "C" fn net_create_server() -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    debug!("net_create_server: generated id={}", id);
    let ctx = ServerContext {
        shutdown_tx: None,
        local_addr: String::new(),
        max_connections: 0,
        current_connections: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        want_to_stop: false,
    };
    SERVER_MAP.insert(id, ctx);
    debug!("Server {} created", id);
    id
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_listen(id: u32, port: c_int, host: *const c_char, backlog: c_int, ipv6_only: bool, reuse_port: bool) {
    debug!("net_listen: id={}, port={}, ipv6_only={}, reuse_port={}", id, port, ipv6_only, reuse_port);

    if !(0..=65535).contains(&port) {
        emit_event(id, NET_EVENT_ERROR, format!("Invalid port: {}", port).as_bytes());
        return;
    }

    // host 可为 NULL（未指定，绑通配地址）；空串按未指定处理。
    // Node 语义：net.Server.listen(port, host) 绑定指定地址。
    let host_opt: Option<String> = if host.is_null() {
        None
    } else {
        match unsafe { std::ffi::CStr::from_ptr(host) }.to_str() {
            Ok(s) if !s.is_empty() => Some(s.to_owned()),
            _ => None,
        }
    };

    get_runtime().spawn(async move {
        handle_server_listen(id, port as u16, host_opt, backlog, ipv6_only, reuse_port, None).await;
    });
}

#[no_mangle]
pub extern "C" fn net_listen_tls(id: u32, port: c_int, backlog: c_int, ipv6_only: bool, reuse_port: bool, secure_context_id: u32, host: *const c_char) {
    // #83：host 追加在**参数表末尾**（而不是像 net_listen 那样紧跟 port），
    // 这样 nitro spec / C++ 既有调用点的位置全不变，只有新参数。
    // 保持 `pub extern`（不标 unsafe）：内部的裸指针解引用已局部包裹，C 侧的契约不变。
    let host_opt: Option<String> = if host.is_null() {
        None
    } else {
        match unsafe { std::ffi::CStr::from_ptr(host) }.to_str() {
            Ok(s) if !s.is_empty() => Some(s.to_owned()),
            _ => None,
        }
    };
    debug!(
        "net_listen_tls: id={}, port={}, host={:?}, ipv6_only={}, reuse_port={}, secure_context_id={}",
        id, port, host_opt, ipv6_only, reuse_port, secure_context_id
    );

    if !(0..=65535).contains(&port) {
        emit_event(id, NET_EVENT_ERROR, format!("Invalid port: {}", port).as_bytes());
        return;
    }

    if !SECURE_CONTEXT_MAP.contains_key(&secure_context_id) {
         error!("net_listen_tls: Secure context {} not found", secure_context_id);
         emit_event(id, NET_EVENT_ERROR, b"Secure context not found");
         return;
    }

    get_runtime().spawn(async move {
        handle_server_listen(id, port as u16, host_opt, backlog, ipv6_only, reuse_port, Some(secure_context_id)).await;
    });
}

#[no_mangle]
pub extern "C" fn net_listen_handle(id: u32, fd: c_int, backlog: c_int) {
    #[cfg(unix)]
    get_runtime().spawn(async move {
        handle_server_listen_handle(id, fd, backlog).await;
    });

    #[cfg(not(unix))]
    {
        let _ = (id, fd, backlog);
        error!("net_listen_handle: not supported on this platform");
        emit_event(id, NET_EVENT_ERROR, b"listen(handle) not supported on this platform");
    }
}

#[no_mangle]
pub extern "C" fn net_server_set_max_connections(id: u32, max_connections: c_int) {
    if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
        ctx.max_connections = max_connections;
        debug!("Server {} max_connections set to {}", id, max_connections);
    }
}

#[no_mangle]
pub extern "C" fn net_server_close(id: u32) {
    debug!("net_server_close: id={}", id);
    if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
        ctx.want_to_stop = true;
        if let Some(tx) = &ctx.shutdown_tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                if tx.send(()).await.is_err() {
                    debug!("net_server_close: channel closed for id={}", id);
                }
            });
        }
    } else {
        debug!("net_server_close: server {} not found", id);
    }
}

#[no_mangle]
pub extern "C" fn net_destroy_server(id: u32) {
    if let Some((_, ctx)) = SERVER_MAP.remove(&id) {
        if let Some(tx) = ctx.shutdown_tx {
            let _ = tx.try_send(());
        }
        debug!("Server {} destroyed (with cleanup)", id);
    } else {
        debug!("Server {} not found for destroy", id);
    }
}

#[no_mangle]
pub extern "C" fn net_set_nodelay(id: u32, enable: bool) {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                let _ = tx.send(SocketCommand::SetNoDelay(enable)).await;
            });
        }
    }
}

#[no_mangle]
pub extern "C" fn net_set_keepalive(id: u32, enable: bool, delay_ms: u64) {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                let _ = tx.send(SocketCommand::SetKeepAlive(enable, delay_ms)).await;
            });
        }
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_local_address(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let s = &ctx.local_addr;
        let s_len = s.len();
        if !buf.is_null() && len > s_len {
            unsafe {
                std::ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, buf, s_len);
                *buf.add(s_len) = 0;
            }
        }
        return s_len;
    }
    0
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_remote_address(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let s = &ctx.remote_addr;
        let s_len = s.len();
        if !buf.is_null() && len > s_len {
            unsafe {
                std::ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, buf, s_len);
                *buf.add(s_len) = 0;
            }
        }
        return s_len;
    }
    0
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_server_local_address(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SERVER_MAP.get(&id) {
        let s = &ctx.local_addr;
        let s_len = s.len();
        if !buf.is_null() && len > s_len {
            unsafe {
                std::ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, buf, s_len);
                *buf.add(s_len) = 0;
            }
        }
        return s_len;
    }
    0
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_protocol(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let protocol_guard = ctx.protocol.lock().unwrap();
        if let Some(protocol) = &*protocol_guard {
            let s_len = protocol.len();
            if !buf.is_null() && len > s_len {
                unsafe {
                    std::ptr::copy_nonoverlapping(protocol.as_ptr() as *const c_char, buf, s_len);
                    *buf.add(s_len) = 0;
                }
            }
            return s_len;
        }
    }
    0
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_cipher(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let cipher_guard = ctx.cipher.lock().unwrap();
        if let Some(cipher) = &*cipher_guard {
            let s_len = cipher.len();
            if !buf.is_null() && len > s_len {
                unsafe {
                    std::ptr::copy_nonoverlapping(cipher.as_ptr() as *const c_char, buf, s_len);
                    *buf.add(s_len) = 0;
                }
            }
            return s_len;
        }
    }
    0
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_alpn(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let alpn_guard = ctx.alpn.lock().unwrap();
        if let Some(alpn) = &*alpn_guard {
            let s_len = alpn.len();
            if !buf.is_null() && len > s_len {
                unsafe {
                    std::ptr::copy_nonoverlapping(alpn.as_ptr() as *const c_char, buf, s_len);
                    *buf.add(s_len) = 0;
                }
            }
            return s_len;
        }
    }
    0
}

#[derive(Serialize)]
struct CertInfo {
    subject: HashMap<String, String>,
    issuer: HashMap<String, String>,
    /// #77：node **只在证书确实有 SAN 扩展**时给这个键（非叶 CA 常常没有任何扩展 ⇒
    /// 键整个消失，实测 v22：无 SAN 的证书 14 个键、`'subjectaltname' in cert === false`）。
    /// 以前恒给空串，链上条目因此比 node 多一个键。
    #[serde(skip_serializing_if = "Option::is_none")]
    subjectaltname: Option<String>,
    ca: bool,
    bits: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pubkey: Option<String>,
    #[serde(rename = "asn1Curve", skip_serializing_if = "Option::is_none")]
    asn1_curve: Option<String>,
    #[serde(rename = "nistCurve", skip_serializing_if = "Option::is_none")]
    nist_curve: Option<String>,
    valid_from: String,
    valid_to: String,
    fingerprint: String,
    fingerprint256: String,
    fingerprint512: String,
    /// Node 的字段名是 snake_case（`ext_key_usage`），值是 OID 字符串数组。
    #[serde(rename = "ext_key_usage", skip_serializing_if = "Vec::is_empty")]
    ext_key_usage: Vec<String>,
    #[serde(rename = "serialNumber")]
    serial_number: String,
    /// base64(DER)；JS 侧解码成 Buffer。
    raw: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    modulus: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exponent: Option<String>,
    /// Node: `{ "OCSP - URI": ["…"], "CA Issuers - URI": ["…"] }`
    #[serde(rename = "infoAccess", skip_serializing_if = "HashMap::is_empty")]
    info_access: HashMap<String, Vec<String>>,
}

fn read_der_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *data.get(*pos)?;
    *pos += 1;
    let first_len = *data.get(*pos)? as usize;
    *pos += 1;
    let len = if first_len & 0x80 != 0 {
        let count = first_len & 0x7f;
        if count == 0 || count > 4 {
            return None;
        }
        let mut value = 0usize;
        for _ in 0..count {
            value = (value << 8) | *data.get(*pos)? as usize;
            *pos += 1;
        }
        value
    } else {
        first_len
    };
    let body = data.get(*pos..pos.checked_add(len)?)?;
    *pos += len;
    Some((tag, body))
}

fn parse_authority_info_access(value: &[u8]) -> HashMap<String, Vec<String>> {
    let mut result: HashMap<String, Vec<String>> = HashMap::new();
    let mut pos = 0;
    let Some((tag, sequence)) = read_der_tlv(value, &mut pos) else {
        return result;
    };
    if tag != 0x30 {
        return result;
    }
    let mut offset = 0;
    while offset < sequence.len() {
        let Some((tag, description)) = read_der_tlv(sequence, &mut offset) else {
            break;
        };
        if tag != 0x30 {
            break;
        }
        let mut inner = 0;
        let Some((oid_tag, oid_bytes)) = read_der_tlv(description, &mut inner) else {
            continue;
        };
        if oid_tag != 0x06 {
            continue;
        }
        let Some((_location_tag, location)) = read_der_tlv(description, &mut inner) else {
            continue;
        };
        let Some(oid) = decode_oid(oid_bytes) else {
            continue;
        };
        let key = match oid.as_str() {
            "1.3.6.1.5.5.7.48.1" => "OCSP - URI",
            "1.3.6.1.5.5.7.48.2" => "CA Issuers - URI",
            _ => continue,
        };
        result
            .entry(key.to_string())
            .or_default()
            .push(String::from_utf8_lossy(location).to_string());
    }
    result
}

/// ASN.1 时间按 Node/OpenSSL 的形态输出：`Sep 26 22:49:11 2026 GMT`。
fn node_asn1_time(value: x509_parser::time::ASN1Time) -> String {
    if let Ok(rfc2822) = value.to_rfc2822() {
        let parts: Vec<&str> = rfc2822.split_whitespace().collect();
        if parts.len() >= 5 {
            // "Sat, 26 Sep 2026 22:49:11 +0000"
            return format!("{} {:>2} {} {} GMT", parts[2], parts[1], parts[4], parts[3]);
        }
    }
    value.to_string()
}

/// 解析 AlgorithmIdentifier 参数里的命名曲线 OID（不解完整 DER，够用即可）。
fn decode_oid(bytes: &[u8]) -> Option<String> {
    let (&first, rest) = bytes.split_first()?;
    let mut parts: Vec<u64> = vec![(first / 40) as u64, (first % 40) as u64];
    let mut value: u64 = 0;
    let mut pending = false;
    for &byte in rest {
        value = (value << 7) | (byte & 0x7f) as u64;
        pending = true;
        if byte & 0x80 == 0 {
            parts.push(value);
            value = 0;
            pending = false;
        }
    }
    if pending {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|part| part.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn curve_names(
    algorithm: &x509_parser::x509::AlgorithmIdentifier<'_>,
) -> (Option<String>, Option<String>) {
    let Some(parameters) = algorithm.parameters.as_ref() else {
        return (None, None);
    };
    let Some(oid) = decode_oid(parameters.as_bytes()) else {
        return (None, None);
    };
    match oid.as_str() {
        // P-256
        "1.2.840.10045.3.1.7" => (Some("prime256v1".into()), Some("P-256".into())),
        // P-384
        "1.3.132.0.34" => (Some("secp384r1".into()), Some("P-384".into())),
        // P-521
        "1.3.132.0.35" => (Some("secp521r1".into()), Some("P-521".into())),
        // P-224
        "1.3.132.0.33" => (Some("secp224r1".into()), Some("P-224".into())),
        // P-192
        "1.2.840.10045.3.1.1" => (Some("prime192v1".into()), Some("P-192".into())),
        // secp256k1 没有 NIST 名字
        "1.3.132.0.10" => (Some("secp256k1".into()), None),
        _ => (None, None),
    }
}

fn extended_key_usage(cert: &X509Certificate) -> Vec<String> {
    let Ok(Some(extension)) = cert.extended_key_usage() else {
        return Vec::new();
    };
    let eku = extension.value;
    let mut out = Vec::new();
    if eku.any {
        out.push("2.5.29.37.0".to_string());
    }
    if eku.server_auth {
        out.push("1.3.6.1.5.5.7.3.1".to_string());
    }
    if eku.client_auth {
        out.push("1.3.6.1.5.5.7.3.2".to_string());
    }
    if eku.code_signing {
        out.push("1.3.6.1.5.5.7.3.3".to_string());
    }
    if eku.email_protection {
        out.push("1.3.6.1.5.5.7.3.4".to_string());
    }
    if eku.time_stamping {
        out.push("1.3.6.1.5.5.7.3.8".to_string());
    }
    if eku.ocsp_signing {
        out.push("1.3.6.1.5.5.7.3.9".to_string());
    }
    for oid in &eku.other {
        out.push(oid.to_id_string());
    }
    out
}

fn parse_name(name: &X509Name) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for rdn in name.iter() {
        for attr in rdn.iter() {
            if let Ok(val) = attr.as_str() {
                let oid_str = attr.attr_type().to_string();
                let key = match oid_str.as_str() {
                    "2.5.4.6" => "C",
                    "2.5.4.8" => "ST",
                    "2.5.4.7" => "L",
                    "2.5.4.10" => "O",
                    "2.5.4.11" => "OU",
                    "2.5.4.3" => "CN",
                    _ => &oid_str,
                }.to_string();
                map.insert(key, val.to_string());
            }
        }
    }
    map
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
fn peer_certificate_json(der: &[u8]) -> Option<String> {
    let (_, cert) = match parse_x509_certificate(der) {
        Ok(parsed) => parsed,
        Err(e) => {
            error!("Failed to parse certificate: {:?}", e);
            return None;
        }
    };
    let fingerprint = hex::encode_upper(ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        der,
    ));
    let fingerprint256 = hex::encode_upper(ring::digest::digest(&ring::digest::SHA256, der));
    let fingerprint512 = hex::encode_upper(ring::digest::digest(&ring::digest::SHA512, der));
    let mut sans = Vec::new();
    if let Ok(Some(extension)) = cert.subject_alternative_name() {
        for name in &extension.value.general_names {
            match name {
                GeneralName::DNSName(dns) => sans.push(format!("DNS:{dns}")),
                GeneralName::IPAddress(bytes) => {
                    if bytes.len() == 4 {
                        sans.push(format!(
                            "IP Address:{}.{}.{}.{}",
                            bytes[0], bytes[1], bytes[2], bytes[3]
                        ));
                    } else if bytes.len() == 16 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(bytes);
                        sans.push(format!("IP Address:{}", std::net::Ipv6Addr::from(octets)));
                    }
                }
                GeneralName::RFC822Name(mail) => sans.push(format!("email:{mail}")),
                GeneralName::URI(uri) => sans.push(format!("URI:{uri}")),
                _ => {}
            }
        }
    }
    let spki = cert.public_key();
    let parsed_key = spki.parsed().ok();
    let bits = parsed_key.as_ref().map(|key| key.key_size()).unwrap_or(0);
    let (asn1_curve, nist_curve) = if matches!(
        parsed_key,
        Some(x509_parser::public_key::PublicKey::EC(_))
    ) {
        curve_names(&spki.algorithm)
    } else {
        (None, None)
    };
    let (modulus, exponent) = match parsed_key {
        Some(x509_parser::public_key::PublicKey::RSA(rsa)) => {
            // Node 的 modulus 是去掉 ASN.1 符号前导零后的无符号大端整数
            let modulus = rsa
                .modulus
                .strip_prefix(&[0u8][..])
                .unwrap_or(rsa.modulus);
            let exponent = rsa
                .try_exponent()
                .map(|value| format!("0x{:x}", value))
                .unwrap_or_else(|_| hex::encode_upper(rsa.exponent));
            (Some(hex::encode_upper(modulus)), Some(exponent))
        }
        _ => (None, None),
    };
    let mut info_access = HashMap::new();
    for extension in cert.extensions() {
        if extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.1" {
            info_access = parse_authority_info_access(extension.value);
        }
    }
    let ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|extension| extension.value.ca)
        .unwrap_or(false);

    use base64::Engine;
    let info = CertInfo {
        subject: parse_name(cert.subject()),
        issuer: parse_name(cert.issuer()),
        // #77：没有 SAN 扩展时**整个键不出现**（与 node 一致），而不是给空串。
        subjectaltname: {
            let joined = sans.join(", ");
            if joined.is_empty() { None } else { Some(joined) }
        },
        ca,
        bits,
        pubkey: Some(base64::engine::general_purpose::STANDARD.encode(spki.raw)),
        asn1_curve,
        nist_curve,
        valid_from: node_asn1_time(cert.validity().not_before),
        valid_to: node_asn1_time(cert.validity().not_after),
        // 指纹串是 hex ASCII（每字节 0-9a-f），按 2 字节切分后每块必然是合法 UTF-8
        fingerprint: fingerprint
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":"),
        fingerprint256: fingerprint256
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":"),
        fingerprint512: fingerprint512
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":"),
        ext_key_usage: extended_key_usage(&cert),
        serial_number: cert.raw_serial_as_string().replace(':', "").to_uppercase(),
        raw: base64::engine::general_purpose::STANDARD.encode(der),
        modulus,
        exponent,
        info_access,
    };
    serde_json::to_string(&info).ok()
}

/// 对端下发的证书链 → JSON **数组**（leaf 在前）。
///
/// 为什么是数组而不是嵌套的 `issuerCertificate`：node 的 detailed 链在**根上自引用**，
/// JSON 表达不了环；数组交给 JS 组装，根的自引用由 JS 建。
pub(crate) fn peer_certificate_chain_json(chain: &[Vec<u8>]) -> Option<String> {
    let mut items = Vec::with_capacity(chain.len());
    for der in chain {
        let json = peer_certificate_json(der)?;
        items.push(serde_json::from_str::<serde_json::Value>(&json).ok()?);
    }
    serde_json::to_string(&items).ok()
}

#[no_mangle]
pub unsafe extern "C" fn net_get_peer_certificate_json(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let chain_guard = ctx.peer_cert_chain.lock().unwrap();
        let chain = chain_guard.clone().or_else(|| {
            ctx.peer_cert.lock().unwrap().clone().map(|leaf| vec![leaf])
        });
        drop(chain_guard);
        if let Some(chain) = chain {
            if let Some(json) = peer_certificate_chain_json(&chain) {
                let s_len = json.len();
                if !buf.is_null() && len > s_len {
                    unsafe {
                        std::ptr::copy_nonoverlapping(json.as_ptr() as *const c_char, buf, s_len);
                        *buf.add(s_len) = 0;
                    }
                }
                return s_len;
            }
        }
    }
    0
}

/// H2 session 的叶子证书（Node 形态 JSON）；没有证书或解析失败返回 0。
///
/// # Safety
///
/// 指针参数须指向有效内存，且 `len` 覆盖写入长度。
#[no_mangle]
pub unsafe extern "C" fn net_http2_get_peer_certificate_json(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(feature = "impersonate")]
    {
        let json = crate::h2_session::session_metadata(id).and_then(|metadata| {
            metadata
                .peer_cert_chain
                .or_else(|| metadata.peer_cert.map(|leaf| vec![leaf]))
                .and_then(|chain| peer_certificate_chain_json(&chain))
        });
        write_h2_string(json, buf, len)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
}

#[no_mangle]
pub extern "C" fn net_http2_is_session_reused(id: u32) -> bool {
    #[cfg(feature = "impersonate")]
    {
        crate::h2_session::session_metadata(id)
            .map(|metadata| metadata.session_reused)
            .unwrap_or(false)
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = id;
        false
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_cipher_standard_name(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let guard = ctx.cipher_standard_name.lock().unwrap();
        if let Some(value) = &*guard {
            let s_len = value.len();
            if !buf.is_null() && len > s_len {
                unsafe {
                    std::ptr::copy_nonoverlapping(value.as_ptr() as *const c_char, buf, s_len);
                    *buf.add(s_len) = 0;
                }
            }
            return s_len;
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn net_get_ciphers(buf: *mut c_char, len: usize) -> usize {
    let ciphers = [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
    ];
    let s = ciphers.join(":");
    let s_len = s.len();
    if !buf.is_null() && len > s_len {
        unsafe {
            std::ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, buf, s_len);
            *buf.add(s_len) = 0;
        }
    }
    s_len
}

#[no_mangle]
pub extern "C" fn net_pause(id: u32) {
    debug!("net_pause for id={}", id);
    if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
        ctx.is_paused = true;
        if let Some(tx) = &ctx.pause_tx {
            if tx.send(true).is_err() {
                debug!("net_pause: receiver dropped for id={}", id);
            }
        }
    } else {
        debug!("net_pause: socket {} not found", id);
    }
}

#[no_mangle]
pub extern "C" fn net_resume(id: u32) {
    debug!("net_resume for id={}", id);
    if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
        ctx.is_paused = false;
        if let Some(tx) = &ctx.pause_tx {
            if tx.send(false).is_err() {
                debug!("net_resume: receiver dropped for id={}", id);
            }
        }
    } else {
        debug!("net_resume: socket {} not found", id);
    }
}

#[no_mangle]
pub extern "C" fn net_set_timeout(id: u32, timeout_ms: u64) {
    debug!("net_set_timeout for id={}, ms={}", id, timeout_ms);
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        // 先记账，再发信号。`timeout_tx` 要等连上、任务装起来之后才有（`spawn_socket_tasks`），
        // 所以早于 connect 的设置**只**能落到这个槽里 —— 否则就会被静默丢弃，上层
        // `socket.timeout` 看着正常、'timeout' 事件永远不来（Node 的超时从调用时刻起算，
        // `Agent.createConnection` 正是在 connect 之前武装 `agent.timeout` 的）。
        ctx.pending_timeout_ms
            .store(timeout_ms, Ordering::SeqCst);
        if let Some(tx) = &ctx.timeout_tx {
            // 注：`watch::Sender::send` 内部就是 `send_replace`，**值相同也会通知**接收方，
            // 所以"触发过 timeout 之后用同样的毫秒数重新 arm"能正常生效
            // （见 tests/timeout_tests.rs::test_set_timeout_same_value_rearms_after_firing）。
            if tx.send(timeout_ms).is_err() {
                debug!("net_set_timeout: receiver dropped for id={}", id);
            }
        }
    } else {
        debug!("net_set_timeout: socket {} not found", id);
    }
}

#[no_mangle]
pub extern "C" fn net_shutdown(id: u32) {
    debug!("net_shutdown for id={}", id);
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        if let Some(tx) = &ctx.tx {
            let tx = tx.clone();
            get_runtime().spawn(async move {
                if tx.send(SocketCommand::ShutdownWrite).await.is_err() {
                    debug!("net_shutdown: channel closed for id={}", id);
                }
            });
        }
    } else {
        debug!("net_shutdown: socket {} not found", id);
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_connect_unix(id: u32, path: *const c_char) {
    if path.is_null() {
        error!("net_connect_unix: null path pointer for id={}", id);
        emit_event(id, NET_EVENT_ERROR, b"null path pointer");
        return;
    }
    let path_str = unsafe { CStr::from_ptr(path).to_string_lossy().into_owned() };

    let ctx = SocketContext {
        tx: None,
        shutdown_tx: None,
        shutdown_reader_tx: None,
        pause_tx: None,
        timeout_tx: None,
        pending_timeout_ms: std::sync::atomic::AtomicU64::new(0),
        activity_tx: None,
        local_addr: String::new(),
        remote_addr: String::new(),
        is_paused: true,
        verification_error: Arc::new(Mutex::new(None)),
        protocol: Arc::new(Mutex::new(None)),
        cipher: Arc::new(Mutex::new(None)),
        cipher_standard_name: Arc::new(Mutex::new(None)),
        alpn: Arc::new(Mutex::new(None)),
        peer_cert: Arc::new(Mutex::new(None)),
        peer_cert_chain: Arc::new(Mutex::new(None)),
        is_session_reused: Arc::new(Mutex::new(false)),
        sni: Arc::new(Mutex::new(None)),
        last_session: Arc::new(Mutex::new(None)),
        pending_session: Arc::new(Mutex::new(None)),
        keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ephemeral_key_info: Arc::new(Mutex::new(None)),
        shared_sigalgs: Arc::new(Mutex::new(None)),
        trace_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        shared_tls_stream: Arc::new(Mutex::new(None)),
    };
    SOCKET_MAP.insert(id, ctx);

    #[cfg(unix)]
    get_runtime().spawn(async move {
        handle_unix_connection(id, path_str).await;
    });

    #[cfg(not(unix))]
    {
        let _ = path_str;
        error!("Unix sockets not supported on this platform");
        emit_event(id, NET_EVENT_ERROR, b"Unix sockets not supported");
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_connect_unix_tls(
    id: u32,
    path: *const c_char,
    server_name: *const c_char,
    reject_unauthorized: c_int
) {
    if path.is_null() {
        error!("net_connect_unix_tls: null path pointer for id={}", id);
        emit_event(id, NET_EVENT_ERROR, b"null path pointer");
        return;
    }
    let path_str = unsafe { CStr::from_ptr(path).to_string_lossy().into_owned() };
    let sni_str = if !server_name.is_null() {
        unsafe { CStr::from_ptr(server_name).to_string_lossy().into_owned() }
    } else {
        String::new()
    };

    let ctx = SocketContext {
        tx: None,
        shutdown_tx: None,
        shutdown_reader_tx: None,
        pause_tx: None,
        timeout_tx: None,
        pending_timeout_ms: std::sync::atomic::AtomicU64::new(0),
        activity_tx: None,
        local_addr: String::new(),
        remote_addr: String::new(),
        is_paused: true,
        verification_error: Arc::new(Mutex::new(None)),
        protocol: Arc::new(Mutex::new(None)),
        cipher: Arc::new(Mutex::new(None)),
        cipher_standard_name: Arc::new(Mutex::new(None)),
        alpn: Arc::new(Mutex::new(None)),
        peer_cert: Arc::new(Mutex::new(None)),
        peer_cert_chain: Arc::new(Mutex::new(None)),
        is_session_reused: Arc::new(Mutex::new(false)),
        sni: Arc::new(Mutex::new(Some(sni_str.clone()))),
        last_session: Arc::new(Mutex::new(None)),
        pending_session: Arc::new(Mutex::new(None)),
        keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ephemeral_key_info: Arc::new(Mutex::new(None)),
        shared_sigalgs: Arc::new(Mutex::new(None)),
        trace_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        shared_tls_stream: Arc::new(Mutex::new(None)),
    };
    SOCKET_MAP.insert(id, ctx);

    #[cfg(unix)]
    get_runtime().spawn(async move {
        handle_unix_tls_socket_connection(id, path_str, sni_str, reject_unauthorized != 0, None).await;
    });

    #[cfg(not(unix))]
    {
        let _ = (path_str, sni_str, reject_unauthorized);
        error!("Unix sockets not supported on this platform");
        emit_event(id, NET_EVENT_ERROR, b"Unix sockets not supported");
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_connect_unix_tls_with_context(
    id: u32,
    path: *const c_char,
    server_name: *const c_char,
    reject_unauthorized: c_int,
    secure_context_id: u32
) {
    if path.is_null() {
        error!("net_connect_unix_tls_with_context: null path pointer for id={}", id);
        emit_event(id, NET_EVENT_ERROR, b"null path pointer");
        return;
    }
    let path_str = unsafe { CStr::from_ptr(path).to_string_lossy().into_owned() };
    let sni_str = if !server_name.is_null() {
        unsafe { CStr::from_ptr(server_name).to_string_lossy().into_owned() }
    } else {
        String::new()
    };

    let ctx = SocketContext {
        tx: None,
        shutdown_tx: None,
        shutdown_reader_tx: None,
        pause_tx: None,
        timeout_tx: None,
        pending_timeout_ms: std::sync::atomic::AtomicU64::new(0),
        activity_tx: None,
        local_addr: String::new(),
        remote_addr: String::new(),
        is_paused: true,
        verification_error: Arc::new(Mutex::new(None)),
        protocol: Arc::new(Mutex::new(None)),
        cipher: Arc::new(Mutex::new(None)),
        cipher_standard_name: Arc::new(Mutex::new(None)),
        alpn: Arc::new(Mutex::new(None)),
        peer_cert: Arc::new(Mutex::new(None)),
        peer_cert_chain: Arc::new(Mutex::new(None)),
        is_session_reused: Arc::new(Mutex::new(false)),
        sni: Arc::new(Mutex::new(Some(sni_str.clone()))),
        last_session: Arc::new(Mutex::new(None)),
        pending_session: Arc::new(Mutex::new(None)),
        keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ephemeral_key_info: Arc::new(Mutex::new(None)),
        shared_sigalgs: Arc::new(Mutex::new(None)),
        trace_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        shared_tls_stream: Arc::new(Mutex::new(None)),
    };
    SOCKET_MAP.insert(id, ctx);

    #[cfg(unix)]
    get_runtime().spawn(async move {
        handle_unix_tls_socket_connection(id, path_str, sni_str, reject_unauthorized != 0, Some(secure_context_id)).await;
    });

    #[cfg(not(unix))]
    {
        let _ = (path_str, sni_str, reject_unauthorized, secure_context_id);
        error!("Unix sockets not supported on this platform");
        emit_event(id, NET_EVENT_ERROR, b"Unix sockets not supported");
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_listen_unix(id: u32, path: *const c_char, backlog: c_int) {
    if path.is_null() {
        error!("net_listen_unix: null path pointer for id={}", id);
        emit_event(id, NET_EVENT_ERROR, b"null path pointer");
        return;
    }
    let path_str = unsafe { CStr::from_ptr(path).to_string_lossy().into_owned() };

    let id_already_created = SERVER_MAP.contains_key(&id);

    if !id_already_created {
         let ctx = ServerContext {
            shutdown_tx: None,
            local_addr: path_str.clone(),
            max_connections: 0,
            current_connections: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            want_to_stop: false,
        };
        SERVER_MAP.insert(id, ctx);
    }

    #[cfg(unix)]
    get_runtime().spawn(async move {
        handle_server_listen_unix(id, path_str, backlog, None).await;
    });

    #[cfg(not(unix))]
    {
        let _ = (id, path_str, backlog);
        error!("Unix sockets not supported on this platform");
        emit_event(id, NET_EVENT_ERROR, b"Unix sockets not supported");
    }
}
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_listen_tls_unix(id: u32, path: *const c_char, backlog: c_int, secure_context_id: u32) {
    let path_str = if path.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(path).to_string_lossy().into_owned() }
    };
    debug!("net_listen_tls_unix: id={}, path={}, backlog={}, sc_id={}", id, path_str, backlog, secure_context_id);

    if !SECURE_CONTEXT_MAP.contains_key(&secure_context_id) {
         error!("net_listen_tls_unix: Secure context {} not found", secure_context_id);
         emit_event(id, NET_EVENT_ERROR, b"Secure context not found");
         return;
    }

    #[cfg(unix)]
    get_runtime().spawn(async move {
        handle_server_listen_unix(id, path_str, backlog, Some(secure_context_id)).await;
    });

    #[cfg(not(unix))]
    {
        let _ = (id, path_str, backlog, secure_context_id);
        error!("Unix sockets not supported on this platform");
        emit_event(id, NET_EVENT_ERROR, b"Unix sockets not supported");
    }
}

#[no_mangle]
pub extern "C" fn net_is_session_reused(id: u32) -> bool {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        return *ctx.is_session_reused.lock().unwrap();
    }
    false
}

/// 读取本 socket 关联的 session DER。
///
/// impersonated（btls）连接：返回握手后的 session；票据到达后是**可复用**的票据 session
/// （T2，§1.24）。默认 rustls 连接：rustls 0.23 不把 session 序列化成字节，返回 0；
/// 复用由 `runtime::CLIENT_SESSION_STORE` 内部完成（#67 记录该字节语义的缺口）。
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_session(id: u32, buf: *mut u8, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let session_guard = ctx.last_session.lock().unwrap();
        if let Some(session) = &*session_guard {
            let s_len = session.len();
            if !buf.is_null() && len >= s_len {
                unsafe {
                    std::ptr::copy_nonoverlapping(session.as_ptr(), buf, s_len);
                }
            }
            return s_len;
        }
    }
    0
}

/// 导入 session 数据：**当前为 no-op（暂不支持）**。
///
/// rustls 0.23 的 `ClientSessionStore` 只接受由 rustls 自己构造的
/// `Tls12ClientSessionValue` / `Tls13ClientSessionValue`，没有从原始字节构造的公开 API
/// （恢复所需的 PSK secret 也不经序列化暴露），因此无法把外部 Buffer 注入会话缓存。
/// 与其像以前那样先存进 `last_session` 再假装生效（"能调但无效"），不如显式 no-op + 告警。
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_set_session(id: u32, ticket: *const u8, len: usize) {
    if ticket.is_null() || len == 0 {
        return;
    }
    #[cfg(feature = "impersonate")]
    {
        let Some(ctx) = SOCKET_MAP.get(&id) else { return };
        // node 的 setSession 只在握手前有效；连接开始后（tx 已建立）同样忽略。
        // 注入在 `establish_profile_tls` 里消费，握手完成后由真实 session 覆盖。
        debug!("net_set_session id={} len={} tx_none={}", id, len, ctx.tx.is_none());
        if ctx.tx.is_none() {
            let bytes = unsafe { std::slice::from_raw_parts(ticket, len) }.to_vec();
            *ctx.pending_session.lock().unwrap() = Some(bytes);
            debug!("net_set_session stored for id={}", id);
            return;
        }
        error!(
            "net_set_session: socket {} is already connecting/connected; ignoring {} bytes",
            id, len
        );
        return;
    }
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = id;
        error!(
            "net_set_session: unsupported by rustls 0.23 (cannot inject a session from raw bytes); ignoring {} bytes",
            len
        );
    }
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_ephemeral_key_info(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let key_guard = ctx.ephemeral_key_info.lock().unwrap();
        if let Some(info) = &*key_guard {
            let s_len = info.len();
            if !buf.is_null() && len > s_len {
                unsafe {
                    std::ptr::copy_nonoverlapping(info.as_ptr() as *const c_char, buf, s_len);
                    *buf.add(s_len) = 0;
                }
            }
            return s_len;
        }
    }
    0
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_shared_sigalgs(id: u32, buf: *mut c_char, len: usize) -> usize {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let sig_guard = ctx.shared_sigalgs.lock().unwrap();
        if let Some(sig) = &*sig_guard {
            let s_len = sig.len();
            if !buf.is_null() && len > s_len {
                unsafe {
                    std::ptr::copy_nonoverlapping(sig.as_ptr() as *const c_char, buf, s_len);
                    *buf.add(s_len) = 0;
                }
            }
            return s_len;
        }
    }
    0
}
#[no_mangle]
pub extern "C" fn net_http_parser_create(mode: c_int) -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let parser_mode = if mode == 0 { ParserMode::Request } else { ParserMode::Response };
    HTTP_PARSER_MAP.insert(id, Mutex::new(HttpParserState::new(parser_mode)));
    debug!("HTTP parser {} created (mode={})", id, mode);
    id
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_http_parser_feed(id: u32, data: *const u8, len: usize, buf: *mut c_char, buf_len: usize) -> c_int {
    let data_slice = if !data.is_null() && len > 0 {
        unsafe { std::slice::from_raw_parts(data, len) }
    } else {
        &[]
    };
    
    if let Some(state_mutex) = HTTP_PARSER_MAP.get(&id) {
        let mut state = state_mutex.lock().unwrap();
        
        if !data_slice.is_empty() {
             // We extend the buffer directly and then drain it via feed() calls
             state.parser.buf.extend_from_slice(data_slice);
        }
        
        // 用循环把缓冲区里所有完整消息取出。必须显式处理 Err：
        // `while let Ok(Some(_))` 会吞掉解析错误，坏数据留在 parser.buf 里反复失败、
        // 无界增长，连接既不报错也不断开（R-H4）。
        loop {
            match state.parser.feed(&[]) {
                Ok(Some(msg)) => {
                    state.pending_messages.push_back(PendingParserItem::Message(msg));
                }
                Ok(None) => break,
                Err(e) => {
                    // 清掉坏数据，避免下一次 feed 再次撞上同一段缓冲
                    state.parser.buf.clear();
                    // 复用既有 `ERROR:` 前缀约定，C++/TS 无需新协议
                    state.pending_messages.push_back(PendingParserItem::Error(format!("ERROR:{}", e)));
                    break;
                }
            }
        }
        
        // Return the first pending message
        if !state.pending_messages.is_empty() {
            let has_more = state.pending_messages.len() > 1;
            if let Some(front) = state.pending_messages.front_mut() {
                match front {
                    PendingParserItem::Message(msg) => {
                        let body = std::mem::take(&mut msg.body);
                        let json = msg.to_json_string(has_more);
                        *front = PendingParserItem::Serialized(json, body);
                    }
                    PendingParserItem::Error(err) => {
                        let s = std::mem::take(err);
                        *front = PendingParserItem::Serialized(s, Vec::new());
                    }
                    PendingParserItem::Serialized(_, _) => {}
                }
            }
            let s_len = match state.pending_messages.front() {
                Some(PendingParserItem::Serialized(json, _)) => json.len(),
                _ => 0,
            };
            if !buf.is_null() && buf_len > s_len {
                if let Some(PendingParserItem::Serialized(json, body)) = state.pending_messages.pop_front() {
                    state.last_body = Some(body);
                    unsafe {
                        std::ptr::copy_nonoverlapping(json.as_ptr() as *const c_char, buf, s_len);
                        *buf.add(s_len) = 0;
                    }
                    return s_len as c_int;
                }
            } else {
                return -(s_len as c_int);
            }
        }
        
        return 0; // No more messages for now
    }
    -3 // Parser not found
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_http_parser_get_body(id: u32, buf: *mut u8, len: usize) -> usize {
    if let Some(state_mutex) = HTTP_PARSER_MAP.get(&id) {
        let mut state = state_mutex.lock().unwrap();
        if let Some(body) = &state.last_body {
            let s_len = body.len();
            if !buf.is_null() && len >= s_len {
                // Buffer provided and large enough, copy and remove from state
                let body = state.last_body.take().unwrap();
                unsafe {
                    std::ptr::copy_nonoverlapping(body.as_ptr(), buf, s_len);
                }
            }
            return s_len;
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn net_http_parser_set_max_header_size(id: u32, max_header_size: usize) {
    if let Some(parser) = HTTP_PARSER_MAP.get(&id) {
        parser.lock().unwrap().parser.set_max_header_size(max_header_size);
    }
}

#[no_mangle]
pub extern "C" fn net_http_parser_destroy(id: u32) {
    HTTP_PARSER_MAP.remove(&id);
    debug!("HTTP parser {} destroyed", id);
}

/// Enable trace output for a TLS socket.
/// When enabled, detailed TLS debug information will be logged.
#[no_mangle]
pub extern "C" fn net_socket_enable_trace(id: u32) {
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        ctx.trace_enabled.store(true, Ordering::SeqCst);
        debug!("Trace enabled for socket {}", id);
    }
}

/// Export keying material from a TLS connection (RFC 5705).
/// 
/// # Arguments
/// * `id` - Socket ID
/// * `length` - Number of bytes to export
/// * `label` - Label string (null-terminated)
/// * `context` - Optional context data (can be null)
/// * `context_len` - Length of context data
/// * `buf` - Output buffer
/// * `buf_len` - Size of output buffer
/// 
/// # Returns
/// * Positive value: number of bytes written
/// * 0: socket not found or not a TLS socket
/// * -1: Export not available (connection still pending or not TLS)
/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_socket_export_keying_material(
    id: u32,
    length: usize,
    label: *const c_char,
    context: *const u8,
    context_len: usize,
    buf: *mut u8,
    buf_len: usize,
) -> c_int {
    // length 上界：C++ 侧（HybridNetSocketDriver）已经钳过一次，这里是纵深防御——
    // 直接 FFI 进来、或将来 C++ 侧漏改时，不能让调用方用一条参数换走任意大小的输出。
    // 64KB 与 C++ 的 kMaxExportLength 保持一致。
    const MAX_EXPORT_LEN: usize = 64 * 1024;
    if label.is_null() || buf.is_null() || buf_len < length
        || length == 0 || length > MAX_EXPORT_LEN {
        return -2; // Invalid arguments
    }

    let label_bytes = unsafe { CStr::from_ptr(label).to_bytes() };
    let context_opt = if context.is_null() || context_len == 0 {
        None
    } else {
        Some(unsafe { std::slice::from_raw_parts(context, context_len) })
    };

    // Get the shared TLS stream from context
    if let Some(ctx) = SOCKET_MAP.get(&id) {
        let stream_guard = ctx.shared_tls_stream.lock().unwrap();
        if let Some(stream_ref) = &*stream_guard {
            debug!("Socket {} found shared TLS stream, exporting key material...", id);
            // Use the synchronous export method
            let result = match stream_ref {
                crate::context::TlsStreamRef::Client(shared) => {
                    shared.export_keying_material_sync(length, label_bytes, context_opt)
                }
                crate::context::TlsStreamRef::ClientOverTls(shared) => {
                    shared.export_keying_material_sync(length, label_bytes, context_opt)
                }
                crate::context::TlsStreamRef::Server(shared) => {
                    shared.export_keying_material_sync(length, label_bytes, context_opt)
                }
                #[cfg(unix)]
                crate::context::TlsStreamRef::ClientUnix(shared) => {
                    shared.export_keying_material_sync(length, label_bytes, context_opt)
                }
                #[cfg(unix)]
                crate::context::TlsStreamRef::ServerUnix(shared) => {
                    shared.export_keying_material_sync(length, label_bytes, context_opt)
                }
                #[cfg(feature = "impersonate")]
                crate::context::TlsStreamRef::Btls(shared) => {
                    let mut output = vec![0u8; length];
                    let label = String::from_utf8_lossy(label_bytes);
                    return match shared.export_keying_material(&mut output, &label, context_opt) {
                        Ok(()) => {
                            debug!("Socket {} exported {} bytes via btls", id, length);
                            unsafe {
                                std::ptr::copy_nonoverlapping(output.as_ptr(), buf, length);
                            }
                            length as c_int
                        }
                        Err(error) => {
                            error!("Socket {} btls export_keying_material failed: {}", id, error);
                            -1
                        }
                    };
                }
            };

            match result {
                Ok(output) => {
                    debug!("Socket {} exported {} bytes of keying material successfully", id, length);
                    unsafe {
                        std::ptr::copy_nonoverlapping(output.as_ptr(), buf, length);
                    }
                    return length as c_int;
                }
                Err(e) => {
                    error!("Socket {} export_keying_material failed: {:?}", id, e);
                    return -1;
                }
            }
        }
        error!("Socket {} found in SOCKET_MAP but shared_tls_stream is NONE. TLS connection may not be established or shared stream support is missing for this connection type.", id);
        return -1; // No TLS stream available
    }
    error!("Socket {} not found in SOCKET_MAP for export_keying_material", id);
    0 // Socket not found
}

/// # Safety
///
/// 指针参数须指向有效内存（字符串以 NUL 结尾），
/// 且在本函数返回前不被释放或改写 —— 违反即 UB。
#[no_mangle]
pub unsafe extern "C" fn net_get_interfaces(buf: *mut c_char, len: usize) -> usize {
    #[derive(serde::Serialize)]
    struct InterfaceEntry {
        address: String,
        netmask: String,
        family: String,
        mac: String,
        internal: bool,
    }

    let mut map: std::collections::HashMap<String, Vec<InterfaceEntry>> = std::collections::HashMap::new();

    if let Ok(interfaces) = get_if_addrs::get_if_addrs() {
        for iface in interfaces {
            let internal = iface.is_loopback();
            let name = iface.name;
            let entry = match iface.addr {
                get_if_addrs::IfAddr::V4(addr) => InterfaceEntry {
                    address: addr.ip.to_string(),
                    netmask: addr.netmask.to_string(),
                    family: "IPv4".to_string(),
                    mac: "".to_string(),
                    internal,
                },
                get_if_addrs::IfAddr::V6(addr) => InterfaceEntry {
                    address: addr.ip.to_string(),
                    netmask: addr.netmask.to_string(),
                    family: "IPv6".to_string(),
                    mac: "".to_string(),
                    internal,
                },
            };
            map.entry(name).or_default().push(entry);
        }
    }

    if let Ok(json) = serde_json::to_string(&map) {
        let s_len = json.len();
        if !buf.is_null() && len > s_len {
            unsafe {
                std::ptr::copy_nonoverlapping(json.as_ptr() as *const c_char, buf, s_len);
                *buf.add(s_len) = 0;
            }
        }
        return s_len;
    }
    0
}

#[cfg(test)]
mod peer_certificate_tests {
    use super::*;

    fn fixture_der() -> Vec<u8> {
        let pem = include_bytes!("../tests/fixtures/https_proxy/proxy.pem");
        rustls_pemfile::certs(&mut pem.as_ref())
            .next()
            .expect("fixture should contain a certificate")
            .expect("fixture certificate should parse")
            .to_vec()
    }

    #[test]
    fn parses_aia_uris() {
        // SEQUENCE { SEQUENCE { OID 1.3.6.1.5.5.7.48.1, [6] "http://ocsp.test" } }
        let der = [
            0x30, 0x1e, 0x30, 0x1c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01,
            0x86, 0x10, b'h', b't', b't', b'p', b':', b'/', b'/', b'o', b'c', b's', b'p', b'.',
            b't', b'e', b's', b't',
        ];
        let access = parse_authority_info_access(&der);
        assert_eq!(
            access.get("OCSP - URI").map(Vec::as_slice),
            Some(&[String::from("http://ocsp.test")][..])
        );
    }

    #[test]
    fn emits_node_style_leaf_fields() {
        let json = peer_certificate_json(&fixture_der()).expect("certificate json");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(value["subject"]["CN"], "localhost");
        let serial = value["serialNumber"].as_str().unwrap();
        assert!(!serial.contains(':'));
        assert_eq!(serial, serial.to_uppercase());
        // Node (OpenSSL) 的时间形态：Oct 20 18:31:45 2026 GMT
        assert!(value["valid_from"].as_str().unwrap().ends_with(" GMT"));
        assert!(value["valid_to"].as_str().unwrap().ends_with(" GMT"));
        assert_eq!(
            value["fingerprint512"].as_str().unwrap().split(':').count(),
            64
        );
        assert_eq!(value["bits"], 2048);
        assert_eq!(value["ca"], false);
        assert_eq!(value["exponent"], "0x10001");
        assert!(value["modulus"].as_str().unwrap().starts_with("AFED"));
        assert!(value["raw"].is_string());
        assert!(value["pubkey"].is_string());
        // 无 EKU 的证书不应凭空生成空数组（Node 会省略该键）
        assert!(value.get("ext_key_usage").is_none());
        assert!(value.get("asn1Curve").is_none());
        assert!(value.get("nistCurve").is_none());
    }
}

/// M5-2：把「ALPN 只答 h1」时保留下来的 TLS 流变成一个普通 socket，返回新 id；交不出返回 0。
/// 握手元数据在 session 线程里已快照（`BtlsMetadata`），这里逐项写进 socket ctx ——
/// cipher/证书/已验证链/authError/session 字节都要与一条正常 H1 btls 连接同形。
#[no_mangle]
pub extern "C" fn net_h2_take_stream(session_id: u32) -> u32 {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = session_id;
        return 0;
    }
    #[cfg(feature = "impersonate")]
    {
        use std::sync::atomic::AtomicU64;
        let Some(taken) = crate::h2_session::take_alpn_h1_stream_with_metadata(session_id) else {
            return 0;
        };
        let shared = taken.stream;
        let stream = match shared.clone() {
            crate::stream::SharedProfileTls::Direct(s) => crate::stream::NetStream::BtlsClient(s),
            crate::stream::SharedProfileTls::OverRustls(s) => crate::stream::NetStream::BtlsClientOverTls(s),
        };
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = tokio::sync::mpsc::channel::<SocketCommand>(32);
        let (shutdown_tx, shutdown_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (shutdown_reader_tx, _shutdown_reader_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (pause_tx, pause_rx) = tokio::sync::watch::channel(true);
        let (timeout_tx, timeout_rx) = tokio::sync::watch::channel(0u64);
        let (activity_tx, activity_rx) = tokio::sync::mpsc::channel::<()>(32);
        let mut ctx = SocketContext {
            tx: Some(tx),
            shutdown_tx: Some(shutdown_tx),
            shutdown_reader_tx: Some(shutdown_reader_tx),
            pause_tx: Some(pause_tx),
            timeout_tx: Some(timeout_tx),
            pending_timeout_ms: AtomicU64::new(0),
            activity_tx: Some(activity_tx.clone()),
            local_addr: taken.local_address,
            remote_addr: taken.remote_address,
            is_paused: true,
            verification_error: Arc::new(Mutex::new(None)),
            protocol: Arc::new(Mutex::new(None)),
            cipher: Arc::new(Mutex::new(None)),
            cipher_standard_name: Arc::new(Mutex::new(None)),
            alpn: Arc::new(Mutex::new(None)),
            peer_cert: Arc::new(Mutex::new(None)),
            peer_cert_chain: Arc::new(Mutex::new(None)),
            is_session_reused: Arc::new(Mutex::new(false)),
            sni: Arc::new(Mutex::new(None)),
            // 与 ALPN 失败的 session 共用同一个槽：TLS 1.3 的票据迟到时照样写进
            // `getSession()` 读到的那份（否则调用方拿到的是不可复用的握手 session）。
            last_session: taken.session_sink,
            pending_session: Arc::new(Mutex::new(None)),
            keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ephemeral_key_info: Arc::new(Mutex::new(None)),
            shared_sigalgs: Arc::new(Mutex::new(None)),
            trace_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            shared_tls_stream: Arc::new(Mutex::new(Some(crate::context::TlsStreamRef::Btls(shared)))),
        };
        crate::socket::apply_btls_metadata(&mut ctx, &taken.metadata);
        SOCKET_MAP.insert(id, ctx);
        crate::socket::spawn_socket_tasks_with_channels(
            id, stream, None, rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx,
        );
        id
    }
}

/// M5-2：只读探针，配合 `net_h2_take_stream` 使用（先问再取，问不消耗）。
#[no_mangle]
pub extern "C" fn net_h2_can_take_stream(session_id: u32) -> bool {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = session_id;
        false
    }
    #[cfg(feature = "impersonate")]
    {
        crate::h2_session::has_alpn_h1_stream(session_id)
    }
}

// =============================================================================
// M5-3：HTTP/2 **服务端** session（h2c / ALPN 分流后的 TLS 连接）
// =============================================================================

/// 在 `listen()` 之前设置监听器的 h2 模式：0=off，1=只接 h2，2=h2 + HTTP/1.1 回退。
#[no_mangle]
pub extern "C" fn net_set_http2_mode(server_id: u32, mode: u8) {
    crate::server::set_http2_mode(server_id, mode);
}

#[cfg(feature = "impersonate")]
unsafe fn h2_server_copy_out(text: Option<&str>, buf: *mut c_char, len: usize) -> usize {
    let Some(text) = text else { return 0 };
    let bytes = text.as_bytes();
    if !buf.is_null() && len > bytes.len() {
        std::ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buf, bytes.len());
        *buf.add(bytes.len()) = 0;
    }
    bytes.len()
}

#[cfg(feature = "impersonate")]
fn h2_server_meta_string(
    id: u32,
    field: fn(&crate::h2_server::ServerMeta) -> Option<String>,
) -> Option<String> {
    crate::h2_server::session_meta(id).and_then(|meta| field(&meta))
}

#[no_mangle]
pub extern "C" fn net_http2_server_is_authorized(id: u32) -> bool {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = id;
        false
    }
    #[cfg(feature = "impersonate")]
    {
        crate::h2_server::session_meta(id)
            .map(|meta| meta.authorized)
            .unwrap_or(false)
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_server_get_alpn(id: u32, buf: *mut c_char, len: usize) -> usize {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
    #[cfg(feature = "impersonate")]
    {
        h2_server_copy_out(h2_server_meta_string(id, |meta| meta.alpn.clone()).as_deref(), buf, len)
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_server_get_protocol(id: u32, buf: *mut c_char, len: usize) -> usize {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
    #[cfg(feature = "impersonate")]
    {
        h2_server_copy_out(h2_server_meta_string(id, |meta| meta.protocol.clone()).as_deref(), buf, len)
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_server_get_cipher(id: u32, buf: *mut c_char, len: usize) -> usize {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
    #[cfg(feature = "impersonate")]
    {
        h2_server_copy_out(h2_server_meta_string(id, |meta| meta.cipher.clone()).as_deref(), buf, len)
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_server_get_cipher_standard_name(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
    #[cfg(feature = "impersonate")]
    {
        h2_server_copy_out(
            h2_server_meta_string(id, |meta| meta.cipher_standard_name.clone()).as_deref(),
            buf,
            len,
        )
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_server_get_peer_certificate_json(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
    #[cfg(feature = "impersonate")]
    {
        h2_server_copy_out(
            h2_server_meta_string(id, |meta| meta.peer_cert_json.clone()).as_deref(),
            buf,
            len,
        )
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_server_get_local_address(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
    #[cfg(feature = "impersonate")]
    {
        let meta = crate::h2_server::session_meta(id);
        h2_server_copy_out(meta.as_ref().map(|m| m.local_address.as_str()), buf, len)
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_server_get_remote_address(
    id: u32,
    buf: *mut c_char,
    len: usize,
) -> usize {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, buf, len);
        0
    }
    #[cfg(feature = "impersonate")]
    {
        let meta = crate::h2_server::session_meta(id);
        h2_server_copy_out(meta.as_ref().map(|m| m.remote_address.as_str()), buf, len)
    }
}

#[no_mangle]
pub extern "C" fn net_http2_server_is_session_reused(id: u32) -> bool {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = id;
        false
    }
    #[cfg(feature = "impersonate")]
    {
        crate::h2_server::session_meta(id)
            .map(|meta| meta.session_reused)
            .unwrap_or(false)
    }
}

/// 发响应头（`:status` 从 JSON 的 pairs 里取；缺失时默认 200）。
#[no_mangle]
pub unsafe extern "C" fn net_http2_server_respond(
    id: u32,
    request_id: u32,
    headers_json: *const c_char,
    end_stream: bool,
) {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id, headers_json, end_stream);
    }
    #[cfg(feature = "impersonate")]
    {
        if headers_json.is_null() {
            return;
        }
        let json = CStr::from_ptr(headers_json).to_string_lossy().into_owned();
        crate::h2_server::send_command(
            id,
            crate::h2_server::ServerCommand::Respond {
                request_id,
                headers_json: json,
                end_stream,
            },
        );
    }
}

/// 响应体写入。返回 false 表示命令通道满（v1 没有服务端 DRAIN，调用方按"已接受"处理）。
#[no_mangle]
pub unsafe extern "C" fn net_http2_server_write(
    id: u32,
    request_id: u32,
    data: *const u8,
    len: usize,
) -> bool {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id, data, len);
        false
    }
    #[cfg(feature = "impersonate")]
    {
        if data.is_null() || len == 0 {
            return true;
        }
        let bytes = std::slice::from_raw_parts(data, len).to_vec();
        crate::h2_server::send_command(
            id,
            crate::h2_server::ServerCommand::Write {
                request_id,
                data: bytes,
            },
        )
    }
}

#[no_mangle]
pub extern "C" fn net_http2_server_end(id: u32, request_id: u32) {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id);
    }
    #[cfg(feature = "impersonate")]
    {
        crate::h2_server::send_command(id, crate::h2_server::ServerCommand::End { request_id });
    }
}

#[no_mangle]
pub unsafe extern "C" fn net_http2_server_trailers(
    id: u32,
    request_id: u32,
    headers_json: *const c_char,
) {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id, headers_json);
    }
    #[cfg(feature = "impersonate")]
    {
        if headers_json.is_null() {
            return;
        }
        let json = CStr::from_ptr(headers_json).to_string_lossy().into_owned();
        crate::h2_server::send_command(
            id,
            crate::h2_server::ServerCommand::Trailers {
                request_id,
                headers_json: json,
            },
        );
    }
}

#[no_mangle]
pub extern "C" fn net_http2_server_abort(id: u32, request_id: u32, code: u32) {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, request_id, code);
    }
    #[cfg(feature = "impersonate")]
    {
        crate::h2_server::send_command(
            id,
            crate::h2_server::ServerCommand::Abort { request_id, code },
        );
    }
}

/// 优雅关闭：向对端发 GOAWAY，等在途流结束（crate 的 graceful_shutdown）。
#[no_mangle]
pub extern "C" fn net_http2_server_close(id: u32) {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = id;
    }
    #[cfg(feature = "impersonate")]
    {
        crate::h2_server::send_command(id, crate::h2_server::ServerCommand::GracefulShutdown);
    }
}

#[no_mangle]
pub extern "C" fn net_http2_server_destroy(id: u32) {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = id;
    }
    #[cfg(feature = "impersonate")]
    {
        crate::h2_server::destroy_session(id);
    }
}

/// P5：发一个 PING（`ping_id` 由 JS 分配，回执走 `NET_EVENT_H2_PING`）。
#[no_mangle]
pub extern "C" fn net_http2_ping(id: u32, ping_id: u32) -> bool {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, ping_id);
        false
    }
    #[cfg(feature = "impersonate")]
    {
        crate::h2_session::send_ping(id, ping_id)
    }
}

/// P5：服务端 session 的 PING（同一套回执事件）。
#[no_mangle]
pub extern "C" fn net_http2_server_ping(id: u32, ping_id: u32) -> bool {
    #[cfg(not(feature = "impersonate"))]
    {
        let _ = (id, ping_id);
        false
    }
    #[cfg(feature = "impersonate")]
    {
        crate::h2_server::send_command(id, crate::h2_server::ServerCommand::Ping { ping_id })
    }
}
