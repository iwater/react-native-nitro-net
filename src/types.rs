//! Common types and constants for rust_c_net
//!
//! This module contains shared type definitions and constants
//! used across all network operations.

use std::os::raw::{c_int, c_void};

// -----------------------------------------------------------------------------
// C Callback Definitions
// -----------------------------------------------------------------------------

/// C callback function pointer type for event notifications
pub type CallbackPtr = extern "C" fn(id: u32, event_type: c_int, data: *const u8, len: usize, context: *mut c_void);

// Event Types
pub const NET_EVENT_CONNECT: c_int = 1;
pub const NET_EVENT_DATA: c_int = 2;
pub const NET_EVENT_ERROR: c_int = 3;
pub const NET_EVENT_CLOSE: c_int = 4;
pub const NET_EVENT_WRITTEN: c_int = 5; // Also known as DRAIN
pub const NET_EVENT_CONNECTION: c_int = 6; // For servers (new connection)
pub const NET_EVENT_TIMEOUT: c_int = 7;
pub const NET_EVENT_LOOKUP: c_int = 8;
pub const NET_EVENT_SESSION: c_int = 9;
pub const NET_EVENT_KEYLOG: c_int = 10;
pub const NET_EVENT_OCSP: c_int = 11;
pub const NET_EVENT_BUSY: c_int = 12; // 写通道满，通知上层停止写入（背压）
/// #82：就地 TLS 升级完成（`tls.connect({socket})`）。
///
/// **不是** CONNECT：node 在传进来的 socket 已经连上时不发 `'connect'`（实测 v22），
/// 只在握手完成后发 `'secureConnect'`。JS 侧把这个事件路由到身份校验 + secureConnect。
pub const NET_EVENT_TLS_READY: c_int = 30;

// HTTP/2 session 事件（与 NetSocketEvent 的编号区间分开，避免同一 id 空间混淆）
pub const NET_EVENT_H2_READY: c_int = 20;
pub const NET_EVENT_H2_HEADERS: c_int = 21; // JSON
pub const NET_EVENT_H2_DATA: c_int = 22; // u32 BE requestId + raw bytes
pub const NET_EVENT_H2_TRAILERS: c_int = 23; // JSON
pub const NET_EVENT_H2_END: c_int = 24; // u32 BE requestId
pub const NET_EVENT_H2_ERROR: c_int = 25; // JSON
pub const NET_EVENT_H2_CLOSE: c_int = 26; // 空
pub const NET_EVENT_H2_GOAWAY: c_int = 27; // JSON
pub const NET_EVENT_H2_KEYLOG: c_int = 28; // 原始行
pub const NET_EVENT_H2_DRAIN: c_int = 29; // u32 BE requestId：body 通道恢复可写
/// P5：PING 回执；JSON `{ id, rttMs }`（crate 不暴露对端 payload，门面只报 RTT）。
pub const NET_EVENT_H2_PING: c_int = 31;

/// 服务端通道专用：accept 分流把一条连接交给了 h2 引擎；载荷是 session id 的十进制文本。
/// ⚠️ 7 在 **socket** 通道是 TIMEOUT —— 事件编号按通道分族，这里只看 server 驱动。
pub const NET_EVENT_H2_SERVER_SESSION: c_int = 7;

// -----------------------------------------------------------------------------
// Thread-Safe Pointer Wrapper
// -----------------------------------------------------------------------------

/// 线程安全的裸指针包装器
///
/// # Safety
/// 调用方必须保证：
/// 1. 指针在回调期间保持有效（直到 `net_init` 下次被调用或进程退出）
/// 2. 指向的内存是线程安全的（可以从任意线程安全访问）
/// 3. 回调函数本身是线程安全的
///
/// 这是 FFI 边界的固有限制，调用方负责维护指针生命周期。
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct SendPtr(pub *mut c_void);
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}

// -----------------------------------------------------------------------------
// Configuration
// -----------------------------------------------------------------------------

/// Runtime 配置结构
#[repr(C)]
// 全字段都是 0 值 → 手写 `impl Default` 会撞 clippy::derivable_impls。
// 注：0 的语义就是"用默认值（CPU 核心数）"，与 derive 出来的 0 一致。
#[derive(Default)]
pub struct NetConfig {
    /// 工作线程数，0 表示使用默认值 (CPU 核心数)
    pub worker_threads: u32,
}
