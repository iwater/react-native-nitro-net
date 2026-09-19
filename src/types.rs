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
pub struct NetConfig {
    /// 工作线程数，0 表示使用默认值 (CPU 核心数)
    pub worker_threads: u32,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            worker_threads: 0, // 0 = 使用默认值
        }
    }
}
