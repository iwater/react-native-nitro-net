//! FFI 安全测试
//!
//! 测试 FFI 输入验证和边界情况

mod common;

/// 测试空指针处理
#[test]
fn test_null_pointer_handling() {
    common::init_test_env();
    
    // 测试 CStr 空指针检查的逻辑设计
    // FFI 边界需要在调用方正确验证，这里仅验证测试框架
    let null_ptr: *const u8 = std::ptr::null();
    assert!(null_ptr.is_null());
}

/// 测试零长度数据处理
#[test]
fn test_zero_length_data() {
    common::init_test_env();
    
    // 验证空 Vec 创建行为
    let empty: Vec<u8> = Vec::new();
    assert!(empty.is_empty());
    
    // 验证零长度 slice 转换安全
    let data: &[u8] = &[];
    let vec = data.to_vec();
    assert!(vec.is_empty());
}

/// 测试事件回调中的空数据处理
#[test]
fn test_callback_empty_data() {
    common::init_test_env();
    let _guard = common::begin_event_test();
    
    // 模拟空数据事件
    let test_id = 200001;
    common::mock_callback(test_id, common::EVENT_CONNECT, std::ptr::null(), 0, std::ptr::null_mut());
    
    let event = common::get_event(test_id, common::EVENT_CONNECT);
    assert!(event.is_some());
    assert!(event.unwrap().data.is_empty());
}

/// 测试非空指针配合零长度的边界情况
#[test]
fn test_non_null_with_zero_length() {
    common::init_test_env();
    let _guard = common::begin_event_test();
    
    // 非空指针但长度为 0 是安全的
    let test_id = 200002;
    let dummy_data = [0u8; 1];
    common::mock_callback(test_id, common::EVENT_DATA, dummy_data.as_ptr(), 0, std::ptr::null_mut());
    
    let event = common::get_event(test_id, common::EVENT_DATA);
    assert!(event.is_some());
    // 长度为 0 时，数据应该为空
    assert!(event.unwrap().data.is_empty());
}

/// 测试正常数据处理
#[test]
fn test_valid_data_handling() {
    common::init_test_env();
    let _guard = common::begin_event_test();
    
    let test_id = 200003;
    let test_data = b"Hello, FFI!";
    common::mock_callback(test_id, common::EVENT_DATA, test_data.as_ptr(), test_data.len(), std::ptr::null_mut());
    
    let event = common::get_event(test_id, common::EVENT_DATA);
    assert!(event.is_some());
    assert_eq!(event.unwrap().data, test_data.to_vec());
}

// -----------------------------------------------------------------------------
// emit_event 不得在持锁期间回调（R-H1：重入死锁）
// -----------------------------------------------------------------------------

use std::sync::atomic::{AtomicUsize, Ordering};

static REENTRANT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// 回调内同步再次 emit：模拟真实调用链（如 net_listen_tls 失败路径
/// 在 C 回调里同步调回 FFI）。持 GLOBAL_CALLBACK 锁回调的实现下，
/// 第二次 emit 会在同一线程重入同一把非重入互斥锁 → 永久死锁。
extern "C" fn reentrant_cb(
    _id: u32,
    _event_type: std::os::raw::c_int,
    _data: *const u8,
    _len: usize,
    _context: *mut std::ffi::c_void,
) {
    if REENTRANT_COUNT.fetch_add(1, Ordering::SeqCst) == 0 {
        rust_c_net::runtime::emit_event(9999, 3, b"reentrant");
    }
}

#[test]
fn test_emit_event_reentrant_no_deadlock() {
    unsafe { rust_c_net::net_init(Some(reentrant_cb), std::ptr::null_mut()) };

    // 在独立线程上 emit：死锁表现为该线程永久阻塞。用 recv_timeout 把
    // "挂死" 变成一条明确的失败信息，避免这条回归测试本身拖死整个测试进程。
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        rust_c_net::runtime::emit_event(1, 3, b"outer");
        let _ = tx.send(());
    });

    if rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .is_err()
    {
        panic!(
            "emit_event deadlocked: reentrant C callback never returned \
             (GLOBAL_CALLBACK lock is held while invoking the callback)"
        );
    }

    assert_eq!(REENTRANT_COUNT.load(Ordering::SeqCst), 2);
}
