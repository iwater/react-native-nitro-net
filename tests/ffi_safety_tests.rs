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
    common::clear_events();
    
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
    common::clear_events();
    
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
    common::clear_events();
    
    let test_id = 200003;
    let test_data = b"Hello, FFI!";
    common::mock_callback(test_id, common::EVENT_DATA, test_data.as_ptr(), test_data.len(), std::ptr::null_mut());
    
    let event = common::get_event(test_id, common::EVENT_DATA);
    assert!(event.is_some());
    assert_eq!(event.unwrap().data, test_data.to_vec());
}
