//! `unsafe { net_init(NULL, ...) }` 不应让进程崩掉（Task 31 Step 3 ④）
//!
//! 【为什么单开一个文件】`GLOBAL_CALLBACK` 是**进程级**全局量，Rust 的测试在同一
//! 二进制里是多线程并发跑的。把回调设成 None 会污染同文件里的其它测试，所以
//! 这个用例必须独占一个测试二进制。
//!
//! 【背景】改动前 `net_init` 的签名是 `callback: CallbackPtr`（非 Option 的 fn 指针，
//! 在 Rust 里是**非空类型**）。C 侧传 NULL 时它照样被 `Some((callback, ...))` 存进
//! 全局量，之后 `emit_event` 一调用就跳到地址 0 —— 段错误。改成 `Option<fn>` 后
//! NULL 落进 None，事件静默丢弃。
//!
//! ⚠️ fn 类型必须**内联写开**，不能写 `Option<CallbackPtr>`：cbindgen 不穿透 type
//! alias，会生成 `Option<CallbackPtr>` + 一个只有前向声明的 `struct Option`（C++
//! 侧是不完整类型，编译不过）。内联后生成的仍是裸函数指针，C++ 不受影响。

use std::ptr;

use rust_c_net::runtime::GLOBAL_CALLBACK;
use rust_c_net::{net_connect, net_create_socket, net_destroy_socket, net_init};

#[test]
fn net_init_with_null_callback_does_not_crash() {
    // C 侧传 NULL 的情形
    unsafe { net_init(None, ptr::null_mut()) };

    // 断言真的没装上（而不是"装上了但恰好没崩"）
    assert!(
        GLOBAL_CALLBACK.lock().unwrap().is_none(),
        "net_init(None, ...) 之后 GLOBAL_CALLBACK 必须是 None"
    );

    // 触发一条真实的事件路径：连一个没人监听的端口 → 内部会 emit_event(ERROR)。
    // 改动前这一步就是跳到地址 0。测试进程若崩溃，cargo test 会报 signal 而不是失败。
    let id = net_create_socket();
    assert!(id != 0);
    unsafe { net_connect(id, c"127.0.0.1".as_ptr(), 1); } // port 1：几乎必然 ECONNREFUSED

    // 给后台任务一点时间跑完（emit_event 发生在 tokio 线程上）
    std::thread::sleep(std::time::Duration::from_millis(500));
    net_destroy_socket(id);

    // 再手动 emit 一次，确认 emit_event 在 None 下是 no-op 而不是 panic
    rust_c_net::runtime::emit_event(id, 3, b"manual");
}
