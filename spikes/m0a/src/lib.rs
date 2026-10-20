//! 供包体测量使用：真实引用 btls / wreq-proto / http2，避免静态库被链接器裁空。

use btls::ssl::{Ssl, SslContextBuilder, SslMethod};
use wreq_proto::http2::Http2Options;

pub fn touch() -> usize {
    let ctx = SslContextBuilder::new(SslMethod::tls()).expect("btls context").build();
    let ssl = Ssl::new(&ctx).expect("btls ssl");
    let opts = Http2Options::builder()
        .initial_window_size(6_291_456u32)
        .build();
    // 用结果做点事，确保符号不被优化掉
    ssl.is_server() as usize + opts.initial_window_size as usize
}
