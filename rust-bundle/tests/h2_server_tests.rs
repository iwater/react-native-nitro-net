//! HTTP/2 **服务端** engine（M5-3 P3）：h2c accept → 请求事件 → respond/write/end。
//!
//! 客户端用 crate 自带的 `client`（独立于本库的 JS/门面），这样测的是原生引擎本身。

#![cfg(feature = "impersonate")]

mod common;

use std::time::Duration;

use bytes::Bytes;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use rust_c_net::h2_server::{send_command, start_session, ServerCommand, ServerMeta};

fn test_meta() -> ServerMeta {
    ServerMeta {
        alpn: None,
        protocol: None,
        cipher: None,
        cipher_standard_name: None,
        peer_cert_json: None,
        local_address: String::new(),
        remote_address: String::new(),
        session_reused: false,
    }
}

async fn accept_and_start(listener: TcpListener) -> u32 {
    let (tcp, _) = listener.accept().await.unwrap();
    start_session(tcp, test_meta(), None)
}

#[test]
fn h2c_server_serves_a_get_and_a_post_body() {
    common::init_test_env();
    let _guard = common::begin_event_test();
    unsafe { rust_c_net::net_init(Some(common::mock_callback), std::ptr::null_mut()) };
    let runtime = rust_c_net::runtime::get_runtime();

    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (id_tx, id_rx) = oneshot::channel();
        tokio::spawn(async move {
            let id = accept_and_start(listener).await;
            let _ = id_tx.send(id);
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send, connection) = http2::client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let session_id = id_rx.await.unwrap();

        // ---- GET /hello：服务端收到 HEADERS(endStream) ----
        let request = http::Request::builder()
            .method("GET")
            .uri("http://example.test/hello")
            .body(())
            .unwrap();
        let (response_future, _stream) = send.send_request(request, true).unwrap();

        let headers_event = common::wait_for_event(
            session_id,
            common::EVENT_H2_HEADERS,
            3000,
        )
        .await
        .unwrap_or_else(|| panic!("server should emit HEADERS; events={:?}", common::get_events().iter().map(|e| (e.id, e.event_type, String::from_utf8_lossy(&e.data).to_string())).collect::<Vec<_>>()));
        let payload: serde_json::Value = serde_json::from_slice(&headers_event.data).unwrap();
        assert_eq!(payload["endStream"], true);
        let headers = payload["headers"].as_array().unwrap();
        let pairs: Vec<(String, String)> = headers
            .iter()
            .map(|pair| {
                (
                    pair[0].as_str().unwrap().to_string(),
                    pair[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert!(pairs.contains(&(":path".to_string(), "/hello".to_string())), "{pairs:?}");
        assert!(pairs.contains(&(":method".to_string(), "GET".to_string())), "{pairs:?}");
        assert!(
            pairs.contains(&(":authority".to_string(), "example.test".to_string())),
            "{pairs:?}"
        );
        let request_id = payload["requestId"].as_u64().unwrap() as u32;

        assert!(send_command(
            session_id,
            ServerCommand::Respond {
                request_id,
                headers_json: "[[\":status\",\"200\"],[\"x-test\",\"yes\"]]".to_string(),
                end_stream: false,
            },
        ));
        assert!(send_command(
            session_id,
            ServerCommand::Write {
                request_id,
                data: b"hello".to_vec(),
            },
        ));
        assert!(send_command(session_id, ServerCommand::End { request_id }));

        let response = response_future.await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers().get("x-test").unwrap(), "yes");
        let mut body = response.into_body();
        let mut collected = Vec::new();
        while let Some(chunk) = body.data().await {
            collected.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(collected, b"hello");

        // ---- POST /echo：请求体事件 DATA + END，服务端回显长度 ----
        let request = http::Request::builder()
            .method("POST")
            .uri("http://example.test/echo")
            .body(())
            .unwrap();
        let (response_future, mut upload) = send.send_request(request, false).unwrap();
        upload.send_data(Bytes::from_static(b"abc"), false).unwrap();
        upload.send_data(Bytes::from_static(b"def"), true).unwrap();

        // 等第二组事件：HEADERS（endStream=false）→ DATA → END
        let mut second_id: Option<u32> = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut body_bytes = Vec::new();
        let mut saw_end = false;
        while tokio::time::Instant::now() < deadline && !saw_end {
            for event in common::get_events() {
                if event.id != session_id {
                    continue;
                }
                match event.event_type {
                    common::EVENT_H2_HEADERS => {
                        let payload: serde_json::Value =
                            serde_json::from_slice(&event.data).unwrap();
                        if payload["endStream"] == false {
                            second_id = payload["requestId"].as_u64().map(|v| v as u32);
                        }
                    }
                    common::EVENT_H2_DATA => {
                        if let Some(id) = second_id {
                            if event.data.len() >= 4
                                && u32::from_be_bytes(event.data[..4].try_into().unwrap()) == id
                            {
                                body_bytes.extend_from_slice(&event.data[4..]);
                            }
                        }
                    }
                    common::EVENT_H2_END => {
                        if let Some(id) = second_id {
                            if event.data.len() >= 4
                                && u32::from_be_bytes(event.data[..4].try_into().unwrap()) == id
                            {
                                saw_end = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(saw_end, "server should see the request body end");
        assert_eq!(body_bytes, b"abcdef");
        let request_id = second_id.expect("POST headers event");

        assert!(send_command(
            session_id,
            ServerCommand::Respond {
                request_id,
                headers_json: "[[\":status\",\"201\"]]".to_string(),
                end_stream: false,
            },
        ));
        assert!(send_command(
            session_id,
            ServerCommand::Write {
                request_id,
                data: body_bytes.clone(),
            },
        ));
        assert!(send_command(session_id, ServerCommand::End { request_id }));

        let response = response_future.await.unwrap();
        assert_eq!(response.status(), 201);
        let mut body = response.into_body();
        let mut collected = Vec::new();
        while let Some(chunk) = body.data().await {
            collected.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(collected, b"abcdef");

        send_command(session_id, ServerCommand::Shutdown);
    });
}
