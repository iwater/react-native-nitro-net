#ifndef RUST_C_NET_H
#define RUST_C_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Callback function type
typedef void (*NetCallback)(uint32_t id, int event_type, const uint8_t *data,
                            size_t len, void *context);

// Init
void net_init(NetCallback callback, void *context);
void net_init_with_config(NetCallback callback, void *context,
                          uint32_t worker_threads);

// HTTP Parser
uint32_t net_http_parser_create(int mode);
int net_http_parser_feed(uint32_t id, const uint8_t *data, size_t len,
                         char *buf, size_t buf_len);
// Body 不内嵌在 net_http_parser_feed 返回的 metadata JSON 内，需单独取：
// 传 buf=NULL/len=0 只查询长度；取到后 body 即被消费。
uintptr_t net_http_parser_get_body(uint32_t id, uint8_t *buf, uintptr_t len);
void net_http_parser_destroy(uint32_t id);

// Socket (minimal for tests)
uint32_t net_create_socket(void);
void net_connect(uint32_t id, const char *host, int port);
void net_write(uint32_t id, const uint8_t *data, size_t len);
void net_close(uint32_t id);
void net_destroy_socket(uint32_t id);

// Server (minimal for tests)
uint32_t net_create_server(void);
void net_listen(uint32_t id, int port, const char *host, int backlog, bool ipv6_only,
                bool reuse_port);
void net_server_close(uint32_t id);
void net_destroy_server(uint32_t id);
size_t net_get_server_local_address(uint32_t id, char *buf, size_t len);

// Secure Context
uint32_t net_create_secure_context(const char *cert_pem, const char *key_pem);
void net_destroy_secure_context(uint32_t id);

// TLS Socket
void net_connect_tls(uint32_t id, const char *host, int port, const char *sni,
                     int reject_unauthorized);
void net_listen_tls(uint32_t id, int port, int backlog, bool ipv6_only,
                    bool reuse_port, uint32_t secure_context_id);

// TLS Features
void net_socket_enable_trace(uint32_t id);
int net_socket_export_keying_material(uint32_t id, size_t length,
                                      const char *label, const uint8_t *context,
                                      size_t context_len, uint8_t *buf,
                                      size_t buf_len);

// TLS Inspection
size_t net_get_protocol(uint32_t id, char *buf, size_t len);
size_t net_get_cipher(uint32_t id, char *buf, size_t len);
size_t net_get_alpn(uint32_t id, char *buf, size_t len);

// Event Types
#define NET_EVENT_CONNECT 1
#define NET_EVENT_DATA 2
#define NET_EVENT_ERROR 3
#define NET_EVENT_CLOSE 4
#define NET_EVENT_CONNECTION 6

#ifdef __cplusplus
}
#endif

#endif // RUST_C_NET_H
