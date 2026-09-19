/**
 * HTTP Parser FFI Integration Tests
 *
 * These tests verify the Rust HTTP parser through its C FFI interface.
 * Run with: make test
 */

#include "rust_c_net.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Test utilities
#define TEST_PASSED "\033[32m✓ PASSED\033[0m"
#define TEST_FAILED "\033[31m✗ FAILED\033[0m"

static int tests_run = 0;
static int tests_passed = 0;

#define RUN_TEST(test_func)                                                    \
  do {                                                                         \
    printf("Running %s... ", #test_func);                                      \
    fflush(stdout);                                                            \
    tests_run++;                                                               \
    if (test_func()) {                                                         \
      printf("%s\n", TEST_PASSED);                                             \
      tests_passed++;                                                          \
    } else {                                                                   \
      printf("%s\n", TEST_FAILED);                                             \
    }                                                                          \
  } while (0)

// Dummy callback for net_init
static void dummy_callback(uint32_t id, int event_type, const uint8_t *data,
                           size_t len, void *context) {
  (void)id;
  (void)event_type;
  (void)data;
  (void)len;
  (void)context;
}

// ============= HTTP Parser Tests =============

/**
 * Test 1: Simple HTTP/1.1 response with Content-Length
 */
int test_simple_response() {
  const char *http_response = "HTTP/1.1 200 OK\r\n"
                              "Content-Type: text/plain\r\n"
                              "Content-Length: 5\r\n"
                              "\r\n"
                              "Hello";

  uint32_t parser = net_http_parser_create(1);
  char buf[4096];

  int result = net_http_parser_feed(parser, (const uint8_t *)http_response,
                                    strlen(http_response), buf, sizeof(buf));

  if (result <= 0) {
    net_http_parser_destroy(parser);
    return 0;
  }

  if (strstr(buf, "\"is_headers\":true") == NULL) {
    net_http_parser_destroy(parser);
    return 0;
  }

  result = net_http_parser_feed(parser, NULL, 0, buf, sizeof(buf));
  net_http_parser_destroy(parser);
  return result > 0;
}

/**
 * Test 2: Response with zero Content-Length
 */
int test_empty_body_response() {
  const char *http_response = "HTTP/1.1 204 No Content\r\n"
                              "Content-Length: 0\r\n"
                              "\r\n";

  uint32_t parser = net_http_parser_create(1);
  char buf[4096];

  int result = net_http_parser_feed(parser, (const uint8_t *)http_response,
                                    strlen(http_response), buf, sizeof(buf));

  if (result <= 0) {
    net_http_parser_destroy(parser);
    return 0;
  }

  if (strstr(buf, "\"complete\":true") == NULL) {
    net_http_parser_destroy(parser);
    return 0;
  }

  net_http_parser_destroy(parser);
  return 1;
}

/**
 * Test 3: Streaming - Headers and body arrive in same packet
 */
int test_streaming_same_packet() {
  const char *http_response = "HTTP/1.1 200 OK\r\n"
                              "Content-Length: 4\r\n"
                              "\r\n"
                              "Echo";

  uint32_t parser = net_http_parser_create(1);
  char buf[4096];

  int result = net_http_parser_feed(parser, (const uint8_t *)http_response,
                                    strlen(http_response), buf, sizeof(buf));

  if (result <= 0) {
    net_http_parser_destroy(parser);
    return 0;
  }

  result = net_http_parser_feed(parser, NULL, 0, buf, sizeof(buf));
  if (result <= 0 || strstr(buf, "\"complete\":true") == NULL) {
    net_http_parser_destroy(parser);
    return 0;
  }

  net_http_parser_destroy(parser);
  return 1;
}

/**
 * Test 4: Chunked Transfer Encoding
 */
int test_chunked_encoding() {
  const char *http_response = "HTTP/1.1 200 OK\r\n"
                              "Transfer-Encoding: chunked\r\n"
                              "\r\n"
                              "5\r\n"
                              "Hello\r\n"
                              "6\r\n"
                              " World\r\n"
                              "0\r\n"
                              "\r\n";

  uint32_t parser = net_http_parser_create(1);
  char buf[4096];

  int result = net_http_parser_feed(parser, (const uint8_t *)http_response,
                                    strlen(http_response), buf, sizeof(buf));

  if (result <= 0) {
    net_http_parser_destroy(parser);
    return 0;
  }

  int max_iterations = 10;
  int complete = 0;
  while (max_iterations-- > 0 && !complete) {
    result = net_http_parser_feed(parser, NULL, 0, buf, sizeof(buf));
    if (result > 0) {
      if (strstr(buf, "\"complete\":true") != NULL) {
        complete = 1;
      }
    } else {
      break;
    }
  }

  net_http_parser_destroy(parser);
  return complete;
}

/**
 * Test 5: HTTP Request parsing (Server mode)
 */
int test_http_request() {
  const char *http_request = "POST /api/test?id=1 HTTP/1.1\r\n"
                             "Host: localhost\r\n"
                             "Content-Type: application/json\r\n"
                             "Content-Length: 13\r\n"
                             "\r\n"
                             "{\"foo\":\"bar\"}";

  uint32_t parser = net_http_parser_create(0);
  char buf[4096];

  int result = net_http_parser_feed(parser, (const uint8_t *)http_request,
                                    strlen(http_request), buf, sizeof(buf));

  if (result <= 0 || strstr(buf, "\"method\":\"POST\"") == NULL) {
    net_http_parser_destroy(parser);
    return 0;
  }

  net_http_parser_destroy(parser);
  return 1;
}

/**
 * Test 6: Buffer too small
 */
int test_buffer_too_small() {
  const char *http_response = "HTTP/1.1 200 OK\r\n"
                              "Content-Length: 0\r\n"
                              "\r\n";

  uint32_t parser = net_http_parser_create(1);
  char small_buf[10];

  int result =
      net_http_parser_feed(parser, (const uint8_t *)http_response,
                           strlen(http_response), small_buf, sizeof(small_buf));

  if (result >= 0) {
    net_http_parser_destroy(parser);
    return 0;
  }

  int required_size = -result;
  char *larger_buf = malloc(required_size + 1);
  result = net_http_parser_feed(parser, NULL, 0, larger_buf, required_size + 1);

  if (result <= 0) {
    free(larger_buf);
    net_http_parser_destroy(parser);
    return 0;
  }

  free(larger_buf);
  net_http_parser_destroy(parser);
  return 1;
}

/**
 * Test 7: Incremental data arrival
 */
int test_incremental_data() {
  const char *part1 = "HTTP/1.1 200 OK\r\n";
  const char *part2 = "Content-Length: 3\r\n";
  const char *part3 = "\r\n";
  const char *part4 = "ABC";

  uint32_t parser = net_http_parser_create(1);
  char buf[4096];
  int result;

  net_http_parser_feed(parser, (const uint8_t *)part1, strlen(part1), buf,
                       sizeof(buf));
  net_http_parser_feed(parser, (const uint8_t *)part2, strlen(part2), buf,
                       sizeof(buf));
  result = net_http_parser_feed(parser, (const uint8_t *)part3, strlen(part3),
                                buf, sizeof(buf));

  if (result <= 0) {
    net_http_parser_destroy(parser);
    return 0;
  }

  result = net_http_parser_feed(parser, (const uint8_t *)part4, strlen(part4),
                                buf, sizeof(buf));
  net_http_parser_destroy(parser);
  return (result > 0 && strstr(buf, "\"complete\":true") != NULL);
}

/**
 * Test 8: Feed empty after complete message
 */
int test_empty_feed_after_complete() {
  const char *http_response = "HTTP/1.1 200 OK\r\n"
                              "Content-Length: 4\r\n"
                              "\r\n"
                              "Echo";

  uint32_t parser = net_http_parser_create(1);
  char buf[4096];
  int result;

  net_http_parser_feed(parser, (const uint8_t *)http_response,
                       strlen(http_response), buf, sizeof(buf));
  result = net_http_parser_feed(parser, NULL, 0, buf, sizeof(buf));

  if (!(result > 0 && strstr(buf, "\"complete\":true"))) {
    net_http_parser_destroy(parser);
    return 0;
  }

  result = net_http_parser_feed(parser, NULL, 0, buf, sizeof(buf));
  if (result != 0) {
    net_http_parser_destroy(parser);
    return 0;
  }

  net_http_parser_destroy(parser);
  return 1;
}

/**
 * Test 9: Incremental chunked data arrival
 */
int test_chunked_incremental() {
  uint32_t parser = net_http_parser_create(1);
  char buf[4096];
  int result;

  const char *headers = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
  result = net_http_parser_feed(parser, (const uint8_t *)headers,
                                strlen(headers), buf, sizeof(buf));
  if (result <= 0) {
    net_http_parser_destroy(parser);
    return 0;
  }

  const char *chunk1 = "5\r\nHello\r\n";
  result = net_http_parser_feed(parser, (const uint8_t *)chunk1, strlen(chunk1),
                                buf, sizeof(buf));
  if (result <= 0) {
    net_http_parser_destroy(parser);
    return 0;
  }

  const char *term = "0\r\n\r\n";
  result = net_http_parser_feed(parser, (const uint8_t *)term, strlen(term),
                                buf, sizeof(buf));
  net_http_parser_destroy(parser);
  return (result > 0 && strstr(buf, "\"complete\":true") != NULL);
}

/**
 * Test 10: 1xx Intermediate response followed by final response
 */
int test_1xx_intermediate() {
  uint32_t parser = net_http_parser_create(1);
  char buf[4096];
  int result;

  const char *msg = "HTTP/1.1 100 Continue\r\n"
                    "Custom-Info: test\r\n"
                    "\r\n"
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Length: 5\r\n"
                    "\r\n"
                    "Hello";

  result = net_http_parser_feed(parser, (const uint8_t *)msg, strlen(msg), buf,
                                sizeof(buf));
  if (result <= 0 || strstr(buf, "\"status\":100") == NULL) {
    printf("DEBUG 1xx Step 1: result=%d, buf=%s\n", result, buf);
    net_http_parser_destroy(parser);
    return 0;
  }

  result = net_http_parser_feed(parser, NULL, 0, buf, sizeof(buf));
  if (result <= 0 || strstr(buf, "\"status\":200") == NULL) {
    printf("DEBUG 1xx Step 2: result=%d, buf=%s\n", result, buf);
    net_http_parser_destroy(parser);
    return 0;
  }

  result = net_http_parser_feed(parser, NULL, 0, buf, sizeof(buf));
  if (result <= 0 || strstr(buf, "\"complete\":true") == NULL) {
    printf("DEBUG 1xx Step 3: result=%d, buf=%s\n", result, buf);
    net_http_parser_destroy(parser);
    return 0;
  }

  // Body 不再内嵌在 metadata JSON 里，需经 net_http_parser_get_body 单独取
  uint8_t body[64];
  uintptr_t body_len = net_http_parser_get_body(parser, body, sizeof(body));
  int body_ok = (body_len == 5 && memcmp(body, "Hello", 5) == 0);
  if (!body_ok) {
    printf("DEBUG 1xx Step 3 body: len=%lu\n", (unsigned long)body_len);
  }

  net_http_parser_destroy(parser);
  // "Hello" in ASCII
  return (result > 0 && strstr(buf, "\"complete\":true") != NULL && body_ok);
}

/**
 * Test 11: Chunked encoding with Trailers
 */
int test_chunked_trailers() {
  uint32_t parser = net_http_parser_create(1);
  char buf[4096];
  int result;

  const char *msg = "HTTP/1.1 200 OK\r\n"
                    "Transfer-Encoding: chunked\r\n"
                    "\r\n"
                    "5\r\nHello\r\n"
                    "0\r\n"
                    "X-Trailer: test\r\n"
                    "\r\n";

  result = net_http_parser_feed(parser, (const uint8_t *)msg, strlen(msg), buf,
                                sizeof(buf));
  // First call returns headers
  if (result <= 0 || strstr(buf, "\"status\":200") == NULL) {
    printf("DEBUG Trailers Step 1: result=%d, buf=%s\n", result, buf);
  }

  result = net_http_parser_feed(parser, NULL, 0, buf, sizeof(buf));
  // Second call returns body + trailers + complete
  if (result <= 0 || strstr(buf, "\"complete\":true") == NULL) {
    printf("DEBUG Trailers Step 2: result=%d, buf=%s\n", result, buf);
  }

  net_http_parser_destroy(parser);
  return (result > 0 && strstr(buf, "\"complete\":true") != NULL);
}

// ============= Main =============

int main() {
  printf("\n===== Rust C Net FFI Integration Tests =====\n\n");

  net_init(dummy_callback, NULL);

  RUN_TEST(test_simple_response);
  RUN_TEST(test_empty_body_response);
  RUN_TEST(test_streaming_same_packet);
  RUN_TEST(test_chunked_encoding);
  RUN_TEST(test_http_request);
  RUN_TEST(test_buffer_too_small);
  RUN_TEST(test_incremental_data);
  RUN_TEST(test_empty_feed_after_complete);
  RUN_TEST(test_chunked_incremental);
  RUN_TEST(test_1xx_intermediate);
  RUN_TEST(test_chunked_trailers);

  printf("\n===== Results =====\n");
  printf("Tests run: %d\n", tests_run);
  printf("Tests passed: %d\n", tests_passed);
  printf("Tests failed: %d\n", tests_run - tests_passed);

  return (tests_passed == tests_run) ? 0 : 1;
}
