/**
 * test_tls.c - TLS FFI Integration Tests
 *
 * Tests for TLS features including export_keying_material and enable_trace
 */

#include "rust_c_net.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// Test result counters
static int tests_passed = 0;
static int tests_failed = 0;

// Event tracking
static volatile int connect_received = 0;
static volatile int connection_received = 0;
static volatile int error_received = 0;
static pthread_mutex_t event_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t event_cond = PTHREAD_COND_INITIALIZER;

// Self-signed test certificate (for testing only)
static const char *TEST_CERT_PEM =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBkTCB+wIJAKHBfpegPjGBMA0GCSqGSIb3DQEBCwUAMBExDzANBgNVBAMMBmxv\n"
    "Y2FsaDAeFw0yNDAxMDEwMDAwMDBaFw0yNTAxMDEwMDAwMDBaMBExDzANBgNVBAMM\n"
    "BmxvY2FsMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDvDZ+dJ+EW4Wz/xO+QW8\n"
    "6fmNQzKM3J3xd4T1vhCvH6QLYqJ7tJ3YuL+pL+dC1RuL2nD7vI/0HQBm2MzLQlKp\n"
    "N6MxMC8wHQYDVR0OBBYEFJnG2LHl7d+h2aAMf3VCYP3QaYYUMA4GA1UdDwEB/wQE\n"
    "AwIFoDANBgkqhkiG9w0BAQsFAANBAEvT9L7E7xT7xTqC3pYMz7oV7HuH7Qo6IYDL\n"
    "2pYH6L4FBmZm5hLNdodZ1qTbm3Y+5PJc1J8Q7RkA9h1z7Q7vA0U=\n"
    "-----END CERTIFICATE-----\n";

static const char *TEST_KEY_PEM =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHQCAQEEIKqNo0fL7h7uL8O5YPl8oMYFOq0S6MkMj7H7aT3qBXp0oAcGBSuBBAAK\n"
    "oUQDQgAEDvDZ+dJ+EW4Wz/xO+QW86fmNQzKM3J3xd4T1vhCvH6QLYqJ7tJ3YuL+p\n"
    "L+dC1RuL2nD7vI/0HQBm2MzLQlKpNw==\n"
    "-----END EC PRIVATE KEY-----\n";

// Callback function
static void test_callback(uint32_t id, int event_type, const uint8_t *data,
                          size_t len, void *context) {
  (void)context;
  (void)data;
  (void)len;

  pthread_mutex_lock(&event_mutex);

  switch (event_type) {
  case NET_EVENT_CONNECT:
    printf("  [Event] Socket %u: CONNECT\n", id);
    connect_received = 1;
    break;
  case NET_EVENT_CONNECTION:
    printf("  [Event] Server %u: CONNECTION\n", id);
    connection_received = 1;
    break;
  case NET_EVENT_ERROR:
    printf("  [Event] Socket %u: ERROR: %.*s\n", id, (int)len, data);
    error_received = 1;
    break;
  case NET_EVENT_CLOSE:
    printf("  [Event] Socket %u: CLOSE\n", id);
    break;
  default:
    printf("  [Event] Socket %u: Unknown event %d\n", id, event_type);
    break;
  }

  pthread_cond_broadcast(&event_cond);
  pthread_mutex_unlock(&event_mutex);
}

// Wait for event with timeout
static int wait_for_event(volatile int *flag, int timeout_ms) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_sec += timeout_ms / 1000;
  ts.tv_nsec += (timeout_ms % 1000) * 1000000;
  if (ts.tv_nsec >= 1000000000) {
    ts.tv_sec++;
    ts.tv_nsec -= 1000000000;
  }

  pthread_mutex_lock(&event_mutex);
  while (!*flag) {
    if (pthread_cond_timedwait(&event_cond, &event_mutex, &ts) != 0) {
      pthread_mutex_unlock(&event_mutex);
      return 0; // Timeout
    }
  }
  pthread_mutex_unlock(&event_mutex);
  return 1;
}

// Reset event flags
static void reset_events(void) {
  pthread_mutex_lock(&event_mutex);
  connect_received = 0;
  connection_received = 0;
  error_received = 0;
  pthread_mutex_unlock(&event_mutex);
}

// Test macros
#define TEST_START(name)                                                       \
  printf("\n[TEST] %s\n", name);                                               \
  reset_events();

#define TEST_PASS(name)                                                        \
  printf("[PASS] %s\n", name);                                                 \
  tests_passed++;

#define TEST_FAIL(name, reason)                                                \
  printf("[FAIL] %s: %s\n", name, reason);                                     \
  tests_failed++;

#define ASSERT(cond, name, reason)                                             \
  if (!(cond)) {                                                               \
    TEST_FAIL(name, reason);                                                   \
    return;                                                                    \
  }

// ============================================================================
// Test: enable_trace smoke test (should not crash)
// ============================================================================
static void test_enable_trace(void) {
  const char *name = "enable_trace smoke test";
  TEST_START(name);

  // Create socket
  uint32_t socket_id = net_create_socket();
  ASSERT(socket_id > 0, name, "Failed to create socket");

  // Enable trace - should not crash
  net_socket_enable_trace(socket_id);
  printf("  Trace enabled for socket %u\n", socket_id);

  // Cleanup
  net_destroy_socket(socket_id);

  TEST_PASS(name);
}

// ============================================================================
// Test: export_keying_material without TLS (should fail gracefully)
// ============================================================================
static void test_export_keying_material_no_tls(void) {
  const char *name = "export_keying_material without TLS";
  TEST_START(name);

  // Create socket (not TLS)
  uint32_t socket_id = net_create_socket();
  ASSERT(socket_id > 0, name, "Failed to create socket");

  // Try to export keying material - should return error
  uint8_t buf[32];
  int result = net_socket_export_keying_material(socket_id, 32, "test-label",
                                                 NULL, 0, buf, sizeof(buf));

  printf("  Result: %d (expected negative or zero)\n", result);
  ASSERT(result <= 0, name, "Should fail on non-TLS socket");

  // Cleanup
  net_destroy_socket(socket_id);

  TEST_PASS(name);
}

// ============================================================================
// Test: export_keying_material with invalid socket
// ============================================================================
static void test_export_keying_material_invalid_socket(void) {
  const char *name = "export_keying_material with invalid socket";
  TEST_START(name);

  uint8_t buf[32];
  int result = net_socket_export_keying_material(99999, 32, "test-label", NULL,
                                                 0, buf, sizeof(buf));

  printf("  Result for invalid socket: %d\n", result);
  ASSERT(result == 0, name, "Should return 0 for invalid socket");

  TEST_PASS(name);
}

// ============================================================================
// Test: export_keying_material with null label
// ============================================================================
static void test_export_keying_material_null_label(void) {
  const char *name = "export_keying_material with null label";
  TEST_START(name);

  uint32_t socket_id = net_create_socket();
  ASSERT(socket_id > 0, name, "Failed to create socket");

  uint8_t buf[32];
  int result = net_socket_export_keying_material(socket_id, 32, NULL, NULL, 0,
                                                 buf, sizeof(buf));

  printf("  Result for null label: %d\n", result);
  ASSERT(result <= 0, name, "Should handle null label gracefully");

  net_destroy_socket(socket_id);

  TEST_PASS(name);
}

// ============================================================================
// Main
// ============================================================================
int main(void) {
  printf("===== TLS FFI Integration Tests =====\n");

  // Initialize library
  net_init(test_callback, NULL);
  printf("[INIT] Library initialized\n");

  // Give runtime time to start
  usleep(100000); // 100ms

  // Run tests
  test_enable_trace();
  test_export_keying_material_no_tls();
  test_export_keying_material_invalid_socket();
  test_export_keying_material_null_label();

  // Summary
  printf("\n===== Test Summary =====\n");
  printf("Passed: %d\n", tests_passed);
  printf("Failed: %d\n", tests_failed);
  printf("========================\n");

  return tests_failed > 0 ? 1 : 0;
}
