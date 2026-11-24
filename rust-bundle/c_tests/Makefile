# Makefile for Rust C Net FFI Integration Tests

# Paths
RUST_LIB_DIR := ../target/release
RUST_LIB := $(RUST_LIB_DIR)/librust_c_net.a

# Compiler settings
CC := clang
CFLAGS := -Wall -Wextra -g -I.

# macOS frameworks needed by Rust
LDFLAGS := -L$(RUST_LIB_DIR) -lrust_c_net \
           -framework Security -framework CoreFoundation \
           -liconv -lresolv

# Test executables
TESTS := test_http_parser test_tls

.PHONY: all clean test build_rust

all: $(TESTS)

# Build Rust library first
build_rust:
	@echo "Building Rust library..."
	cd .. && cargo build --release

# Compile test executables
test_http_parser: test_http_parser.c rust_c_net.h $(RUST_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

test_tls: test_tls.c rust_c_net.h $(RUST_LIB)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# Ensure Rust lib exists
$(RUST_LIB): build_rust

# Run tests
test: $(TESTS)
	@echo "\n===== Running FFI Integration Tests =====\n"
	./test_http_parser
	@echo ""
	./test_tls

# Clean
clean:
	rm -f $(TESTS)

# Help
help:
	@echo "Makefile for Rust C Net FFI Tests"
	@echo ""
	@echo "Targets:"
	@echo "  all        - Build all tests"
	@echo "  test       - Build and run all tests"
	@echo "  clean      - Remove built files"
	@echo "  build_rust - Build the Rust library"
