IDRIS ?= idris2

TARGET = openssl-idris
TARGET_VERSION ?= 0.1.0

CC ?= cc
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O3 -Wall -Wextra -Wpedantic

OPENSSL_MIN_VERSION ?= 3.5.0

UNAME := $(shell uname -s)

ifeq ($(UNAME),Darwin)
OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3.5 2>/dev/null)

ifeq ($(wildcard $(OPENSSL_PREFIX)/lib/pkgconfig/openssl.pc),)
OPENSSL_PREFIX := $(shell brew --prefix openssl@3 2>/dev/null)
endif

ifneq ($(strip $(OPENSSL_PREFIX)),)
PKG_CONFIG_PATH := $(OPENSSL_PREFIX)/lib/pkgconfig$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))
endif

EXT = dylib
SHARED = -dynamiclib
else
EXT = so
SHARED = -shared
endif

export PKG_CONFIG_PATH

OPENSSL_PKG_CONFIG = env PKG_CONFIG_PATH="$(PKG_CONFIG_PATH)" $(PKG_CONFIG)

OPENSSL_CFLAGS = $(shell $(OPENSSL_PKG_CONFIG) --cflags openssl)
OPENSSL_LIBS = $(shell $(OPENSSL_PKG_CONFIG) --libs openssl)

CPPFLAGS += $(OPENSSL_CFLAGS)
LDLIBS += $(OPENSSL_LIBS) -pthread

LIB = $(TARGET).$(EXT)

.PHONY: all check-version install clean test-c

all: check-version $(LIB)

check-version:
	@command -v $(PKG_CONFIG) >/dev/null 2>&1 || { \
		echo "Error: pkg-config is not installed."; \
		exit 1; \
	}
	@$(OPENSSL_PKG_CONFIG) --exists openssl || { \
		echo "Error: OpenSSL development files not found."; \
		echo "PKG_CONFIG_PATH=$(PKG_CONFIG_PATH)"; \
		exit 1; \
	}
	@$(OPENSSL_PKG_CONFIG) --atleast-version=$(OPENSSL_MIN_VERSION) openssl || { \
		echo "Error: OpenSSL $(OPENSSL_MIN_VERSION) or newer is required."; \
		echo "Found: $$($(OPENSSL_PKG_CONFIG) --modversion openssl)"; \
		exit 1; \
	}
	@echo "Using OpenSSL $$($(OPENSSL_PKG_CONFIG) --modversion openssl)"
	@echo "OpenSSL CFLAGS: $$($(OPENSSL_PKG_CONFIG) --cflags openssl)"
	@echo "OpenSSL LIBS:   $$($(OPENSSL_PKG_CONFIG) --libs openssl)"

$(LIB): openssl-idris.c openssl-idris.h Makefile | check-version
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -fPIC $(SHARED) \
		$< $(LDFLAGS) $(LDLIBS) -o $@

install: all
	mkdir -p "$$($(IDRIS) --libdir)/openssl-$(TARGET_VERSION)/lib"
	install $(LIB) "$$($(IDRIS) --libdir)/openssl-$(TARGET_VERSION)/lib/"

.native/test: ../test/test.c openssl-idris.c openssl-idris.h Makefile | check-version
	mkdir -p .native
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -I. \
		../test/test.c openssl-idris.c $(LDFLAGS) $(LDLIBS) -o $@

TEST_APP_DIR ?= ../test/build/exec/openssl-test_app

test-c: check-version .native/test
	.native/test

.PHONY: test-install

test-install: all
	mkdir -p "$(TEST_APP_DIR)"
	cp $(LIB) "$(TEST_APP_DIR)/"

clean:
	rm -rf .native $(TARGET).so $(TARGET).dylib
