#include "openssl-idris.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <stdint.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error OpenSSL 3.5 or later is required
#endif

/* Capture before returning across the FFI boundary. The first error is
 * retained; the rest of the operation's thread-local queue is drained. */
static uint64_t failure(void) {
    unsigned long code = ERR_get_error();
    ERR_clear_error();
    return code ? (uint64_t)code + 3 : 2;
}

uint64_t idris_openssl_init(void) {
    ERR_clear_error();
    if (OPENSSL_init_ssl(0, NULL) != 1) return failure();
    ERR_clear_error();
    return 0;
}
uint32_t idris_openssl_abi(void) { return 2; }
const char *idris_openssl_version(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}
static uint64_t random_in(OSSL_LIB_CTX *ctx, void *out, uint64_t n, int secret) {
    if (n > SIZE_MAX || (n && !out) || (secret != 0 && secret != 1))
        return 1;
    if (!n) return 0;
    ERR_clear_error();
    int ok = secret ? RAND_priv_bytes_ex(ctx, out, (size_t)n, 0)
                    : RAND_bytes_ex(ctx, out, (size_t)n, 0);
    if (ok != 1) {
        uint64_t err = failure();
        OPENSSL_cleanse(out, (size_t)n);
        return err;
    }
    ERR_clear_error();
    return 0;
}
uint64_t idris_openssl_cleanse(void *p, uint64_t n) {
    if (n > SIZE_MAX || (n && !p)) return 1;
    if (n) OPENSSL_cleanse(p, (size_t)n);
    return 0;
}
int idris_openssl_equal(const void *a, const void *b, uint64_t n) {
    if (n > SIZE_MAX || (n && (!a || !b))) return -1;
    return !n || CRYPTO_memcmp(a, b, (size_t)n) == 0;
}
/* Isolated context: probing never modifies the process default context. */
uint64_t idris_openssl_provider(const char *name) {
    if (!name || !*name) return 1;
    ERR_clear_error();
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    if (!ctx) return failure();
    OSSL_PROVIDER *p = OSSL_PROVIDER_load(ctx, name);
    uint64_t status = p ? 0 : failure();
    if (p && OSSL_PROVIDER_unload(p) != 1) status = failure();
    OSSL_LIB_CTX_free(ctx);
    ERR_clear_error();
    return status;
}
const char *idris_openssl_error_name(uint64_t code) {
    const char *reason = ERR_reason_error_string((unsigned long)code);
    return reason ? reason : "Unknown OpenSSL error";
}

uint64_t idris_openssl_random(void *out, uint64_t n, int secret) {
    return random_in(NULL, out, n, secret);
}
uint64_t idris_openssl_random_in(void *ctx, void *out, uint64_t n,
                                  int secret) {
    if (!ctx) return 1;
    return random_in(ctx, out, n, secret);
}

/* Preserve allocation status on the originating native thread. */
typedef struct {
    uint64_t status;
    void *value;
} allocation_result;

static allocation_result *new_result(void) {
    ERR_clear_error();
    allocation_result *r = OPENSSL_zalloc(sizeof *r);
    if (!r) ERR_clear_error();
    return r;
}
uint64_t idris_openssl_result_status(const void *p) {
    const allocation_result *r = p;
    return r ? r->status : 2;
}
void *idris_openssl_result_value(const void *p) {
    const allocation_result *r = p;
    return r ? r->value : NULL;
}
void idris_openssl_result_free(void *p) { OPENSSL_free(p); }
void *idris_openssl_context_new(void) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    r->value = OSSL_LIB_CTX_new();
    r->status = r->value ? 0 : failure();
    ERR_clear_error();
    return r;
}
void idris_openssl_context_free(void *ctx) {
    OSSL_LIB_CTX_free(ctx);
    ERR_clear_error();
}
void *idris_openssl_provider_load(void *ctx, const char *name) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!ctx || !name || !*name) {
        r->status = 1;
        return r;
    }
    r->value = OSSL_PROVIDER_load(ctx, name);
    r->status = r->value ? 0 : failure();
    ERR_clear_error();
    return r;
}
uint64_t idris_openssl_provider_unload(void *p) {
    if (!p) return 1;
    ERR_clear_error();
    if (OSSL_PROVIDER_unload(p) != 1) return failure();
    ERR_clear_error();
    return 0;
}
