#include "openssl-idris.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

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
uint32_t idris_openssl_abi(void) { return 3; }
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

/* Preserve allocation status and error frames on the native thread. */
typedef struct {
    uint64_t code;
    char *file;
    int line;
    char *function;
    char *data;
    int flags;
} error_frame;

typedef struct {
    uint64_t status;
    void *value;
    error_frame *errors;
    size_t count;
    int incomplete;
} allocation_result;

/* Use libc for diagnostic snapshots so allocation failure cannot append
 * OpenSSL errors while its error queue is being drained. */
static char *copy_text(const char *src, int *incomplete) {
    if (!src) return NULL;
    size_t size = strlen(src) + 1;
    char *dst = malloc(size);
    if (dst) memcpy(dst, src, size);
    else *incomplete = 1;
    return dst;
}

static void capture(allocation_result *r) {
    unsigned long code;
    const char *file, *function, *data;
    int line, flags;
    r->status = 2;
    while ((code = ERR_get_error_all(&file, &line, &function,
                                     &data, &flags)) != 0) {
        if (r->status == 2) r->status = (uint64_t)code + 3;
        if (r->count == SIZE_MAX / sizeof *r->errors) {
            r->incomplete = 1;
            continue;
        }
        error_frame *next = realloc(r->errors,
            (r->count + 1) * sizeof *r->errors);
        if (!next) {
            r->incomplete = 1;
            /* Drain remaining entries without allocating anything. */
            ERR_clear_error();
            break;
        }
        r->errors = next;
        error_frame *frame = &r->errors[r->count++];
        frame->code = (uint64_t)code;
        frame->file = copy_text(file, &r->incomplete);
        frame->line = line;
        frame->function = copy_text(function, &r->incomplete);
        frame->flags = flags;
        frame->data = (flags & ERR_TXT_STRING)
            ? copy_text(data, &r->incomplete) : NULL;
    }
    ERR_clear_error();
}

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
void idris_openssl_result_free(void *p) {
    allocation_result *r = p;
    if (!r) return;
    for (size_t i = 0; i < r->count; ++i) {
        error_frame *f = &r->errors[i];
        free(f->file);
        free(f->function);
        if (f->data) {
            OPENSSL_cleanse(f->data, strlen(f->data));
            free(f->data);
        }
    }
    free(r->errors);
    OPENSSL_free(r);
}
uint64_t idris_openssl_result_count(const void *p) {
    const allocation_result *r = p;
    return r ? r->count : 0;
}
static const error_frame *get_frame(const void *p, uint64_t i) {
    const allocation_result *r = p;
    return r && i < r->count ? &r->errors[i] : NULL;
}
uint64_t idris_openssl_result_code(const void *p, uint64_t i) {
    const error_frame *f = get_frame(p, i);
    return f ? f->code : 0;
}
const char *idris_openssl_result_file(const void *p, uint64_t i) {
    const error_frame *f = get_frame(p, i);
    return f && f->file ? f->file : "";
}
int idris_openssl_result_line(const void *p, uint64_t i) {
    const error_frame *f = get_frame(p, i);
    return f ? f->line : 0;
}
const char *idris_openssl_result_function(const void *p, uint64_t i) {
    const error_frame *f = get_frame(p, i);
    return f && f->function ? f->function : "";
}
const char *idris_openssl_result_data(const void *p, uint64_t i) {
    const error_frame *f = get_frame(p, i);
    return f && f->data ? f->data : "";
}
int idris_openssl_result_flags(const void *p, uint64_t i) {
    const error_frame *f = get_frame(p, i);
    return f ? f->flags : 0;
}
int idris_openssl_result_incomplete(const void *p) {
    const allocation_result *r = p;
    return r ? r->incomplete : 1;
}
void *idris_openssl_context_new(void) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    r->value = OSSL_LIB_CTX_new();
    if (!r->value) capture(r);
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
    if (!r->value) capture(r);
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

/* Result-returning variants retain all queued error codes. ABI 2 scalar
 * entry points remain available for native callers. */
void *idris_openssl_init_result(void) {
    allocation_result *r = new_result();
    if (r && OPENSSL_init_ssl(0, NULL) != 1) capture(r);
    ERR_clear_error();
    return r;
}
void *idris_openssl_random_result(void *ctx, void *out, uint64_t n,
                                  int secret, int explicit_ctx) {
    allocation_result *r = new_result();
    if (!r) {
        if ((!explicit_ctx || ctx) && n <= SIZE_MAX && out && n &&
            (secret == 0 || secret == 1)) OPENSSL_cleanse(out, (size_t)n);
        return NULL;
    }
    if ((explicit_ctx && !ctx) || n > SIZE_MAX || (n && !out) ||
        (secret != 0 && secret != 1)) {
        r->status = 1;
        return r;
    }
    if (!n) return r;
    int ok = secret ? RAND_priv_bytes_ex(ctx, out, (size_t)n, 0)
                    : RAND_bytes_ex(ctx, out, (size_t)n, 0);
    if (ok != 1) {
        capture(r);
        OPENSSL_cleanse(out, (size_t)n);
    }
    ERR_clear_error();
    return r;
}
void *idris_openssl_unload_result(void *p) {
    /* Release even if allocation of the diagnostic wrapper fails. */
    allocation_result *r = new_result();
    if (!p) { if (r) r->status = 1; return r; }
    if (OSSL_PROVIDER_unload(p) != 1 && r) capture(r);
    ERR_clear_error();
    return r;
}
void *idris_openssl_probe_result(const char *name) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!name || !*name) { r->status = 1; return r; }
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    if (!ctx) { capture(r); return r; }
    OSSL_PROVIDER *p = OSSL_PROVIDER_load(ctx, name);
    if (!p) capture(r);
    else if (OSSL_PROVIDER_unload(p) != 1) capture(r);
    OSSL_LIB_CTX_free(ctx);
    ERR_clear_error();
    return r;
}

/* Secure heap configuration is process-global. Never silently fall back
 * to ordinary allocation when the caller requests the secure heap. */
void *idris_openssl_secure_init(uint64_t size, uint64_t minimum) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!size || !minimum || size > SIZE_MAX || minimum > SIZE_MAX ||
        minimum > size || (size & (size - 1)) ||
        (minimum & (minimum - 1))) { r->status = 1; return r; }
    if (CRYPTO_secure_malloc_initialized()) { r->status = 1; return r; }
    int ok = CRYPTO_secure_malloc_init((size_t)size, (size_t)minimum);
    if (!ok) capture(r);
    else if (ok != 1) r->status = 3; /* initialized, protection incomplete */
    ERR_clear_error();
    return r;
}
void *idris_openssl_secret_new(uint64_t n, int secure) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!n || n > SIZE_MAX || (secure != 0 && secure != 1)) {
        r->status = 1; return r;
    }
    if (secure && !CRYPTO_secure_malloc_initialized()) {
        r->status = 1; return r;
    }
    r->value = secure ? OPENSSL_secure_zalloc((size_t)n)
                      : OPENSSL_zalloc((size_t)n);
    if (!r->value) capture(r);
    else if (secure && !CRYPTO_secure_allocated(r->value)) {
        OPENSSL_clear_free(r->value, (size_t)n);
        r->value = NULL;
        r->status = 2;
    }
    ERR_clear_error();
    return r;
}
void idris_openssl_secret_free(void *p, uint64_t n) {
    if (!p || n > SIZE_MAX) return;
    if (CRYPTO_secure_allocated(p)) OPENSSL_secure_clear_free(p, (size_t)n);
    else OPENSSL_clear_free(p, (size_t)n);
}

void *idris_openssl_random_default_result(void *out, uint64_t n, int secret) {
    return idris_openssl_random_result(NULL, out, n, secret, 0);
}

uint64_t idris_openssl_secret_copy(void *dst, const void *src, uint64_t n) {
    if (n > SIZE_MAX || (n && (!dst || !src))) return 1;
    if (n) memmove(dst, src, (size_t)n);
    return 0;
}
