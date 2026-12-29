#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "openssl-idris.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <unistd.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error OpenSSL 3.5 or later is required
#endif

/* Capture before returning across the FFI boundary. The first error is
 * retained. The rest of the operation's thread-local queue is drained. */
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
uint32_t idris_openssl_abi(void) { return 8; }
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
    uint64_t number;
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

/* EVP operations. All failures are captured before cleanup. */

static int buffer_ok(const void *p, uint64_t n) {
    return n <= SIZE_MAX && (!n || p != NULL);
}

/* A digest context owns its fetched algorithm and is single-finalization. */
typedef struct {
    EVP_MD *md;
    EVP_MD_CTX *ctx;
    int finished;
} digest_state;

void idris_openssl_digest_free(void *ptr) {
    digest_state *s = ptr;
    if (s) {
        EVP_MD_CTX_free(s->ctx);
        EVP_MD_free(s->md);
        OPENSSL_free(s);
    }
}

void *idris_openssl_digest_new(void *ctx, const char *name) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!ctx || !name || !*name) { r->status = 1; return r; }
    digest_state *s = OPENSSL_zalloc(sizeof *s);
    if (s) {
        s->md = EVP_MD_fetch(ctx, name, NULL);
        if (s->md) s->ctx = EVP_MD_CTX_new();
    }
    if (!s || !s->ctx || EVP_DigestInit_ex2(s->ctx, s->md, NULL) != 1) {
        capture(r);
        idris_openssl_digest_free(s);
    } else r->value = s;
    ERR_clear_error();
    return r;
}

void *idris_openssl_digest_update(void *ptr, const void *in, uint64_t n) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    digest_state *s = ptr;
    if (!s || s->finished || !buffer_ok(in, n)) { r->status = 1; return r; }
    if (n && EVP_DigestUpdate(s->ctx, in, (size_t)n) != 1) {
        s->finished = 1;
        capture(r);
    }
    ERR_clear_error();
    return r;
}

void *idris_openssl_digest_final(void *ptr, void *out, uint64_t n) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    digest_state *s = ptr;
    if (!s || s->finished || !n || !buffer_ok(out, n)) {
        r->status = 1; return r;
    }
    int xof = (EVP_MD_get_flags(s->md) & EVP_MD_FLAG_XOF) != 0;
    int size = EVP_MD_get_size(s->md);
    if (!xof && (size <= 0 || n != (uint64_t)size)) {
        r->status = 1; return r;
    }
    s->finished = 1;
    unsigned int actual = 0;
    int ok = xof ? EVP_DigestFinalXOF(s->ctx, out, (size_t)n)
                 : EVP_DigestFinal_ex(s->ctx, out, &actual);
    if (ok != 1 || (!xof && actual != n)) {
        capture(r); OPENSSL_cleanse(out, (size_t)n);
    }
    ERR_clear_error();
    return r;
}

/* EVP_MAC: algorithm and parameter selection are restricted by Idris. */
typedef struct {
    EVP_MAC *mac;
    EVP_MAC_CTX *ctx;
    int finished;
} mac_state;

void idris_openssl_mac_free(void *ptr) {
    mac_state *s = ptr;
    if (s) {
        EVP_MAC_CTX_free(s->ctx);
        EVP_MAC_free(s->mac);
        OPENSSL_free(s);
    }
}

void *idris_openssl_mac_new(void *ctx, const char *name, const char *param,
                           const void *key, uint64_t keylen, uint64_t outlen,
                           const void *custom, uint64_t customlen) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!ctx || !name || !param || !keylen || !buffer_ok(key, keylen) ||
        !outlen || outlen > SIZE_MAX || !buffer_ok(custom, customlen)) {
        r->status = 1; return r;
    }
    OSSL_PARAM params[3];
    size_t i = 0, size = (size_t)outlen;
    if (strcmp(name, "HMAC") == 0 && !customlen)
        params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                       (char *)param, 0);
    else if (strcmp(name, "CMAC") == 0 && !customlen)
        params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
                                                       (char *)param, 0);
    else if (strcmp(name, "KMAC-128") == 0 || strcmp(name, "KMAC-256") == 0) {
        params[i++] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size);
        if (customlen) params[i++] = OSSL_PARAM_construct_octet_string(
            OSSL_MAC_PARAM_CUSTOM, (void *)custom, (size_t)customlen);
    }
    else { r->status = 1; return r; }
    params[i] = OSSL_PARAM_construct_end();
    mac_state *s = OPENSSL_zalloc(sizeof *s);
    if (s) {
        s->mac = EVP_MAC_fetch(ctx, name, NULL);
        if (s->mac) s->ctx = EVP_MAC_CTX_new(s->mac);
    }
    if (!s || !s->ctx || EVP_MAC_init(s->ctx, key, (size_t)keylen, params) != 1 ||
        EVP_MAC_CTX_get_mac_size(s->ctx) != size) {
        capture(r); idris_openssl_mac_free(s);
    } else r->value = s;
    ERR_clear_error();
    return r;
}

void *idris_openssl_mac_update(void *ptr, const void *in, uint64_t n) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    mac_state *s = ptr;
    if (!s || s->finished || !buffer_ok(in, n)) { r->status = 1; return r; }
    if (n && EVP_MAC_update(s->ctx, in, (size_t)n) != 1) {
        s->finished = 1; capture(r);
    }
    ERR_clear_error();
    return r;
}

void *idris_openssl_mac_final(void *ptr, void *out, uint64_t n) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    mac_state *s = ptr;
    if (!s || s->finished || !n || !buffer_ok(out, n) ||
        EVP_MAC_CTX_get_mac_size(s->ctx) != n) { r->status = 1; return r; }
    s->finished = 1;
    size_t actual = 0;
    if (EVP_MAC_final(s->ctx, out, &actual, (size_t)n) != 1 || actual != n) {
        capture(r); OPENSSL_cleanse(out, (size_t)n);
    }
    ERR_clear_error();
    return r;
}

/* One-shot AEAD. Decryption never writes unauthenticated plaintext into
 * caller storage. The scratch allocation is cleared on every exit. */
void *idris_openssl_aead(void *ctx, int enc, const char *name,
                         const void *key, uint64_t keylen, const void *nonce,
                         const void *aad, uint64_t aadlen, const void *in,
                         uint64_t n, void *out, void *tag) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!ctx || !name || !key || !nonce || !tag ||
        (enc != 0 && enc != 1) || n > INT_MAX || aadlen > INT_MAX ||
        !buffer_ok(in, n) || !buffer_ok(out, n) || !buffer_ok(aad, aadlen) ||
        (strcmp(name, "AES-128-GCM") && strcmp(name, "AES-192-GCM") &&
         strcmp(name, "AES-256-GCM") && strcmp(name, "CHACHA20-POLY1305"))) {
        r->status = 1; return r;
    }
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(ctx, name, NULL);
    EVP_CIPHER_CTX *c = cipher ? EVP_CIPHER_CTX_new() : NULL;
    size_t cap = (size_t)n + EVP_MAX_BLOCK_LENGTH;
    unsigned char *tmp = c ? OPENSSL_malloc(cap) : NULL;
    unsigned char localtag[16];
    int len = 0, final = 0;
    if (!cipher || !c || !tmp) goto fail;
    if (keylen != (uint64_t)EVP_CIPHER_get_key_length(cipher)) {
        r->status = 1; goto done;
    }
    if (EVP_CipherInit_ex2(c, cipher, NULL, NULL, enc, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1 ||
        EVP_CipherInit_ex2(c, NULL, key, nonce, enc, NULL) != 1 ||
        (aadlen && EVP_CipherUpdate(c, NULL, &len, aad, (int)aadlen) != 1))
        goto fail;
    len = 0;
    if (n && EVP_CipherUpdate(c, tmp, &len, in, (int)n) != 1) goto fail;
    if (!enc && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1)
        goto fail;
    if (EVP_CipherFinal_ex(c, tmp + len, &final) != 1) goto fail;
    if (len < 0 || final < 0 || (uint64_t)len + (uint64_t)final != n) goto fail;
    if (enc && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, localtag) != 1)
        goto fail;
    if (n) memmove(out, tmp, (size_t)n);
    if (enc) memcpy(tag, localtag, 16);
    goto done;
fail:
    capture(r);
done:
    OPENSSL_cleanse(localtag, sizeof localtag);
    OPENSSL_clear_free(tmp, cap);
    EVP_CIPHER_CTX_free(c);
    EVP_CIPHER_free(cipher);
    ERR_clear_error();
    return r;
}

/* KDF output is committed only after successful derivation. The caller
 * supplies resource limits. Argon2 uses one execution thread. */
void *idris_openssl_kdf(void *ctx, int kind, const char *digest,
                        const void *key, uint64_t keylen, const void *salt,
                        uint64_t saltlen, const void *info, uint64_t infolen,
                        uint64_t cost, uint32_t rvalue, uint32_t parallel,
                        uint64_t maxmem, void *out, uint64_t n) {
    allocation_result *res = new_result();
    if (!res) return NULL;
    if (!ctx || !digest || !keylen || !n || !buffer_ok(key, keylen) ||
        !buffer_ok(salt, saltlen) || !buffer_ok(info, infolen) ||
        !buffer_ok(out, n) || kind < 0 || kind > 3 ||
        (kind != 0 && infolen != 0)) {
        res->status = 1; return res;
    }
    const char *names[] = {"HKDF", "PBKDF2", "SCRYPT", "ARGON2ID"};
    OSSL_PARAM p[10]; size_t i = 0;
    uint32_t iterations = (uint32_t)cost, threads = 1;
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    int pkcs5 = 0;
    p[i++] = OSSL_PARAM_construct_octet_string(
        kind == 0 ? OSSL_KDF_PARAM_KEY : OSSL_KDF_PARAM_PASSWORD,
        (void *)key, (size_t)keylen);
    /* Use a non-null address even for zero-length octet strings. */
    unsigned char empty = 0;
    p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
        saltlen ? (void *)salt : &empty, (size_t)saltlen);
    if (kind <= 1) p[i++] = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_DIGEST, (char *)digest, 0);
    if (kind == 0) {
        p[i++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
        p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
            infolen ? (void *)info : &empty, (size_t)infolen);
    } else if (kind == 1) {
        if (!cost || cost > UINT32_MAX) { res->status = 1; return res; }
        p[i++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iterations);
        p[i++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5, &pkcs5);
    } else if (kind == 2) {
        if (cost < 2 || (cost & (cost - 1)) || !rvalue || !parallel || !maxmem) {
            res->status = 1; return res;
        }
        p[i++] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_SCRYPT_N, &cost);
        p[i++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_SCRYPT_R, &rvalue);
        p[i++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_SCRYPT_P, &parallel);
        p[i++] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_SCRYPT_MAXMEM, &maxmem);
    } else {
        if (!cost || cost > UINT32_MAX || !parallel || saltlen < 8 ||
            (uint64_t)rvalue < 8 * (uint64_t)parallel) {
            res->status = 1; return res;
        }
        p[i++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iterations);
        p[i++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &rvalue);
        p[i++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &parallel);
        p[i++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads);
    }
    p[i] = OSSL_PARAM_construct_end();
    EVP_KDF *kdf = EVP_KDF_fetch(ctx, names[kind], NULL);
    EVP_KDF_CTX *k = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    int secure = CRYPTO_secure_allocated(out);
    unsigned char *tmp = k ? (secure ? OPENSSL_secure_malloc((size_t)n)
                                    : OPENSSL_malloc((size_t)n)) : NULL;
    if (secure && tmp && !CRYPTO_secure_allocated(tmp)) {
        OPENSSL_clear_free(tmp, (size_t)n);
        tmp = NULL;
    }
    if (!k || !tmp || EVP_KDF_derive(k, tmp, (size_t)n, p) != 1) capture(res);
    else memmove(out, tmp, (size_t)n);
    if (secure) OPENSSL_secure_clear_free(tmp, (size_t)n);
    else OPENSSL_clear_free(tmp, (size_t)n);
    EVP_KDF_CTX_free(k);
    EVP_KDF_free(kdf);
    ERR_clear_error();
    return res;
}

/* EVP_PKEY resources. Public handles contain only public material.
 * The owning context must outlive every handle. */
typedef struct {
    OSSL_LIB_CTX *ctx;
    EVP_PKEY *key;
    int kind;
    int private_key;
} pkey_handle;

typedef struct {
    const char *name;
    const char *group;
    unsigned int bits;
    const char *digest;
    size_t agreement;
    size_t kem;
} pkey_spec;

static const pkey_spec pkey_specs[] = {
    {"RSA", NULL, 2048, "SHA256", 0, 0},
    {"RSA", NULL, 3072, "SHA384", 0, 0},
    {"RSA", NULL, 4096, "SHA512", 0, 0},
    {"EC", "prime256v1", 0, "SHA256", 32, 0},
    {"EC", "secp384r1", 0, "SHA384", 48, 0},
    {"EC", "secp521r1", 0, "SHA512", 66, 0},
    {"ED25519", NULL, 0, NULL, 0, 0},
    {"ED448", NULL, 0, NULL, 0, 0},
    {"X25519", NULL, 0, NULL, 32, 0},
    {"X448", NULL, 0, NULL, 56, 0},
    {"ML-DSA-44", NULL, 0, NULL, 0, 0},
    {"ML-DSA-65", NULL, 0, NULL, 0, 0},
    {"ML-DSA-87", NULL, 0, NULL, 0, 0},
    {"ML-KEM-512", NULL, 0, NULL, 0, 768},
    {"ML-KEM-768", NULL, 0, NULL, 0, 1088},
    {"ML-KEM-1024", NULL, 0, NULL, 0, 1568}
};

static const pkey_spec *key_spec(int kind) {
    return kind >= 0 && (size_t)kind < sizeof pkey_specs / sizeof *pkey_specs
        ? &pkey_specs[kind] : NULL;
}

uint64_t idris_openssl_result_number(const void *p) {
    const allocation_result *r = p;
    return r ? r->number : 0;
}

static void store_key(allocation_result *r, OSSL_LIB_CTX *ctx,
                      EVP_PKEY *key, int kind, int private_key) {
    if (!key) { capture(r); return; }
    pkey_handle *h = OPENSSL_malloc(sizeof *h);
    if (!h) {
        capture(r);
        EVP_PKEY_free(key);
        return;
    }
    *h = (pkey_handle){ctx, key, kind, private_key};
    r->value = h;
}

void idris_openssl_pkey_free(void *p) {
    pkey_handle *h = p;
    if (h) {
        EVP_PKEY_free(h->key);
        OPENSSL_free(h);
    }
}

void *idris_openssl_pkey_generate(void *ctx, int kind) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    const pkey_spec *s = key_spec(kind);
    if (!ctx || !s) { r->status = 1; return r; }
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, s->name, NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[2];
    unsigned int bits = s->bits;
    if (bits)
        params[0] = OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_BITS, &bits);
    else if (s->group)
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                     (char *)s->group, 0);
    else params[0] = OSSL_PARAM_construct_end();
    params[1] = OSSL_PARAM_construct_end();
    if (!c || EVP_PKEY_keygen_init(c) != 1 ||
        EVP_PKEY_CTX_set_params(c, params) != 1 ||
        EVP_PKEY_generate(c, &key) != 1) {
        capture(r);
        EVP_PKEY_free(key);
    } else store_key(r, ctx, key, kind, 1);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return r;
}

/* SPKI decoding checks the complete input, algorithm and named curve. */
static int key_matches(EVP_PKEY *key, int kind) {
    const pkey_spec *s = key_spec(kind);
    if (!s || !EVP_PKEY_is_a(key, s->name)) return 0;
    if (s->bits && EVP_PKEY_get_bits(key) != (int)s->bits) return 0;
    if (s->group) {
        char group[80];
        if (!EVP_PKEY_get_group_name(key, group, sizeof group, NULL) ||
            OBJ_txt2nid(group) != OBJ_txt2nid(s->group)) return 0;
    }
    return 1;
}

static void decode_public(allocation_result *r, OSSL_LIB_CTX *ctx, int kind,
                          const unsigned char *der, size_t n) {
    const unsigned char *p = der;
    EVP_PKEY *key = d2i_PUBKEY_ex(NULL, &p, (long)n, ctx, NULL);
    if (!key) { capture(r); return; }
    if (p != der + n || !key_matches(key, kind)) {
        r->status = 1;
        EVP_PKEY_free(key);
        return;
    }
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, key, NULL);
    if (!c || EVP_PKEY_public_check(c) != 1) {
        capture(r);
        EVP_PKEY_free(key);
    } else store_key(r, ctx, key, kind, 0);
    EVP_PKEY_CTX_free(c);
}

void *idris_openssl_pkey_public(void *p) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    pkey_handle *h = p;
    if (!h || !h->private_key) { r->status = 1; return r; }
    unsigned char *der = NULL;
    int n = i2d_PUBKEY(h->key, &der);
    if (n <= 0) capture(r);
    else decode_public(r, h->ctx, h->kind, der, (size_t)n);
    OPENSSL_free(der);
    ERR_clear_error();
    return r;
}

void *idris_openssl_pkey_import(void *ctx, int kind, const void *der,
                               uint64_t n) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!ctx || !key_spec(kind) || !n || n > LONG_MAX ||
        !buffer_ok(der, n)) { r->status = 1; return r; }
    decode_public(r, ctx, kind, der, (size_t)n);
    ERR_clear_error();
    return r;
}

void *idris_openssl_pkey_export(void *p, void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    pkey_handle *h = p;
    if (!h || h->private_key || !buffer_ok(out, cap)) {
        r->status = 1; return r;
    }
    unsigned char *der = NULL;
    int n = i2d_PUBKEY(h->key, &der);
    if (n <= 0) capture(r);
    else if ((uint64_t)n > cap) r->status = 1;
    else {
        memcpy(out, der, (size_t)n);
        r->number = (uint64_t)n;
    }
    OPENSSL_free(der);
    ERR_clear_error();
    return r;
}

static int signature_key(int kind) {
    return (kind >= 0 && kind <= 7) || (kind >= 10 && kind <= 12);
}

static int signature_init(EVP_MD_CTX *m, pkey_handle *h, int sign) {
    EVP_PKEY_CTX *c = NULL;
    const char *digest = key_spec(h->kind)->digest;
    int ok = sign
        ? EVP_DigestSignInit_ex(m, &c, digest, h->ctx, NULL, h->key, NULL)
        : EVP_DigestVerifyInit_ex(m, &c, digest, h->ctx, NULL, h->key, NULL);
    if (ok != 1) return 0;
    if (h->kind <= 2)
        return EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PSS_PADDING) == 1 &&
               EVP_PKEY_CTX_set_rsa_mgf1_md_name(c, digest, NULL) == 1 &&
               EVP_PKEY_CTX_set_rsa_pss_saltlen(c, RSA_PSS_SALTLEN_DIGEST) == 1;
    return 1;
}

void *idris_openssl_pkey_sign(void *p, const void *msg, uint64_t n,
                             void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    pkey_handle *h = p;
    if (!h || !h->private_key || !signature_key(h->kind) ||
        !buffer_ok(msg, n) || !buffer_ok(out, cap)) {
        r->status = 1; return r;
    }
    const unsigned char empty = 0;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned char *tmp = NULL;
    size_t len = 0;
    if (!m || !signature_init(m, h, 1) ||
        EVP_DigestSign(m, NULL, &len, n ? msg : &empty, (size_t)n) != 1 ||
        !len) goto fail;
    tmp = OPENSSL_malloc(len);
    if (!tmp || EVP_DigestSign(m, tmp, &len, n ? msg : &empty, (size_t)n) != 1)
        goto fail;
    if (len > cap) r->status = 1;
    else {
        memcpy(out, tmp, len);
        r->number = len;
    }
    goto done;
fail:
    capture(r);
done:
    OPENSSL_free(tmp);
    EVP_MD_CTX_free(m);
    ERR_clear_error();
    return r;
}

void *idris_openssl_pkey_verify(void *p, const void *msg, uint64_t n,
                               const void *sig, uint64_t len) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    pkey_handle *h = p;
    if (!h || h->private_key || !signature_key(h->kind) ||
        !buffer_ok(msg, n) || !len || !buffer_ok(sig, len)) {
        r->status = 1; return r;
    }
    const unsigned char empty = 0;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (!m || !signature_init(m, h, 0)) capture(r);
    else {
        int ok = EVP_DigestVerify(m, sig, (size_t)len,
                                  n ? msg : &empty, (size_t)n);
        if (ok < 0) capture(r);
        else r->number = (uint64_t)(ok == 1);
    }
    EVP_MD_CTX_free(m);
    ERR_clear_error();
    return r;
}

/* Secret scratch mirrors the destination's secure-heap allocation policy. */
static unsigned char *pkey_scratch(void *out, size_t n) {
    if (!CRYPTO_secure_allocated(out)) return OPENSSL_malloc(n);
    unsigned char *p = OPENSSL_secure_malloc(n);
    if (p && !CRYPTO_secure_allocated(p)) {
        OPENSSL_clear_free(p, n);
        return NULL;
    }
    return p;
}

static void free_scratch(void *p, size_t n) {
    if (CRYPTO_secure_allocated(p)) OPENSSL_secure_clear_free(p, n);
    else OPENSSL_clear_free(p, n);
}

void *idris_openssl_pkey_derive(void *p, void *peer, void *out, uint64_t n) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    pkey_handle *h = p, *q = peer;
    if (!h || !q || !h->private_key || q->private_key ||
        h->kind != q->kind || h->ctx != q->ctx || !out ||
        !n || n != key_spec(h->kind)->agreement) {
        r->status = 1; return r;
    }
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(h->ctx, h->key, NULL);
    unsigned char *tmp = pkey_scratch(out, (size_t)n);
    size_t len = (size_t)n;
    if (!c || !tmp || EVP_PKEY_derive_init(c) != 1 ||
        EVP_PKEY_derive_set_peer(c, q->key) != 1 ||
        EVP_PKEY_derive(c, tmp, &len) != 1 || len != n) capture(r);
    else memcpy(out, tmp, len);
    free_scratch(tmp, (size_t)n);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return r;
}

/* ML-KEM has a 32-byte shared secret and a parameter-set-specific
 * ciphertext length. Invalid ciphertexts can implicitly reject. */
void *idris_openssl_pkey_kem(void *p, int enc, void *cipher,
                            uint64_t n, void *out) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    pkey_handle *h = p;
    if (!h || (enc != 0 && enc != 1) || h->private_key == enc ||
        !n || n != key_spec(h->kind)->kem || !cipher || !out) {
        r->status = 1; return r;
    }
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(h->ctx, h->key, NULL);
    unsigned char *tmp = pkey_scratch(out, 32);
    unsigned char *ct = enc ? OPENSSL_malloc((size_t)n) : NULL;
    size_t len = 32, ctlen = (size_t)n;
    if (!c || !tmp || (enc && !ct)) goto fail;
    if (enc) {
        if (EVP_PKEY_encapsulate_init(c, NULL) != 1 ||
            EVP_PKEY_encapsulate(c, ct, &ctlen, tmp, &len) != 1 ||
            ctlen != n || len != 32) goto fail;
        memcpy(cipher, ct, ctlen);
    } else if (EVP_PKEY_decapsulate_init(c, NULL) != 1 ||
               EVP_PKEY_decapsulate(c, tmp, &len, cipher, (size_t)n) != 1 ||
               len != 32) goto fail;
    memcpy(out, tmp, 32);
    goto done;
fail:
    capture(r);
done:
    free_scratch(tmp, 32);
    OPENSSL_free(ct);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return r;
}

/* RSA-OAEP with SHA-256, MGF1 SHA-256, and an empty label.
 * The modulus-sized ciphertext and exact plaintext length are checked. */
void *idris_openssl_pkey_oaep(void *p, int enc, void *plain, uint64_t n,
                             void *cipher, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    pkey_handle *h = p;
    if (!h || h->kind < 0 || h->kind > 2 || (enc != 0 && enc != 1) ||
        h->private_key == enc || cap != key_spec(h->kind)->bits / 8 ||
        !cipher || !plain || !n || n > cap - 66) {
        r->status = 1; return r;
    }
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(h->ctx, h->key, NULL);
    unsigned char *tmp = enc ? OPENSSL_malloc((size_t)cap)
                             : pkey_scratch(plain, (size_t)cap);
    size_t len = (size_t)cap;
    if (!c || !tmp ||
        (enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) != 1 ||
        EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING) != 1 ||
        EVP_PKEY_CTX_set_rsa_oaep_md_name(c, "SHA256", NULL) != 1 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md_name(c, "SHA256", NULL) != 1) goto fail;
    if (enc) {
        if (EVP_PKEY_encrypt(c, tmp, &len, plain, (size_t)n) != 1 ||
            len != cap) goto fail;
        memcpy(cipher, tmp, len);
    } else {
        if (EVP_PKEY_decrypt(c, tmp, &len, cipher, (size_t)cap) != 1 ||
            len != n) goto fail;
        memcpy(plain, tmp, len);
    }
    goto done;
fail:
    capture(r);
done:
    free_scratch(tmp, (size_t)cap);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return r;
}

/* Phase 4: exact-prefix DER and single-object PEM. No password prompts,
 * legacy PEM encryption, arbitrary headers, or ignored trailing objects. */
typedef struct {
    const unsigned char *bytes;
    size_t len;
    unsigned char *owned;
} encoded_input;

static int ascii_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int read_encoded(allocation_result *r, encoded_input *in, int format,
                        const char *label, const void *data, uint64_t n,
                        int secret) {
    if (!data || !n || n > 16 * 1024 * 1024 ||
        (format != 0 && format != 1)) {
        r->status = 1; return 0;
    }
    in->bytes = data;
    in->len = (size_t)n;
    if (!format) return 1;
    const unsigned char *p = data;
    while (n && ascii_space(*p)) { ++p; --n; }
    size_t l = strlen(label);
    if (n < 16 + l || memcmp(p, "-----BEGIN ", 11) ||
        memcmp(p + 11, label, l) || memcmp(p + 11 + l, "-----", 5)) {
        r->status = 1; return 0;
    }
    /* Do not permit the PEM reader to skip an earlier malformed object,
     * header, or non-base64 line while searching for another object. */
    size_t pos = 16 + l;
    if (pos < n && p[pos] == '\r') ++pos;
    if (pos >= n || p[pos++] != '\n') { r->status = 1; return 0; }
    int line_start = 1, found = 0;
    for (; pos < n; ++pos) {
        unsigned char c = p[pos];
        if (line_start && n - pos >= 14 + l &&
            !memcmp(p + pos, "-----END ", 9) &&
            !memcmp(p + pos + 9, label, l) &&
            !memcmp(p + pos + 9 + l, "-----", 5)) {
            pos += 14 + l;
            while (pos < n && ascii_space(p[pos])) ++pos;
            found = pos == n;
            break;
        }
        if (!( (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
               (c >= '0' && c <= '9') || c == '+' || c == '/' ||
               c == '=' || ascii_space(c))) break;
        line_start = c == '\n';
    }
    if (!found) { r->status = 1; return 0; }
    BIO *b = BIO_new_mem_buf(p, (int)n);
    char *name = NULL, *header = NULL;
    in->len = 0;
    long len = 0;
    unsigned int flags = PEM_FLAG_ONLY_B64;
    if (secret) flags |= PEM_FLAG_SECURE;
    if (!b || PEM_read_bio_ex(b, &name, &header, &in->owned, &len, flags) != 1) {
        capture(r); goto done;
    }
    if (len <= 0 || !name || strcmp(name, label) || !header || *header) {
        r->status = 1; goto done;
    }
    char tail[256];
    int k;
    while ((k = BIO_read(b, tail, sizeof tail)) > 0)
        for (int i = 0; i < k; ++i)
            if (!ascii_space((unsigned char)tail[i])) r->status = 1;
    if (secret) OPENSSL_cleanse(tail, sizeof tail);
    if (secret && CRYPTO_secure_allocated(data) &&
        !CRYPTO_secure_allocated(in->owned)) r->status = 2;
done:
    if (len > 0) in->len = (size_t)len;
    if (secret) {
        OPENSSL_secure_free(name);
        OPENSSL_secure_free(header);
    } else {
        OPENSSL_free(name);
        OPENSSL_free(header);
    }
    BIO_free(b);
    in->bytes = in->owned;
    return r->status == 0;
}

static void release_encoded(encoded_input *in) {
    if (in->owned) free_scratch(in->owned, in->len);
}

static void write_encoded(allocation_result *r, int format, const char *label,
                          const unsigned char *der, size_t len,
                          void *out, uint64_t cap, int secret) {
    if ((format != 0 && format != 1) || !buffer_ok(out, cap)) {
        r->status = 1; return;
    }
    if (!format) {
        if (len > cap) r->status = 1;
        else {
            memcpy(out, der, len);
            if (secret && cap > len)
                OPENSSL_cleanse((unsigned char *)out + len, (size_t)cap - len);
            r->number = len;
        }
        return;
    }
    BIO *b = BIO_new(secret && CRYPTO_secure_allocated(out)
                     ? BIO_s_secmem() : BIO_s_mem());
    char *p = NULL;
    if (!b || PEM_write_bio(b, label, "", der, (long)len) <= 0) capture(r);
    else {
        long n = BIO_get_mem_data(b, &p);
        if (n <= 0 || !p) capture(r);
        else if ((uint64_t)n > cap) r->status = 1;
        else if (secret && CRYPTO_secure_allocated(out) &&
                 !CRYPTO_secure_allocated(p)) r->status = 2;
        else {
            memcpy(out, p, (size_t)n);
            if (secret && cap > (uint64_t)n)
                OPENSSL_cleanse((unsigned char *)out + n, (size_t)cap - n);
            r->number = (uint64_t)n;
        }
    }
    if (secret && b) {
        long n = BIO_get_mem_data(b, &p);
        if (p && n > 0) OPENSSL_cleanse(p, (size_t)n);
    }
    BIO_free(b);
}

void *idris_openssl_pkey_import_format(void *ctx, int kind, int format,
                                      const void *src, uint64_t len) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    encoded_input in = {0};
    if (!ctx || !key_spec(kind)) r->status = 1;
    else if (read_encoded(r, &in, format, "PUBLIC KEY", src, len, 0))
        decode_public(r, ctx, kind, in.bytes, in.len);
    release_encoded(&in);
    ERR_clear_error();
    return r;
}

void *idris_openssl_pkey_export_format(void *p, int format,
                                      void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    pkey_handle *h = p;
    if (!h || h->private_key) { r->status = 1; return r; }
    unsigned char *der = NULL;
    int n = i2d_PUBKEY(h->key, &der);
    if (n <= 0) capture(r);
    else write_encoded(r, format, "PUBLIC KEY", der, (size_t)n, out, cap, 0);
    OPENSSL_free(der);
    ERR_clear_error();
    return r;
}

/* The owned PKCS#8 object contains private octets, even when the final
 * output is encrypted. Clear them before freeing the object. */
static void clear_pkcs8(PKCS8_PRIV_KEY_INFO *p8) {
    const unsigned char *key = NULL;
    int len = 0;
    if (p8 && PKCS8_pkey_get0(NULL, &key, &len, NULL, p8) && len > 0)
        OPENSSL_cleanse((void *)key, (size_t)len);
    PKCS8_PRIV_KEY_INFO_free(p8);
}

/* Bound KDF work before decryption of an untrusted PKCS#8 envelope.
 * Accept PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC only. */
static int alg_nid(const X509_ALGOR *a) {
    const ASN1_OBJECT *o = NULL;
    if (!a) return NID_undef;
    X509_ALGOR_get0(&o, NULL, NULL, a);
    return OBJ_obj2nid(o);
}

static int bounded_pbes2(const X509_SIG *sig) {
    const X509_ALGOR *alg = NULL;
    const ASN1_OCTET_STRING *cipher = NULL;
    X509_SIG_get0(sig, &alg, &cipher);
    if (alg_nid(alg) != NID_pbes2 || !cipher ||
        ASN1_STRING_length(cipher) <= 0) return 0;
    const void *param = NULL;
    int type = 0;
    X509_ALGOR_get0(NULL, &type, &param, alg);
    if (type != V_ASN1_SEQUENCE || !param) return 0;
    const ASN1_STRING *seq = param;
    if (ASN1_STRING_length(seq) <= 0) return 0;
    const unsigned char *p = ASN1_STRING_get0_data(seq);
    const unsigned char *end = p + ASN1_STRING_length(seq);
    PBE2PARAM *pbe = d2i_PBE2PARAM(NULL, &p, end - p);
    PBKDF2PARAM *kdf = NULL;
    int ok = 0;
    if (!pbe || p != end || alg_nid(pbe->keyfunc) != NID_id_pbkdf2 ||
        alg_nid(pbe->encryption) != NID_aes_256_cbc) goto done;
    X509_ALGOR_get0(NULL, &type, &param, pbe->encryption);
    if (type != V_ASN1_OCTET_STRING || !param ||
        ASN1_STRING_length(param) != 16) goto done;
    X509_ALGOR_get0(NULL, &type, &param, pbe->keyfunc);
    if (type != V_ASN1_SEQUENCE || !param) goto done;
    seq = param;
    if (ASN1_STRING_length(seq) <= 0) goto done;
    p = ASN1_STRING_get0_data(seq);
    end = p + ASN1_STRING_length(seq);
    kdf = d2i_PBKDF2PARAM(NULL, &p, end - p);
    if (!kdf || p != end || alg_nid(kdf->prf) != NID_hmacWithSHA256 ||
        !kdf->salt || kdf->salt->type != V_ASN1_OCTET_STRING ||
        !kdf->salt->value.octet_string) goto done;
    int saltlen = ASN1_STRING_length(kdf->salt->value.octet_string);
    int64_t iter = 0, keylen = 32;
    if (saltlen < 8 || saltlen > 64 ||
        !ASN1_INTEGER_get_int64(&iter, kdf->iter) ||
        (kdf->keylength && !ASN1_INTEGER_get_int64(&keylen, kdf->keylength)))
        goto done;
    ok = iter >= 1 && iter <= 10000000 && keylen == 32;
done:
    PBKDF2PARAM_free(kdf);
    PBE2PARAM_free(pbe);
    return ok;
}

void *idris_openssl_private_import(void *ctx, int kind, int format,
                                  const void *src, uint64_t len,
                                  const void *pass, uint64_t passlen) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    encoded_input in = {0};
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    X509_SIG *enc = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *check = NULL;
    int encrypted = pass != NULL;
    if (!ctx || !key_spec(kind) || passlen > INT_MAX ||
        (encrypted != (passlen != 0))) { r->status = 1; goto done; }
    if (!read_encoded(r, &in, format,
                      encrypted ? "ENCRYPTED PRIVATE KEY" : "PRIVATE KEY",
                      src, len, !encrypted)) goto done;
    const unsigned char *p = in.bytes;
    if (encrypted) {
        enc = d2i_X509_SIG(NULL, &p, (long)in.len);
        if (!enc) goto fail;
        if (p != in.bytes + in.len || !bounded_pbes2(enc)) {
            r->status = 1; goto done;
        }
        p8 = PKCS8_decrypt_ex(enc, pass, (int)passlen, ctx, NULL);
    } else {
        p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)in.len);
        if (p8 && p != in.bytes + in.len) { r->status = 1; goto done; }
    }
    if (!p8 || !(key = EVP_PKCS82PKEY_ex(p8, ctx, NULL))) goto fail;
    if (!key_matches(key, kind)) { r->status = 1; goto done; }
    check = EVP_PKEY_CTX_new_from_pkey(ctx, key, NULL);
    if (!check || EVP_PKEY_private_check(check) != 1 ||
        EVP_PKEY_pairwise_check(check) != 1) goto fail;
    store_key(r, ctx, key, kind, 1);
    key = NULL;
    goto done;
fail:
    capture(r);
done:
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_free(key);
    clear_pkcs8(p8);
    X509_SIG_free(enc);
    release_encoded(&in);
    ERR_clear_error();
    return r;
}

void *idris_openssl_private_export(void *p, int format,
                                  const void *pass, uint64_t passlen,
                                  uint32_t iterations, void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    pkey_handle *h = p;
    int encrypted = pass != NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    X509_SIG *enc = NULL;
    EVP_CIPHER *cipher = NULL;
    unsigned char *der = NULL;
    int n = 0;
    if (!h || !h->private_key || !buffer_ok(out, cap) || passlen > INT_MAX ||
        encrypted != (passlen != 0) || (!encrypted && iterations) ||
        (encrypted && (iterations < 100000 || iterations > 10000000)) ||
        (format != 0 && format != 1)) { r->status = 1; goto done; }
    if (!(p8 = EVP_PKEY2PKCS8(h->key))) goto fail;
    if (encrypted) {
        cipher = EVP_CIPHER_fetch(h->ctx, "AES-256-CBC", NULL);
        if (!cipher) goto fail;
        enc = PKCS8_encrypt_ex(-1, cipher, pass, (int)passlen, NULL, 16,
                               (int)iterations, p8, h->ctx, NULL);
        if (!enc) goto fail;
        n = i2d_X509_SIG(enc, NULL);
    } else n = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
    if (n <= 0) goto fail;
    der = encrypted ? OPENSSL_malloc((size_t)n) : pkey_scratch(out, (size_t)n);
    if (!der) goto fail;
    unsigned char *q = der;
    if ((encrypted ? i2d_X509_SIG(enc, &q) : i2d_PKCS8_PRIV_KEY_INFO(p8, &q))
        != n) goto fail;
    write_encoded(r, format, encrypted ? "ENCRYPTED PRIVATE KEY" : "PRIVATE KEY",
                  der, (size_t)n, out, cap, !encrypted);
    goto done;
fail:
    capture(r);
done:
    if (der) free_scratch(der, (size_t)n);
    EVP_CIPHER_free(cipher);
    X509_SIG_free(enc);
    clear_pkcs8(p8);
    ERR_clear_error();
    return r;
}

/* Certificates and independent reference-counted trust/chain containers. */
typedef struct { OSSL_LIB_CTX *ctx; X509 *cert; } cert_handle;
typedef struct { OSSL_LIB_CTX *ctx; X509_STORE *store; int frozen; } trust_handle;
typedef struct { OSSL_LIB_CTX *ctx; STACK_OF(X509) *certs; } chain_handle;

void *idris_openssl_cert_import(void *ctx, int format,
                               const void *src, uint64_t len) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    encoded_input in = {0};
    X509 *x = NULL;
    if (!ctx) { r->status = 1; goto done; }
    if (!read_encoded(r, &in, format, "CERTIFICATE", src, len, 0)) goto done;
    x = X509_new_ex(ctx, NULL);
    const unsigned char *p = in.bytes;
    if (!x || !d2i_X509(&x, &p, (long)in.len)) goto fail;
    if (p != in.bytes + in.len) { r->status = 1; goto done; }
    cert_handle *h = OPENSSL_malloc(sizeof *h);
    if (!h) goto fail;
    *h = (cert_handle){ctx, x};
    r->value = h;
    x = NULL;
    goto done;
fail:
    capture(r);
done:
    X509_free(x);
    release_encoded(&in);
    ERR_clear_error();
    return r;
}

void idris_openssl_cert_free(void *p) {
    cert_handle *h = p;
    if (h) { X509_free(h->cert); OPENSSL_free(h); }
}

void *idris_openssl_cert_export(void *p, int format, void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    cert_handle *h = p;
    if (!h) { r->status = 1; return r; }
    unsigned char *der = NULL;
    int n = i2d_X509(h->cert, &der);
    if (n <= 0) capture(r);
    else write_encoded(r, format, "CERTIFICATE", der, (size_t)n, out, cap, 0);
    OPENSSL_free(der);
    ERR_clear_error();
    return r;
}

void *idris_openssl_cert_public(void *p, int format, void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    cert_handle *h = p;
    if (!h) { r->status = 1; return r; }
    EVP_PKEY *key = X509_get_pubkey(h->cert);
    unsigned char *der = NULL;
    int n = key ? i2d_PUBKEY(key, &der) : -1;
    if (n <= 0) capture(r);
    else write_encoded(r, format, "PUBLIC KEY", der, (size_t)n, out, cap, 0);
    OPENSSL_free(der);
    EVP_PKEY_free(key);
    ERR_clear_error();
    return r;
}

/* RFC 2253 names, ISO-8601 validity, or serial in hexadecimal.
 * Results are byte strings, not NUL-terminated C strings. */
void *idris_openssl_cert_field(void *p, int field, void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    cert_handle *h = p;
    if (!h || field < 0 || field > 4 || !buffer_ok(out, cap)) {
        r->status = 1; return r;
    }
    BIO *b = BIO_new(BIO_s_mem());
    int ok = -1;
    if (b) switch (field) {
    case 0: ok = X509_NAME_print_ex(b, X509_get_subject_name(h->cert),
                                   0, XN_FLAG_RFC2253); break;
    case 1: ok = X509_NAME_print_ex(b, X509_get_issuer_name(h->cert),
                                   0, XN_FLAG_RFC2253); break;
    case 2: ok = ASN1_TIME_print_ex(b, X509_get0_notBefore(h->cert),
                                   ASN1_DTFLGS_ISO8601) == 1 ? 0 : -1; break;
    case 3: ok = ASN1_TIME_print_ex(b, X509_get0_notAfter(h->cert),
                                   ASN1_DTFLGS_ISO8601) == 1 ? 0 : -1; break;
    case 4: ok = i2a_ASN1_INTEGER(b, X509_get_serialNumber(h->cert)); break;
    }
    if (ok < 0) capture(r);
    else {
        char *q = NULL;
        long n = BIO_get_mem_data(b, &q);
        if (n < 0) capture(r);
        else if ((uint64_t)n > cap) r->status = 1;
        else {
            if (n) memcpy(out, q, (size_t)n);
            r->number = (uint64_t)n;
        }
    }
    BIO_free(b);
    ERR_clear_error();
    return r;
}

void *idris_openssl_cert_fingerprint(void *p, void *out) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    cert_handle *h = p;
    if (!h || !out) { r->status = 1; return r; }
    EVP_MD *md = EVP_MD_fetch(h->ctx, "SHA256", NULL);
    unsigned char tmp[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (!md || X509_digest(h->cert, md, tmp, &n) != 1 || n != 32) capture(r);
    else memcpy(out, tmp, 32);
    EVP_MD_free(md);
    ERR_clear_error();
    return r;
}

void *idris_openssl_cert_matches(void *p, void *key) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    cert_handle *h = p;
    pkey_handle *k = key;
    if (!h || !k || !k->private_key || h->ctx != k->ctx) {
        r->status = 1; return r;
    }
    EVP_PKEY *pub = X509_get_pubkey(h->cert);
    int eq = pub ? EVP_PKEY_eq(pub, k->key) : -2;
    if (eq == 1 || eq == 0 || eq == -1) r->number = eq == 1;
    else capture(r);
    EVP_PKEY_free(pub);
    ERR_clear_error();
    return r;
}

void *idris_openssl_trust_new(void *ctx, int defaults) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!ctx || (defaults != 0 && defaults != 1)) { r->status = 1; return r; }
    trust_handle *h = OPENSSL_zalloc(sizeof *h);
    if (!h || !(h->store = X509_STORE_new()) ||
        (defaults && X509_STORE_set_default_paths_ex(h->store, ctx, NULL) != 1)) {
        capture(r);
        if (h) { X509_STORE_free(h->store); OPENSSL_free(h); }
    } else { h->ctx = ctx; r->value = h; }
    ERR_clear_error();
    return r;
}

void idris_openssl_trust_free(void *p) {
    trust_handle *h = p;
    if (h) { X509_STORE_free(h->store); OPENSSL_free(h); }
}

void *idris_openssl_trust_add(void *p, void *cert) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    trust_handle *h = p;
    cert_handle *c = cert;
    if (!h || !c || h->ctx != c->ctx || h->frozen) r->status = 1;
    else if (X509_STORE_add_cert(h->store, c->cert) != 1) capture(r);
    ERR_clear_error();
    return r;
}

void *idris_openssl_chain_new(void *ctx) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!ctx) { r->status = 1; return r; }
    chain_handle *h = OPENSSL_zalloc(sizeof *h);
    if (!h || !(h->certs = sk_X509_new_null())) {
        capture(r); OPENSSL_free(h);
    } else { h->ctx = ctx; r->value = h; }
    ERR_clear_error();
    return r;
}

void idris_openssl_chain_free(void *p) {
    chain_handle *h = p;
    if (h) { sk_X509_pop_free(h->certs, X509_free); OPENSSL_free(h); }
}

void *idris_openssl_chain_add(void *p, void *cert) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    chain_handle *h = p;
    cert_handle *c = cert;
    if (!h || !c || h->ctx != c->ctx || sk_X509_num(h->certs) >= 64)
        r->status = 1;
    else if (X509_up_ref(c->cert) != 1) capture(r);
    else if (!sk_X509_push(h->certs, c->cert)) {
        capture(r); X509_free(c->cert);
    }
    ERR_clear_error();
    return r;
}

static int valid_dns(const char *s) {
    if (!s || !*s || strlen(s) > 253) return 0;
    size_t label = 0;
    const char *p = s;
    for (; *p; ++p) {
        if (*p == '.') {
            if (!label || p[-1] == '-') return 0;
            label = 0; continue;
        }
        if (!( (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
               (*p >= '0' && *p <= '9') || (*p == '-' && label))) return 0;
        if (++label > 63) return 0;
    }
    return label != 0 && p[-1] != '-';
}

/* A successful call returns zero for a verified path, or packed
 * (error depth, X509_V_ERR_*) for rejection. Operational failures retain
 * the original native error stack. DNS identity is SAN-only. */
void *idris_openssl_cert_verify(void *store, void *chain, void *leaf,
                               int purpose, const char *identity) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    trust_handle *h = store;
    chain_handle *ch = chain;
    cert_handle *c = leaf;
    if (!h || !ch || !c || h->ctx != ch->ctx || h->ctx != c->ctx ||
        purpose < 0 || purpose > 3 || !identity ||
        (purpose == 1 && !valid_dns(identity)) ||
        (purpose == 2 && !*identity) ||
        ((purpose == 0 || purpose == 3) && *identity)) {
        r->status = 1; return r;
    }
    X509_STORE_CTX *v = X509_STORE_CTX_new_ex(h->ctx, NULL);
    if (!v || X509_STORE_CTX_init(v, h->store, c->cert, ch->certs) != 1)
        goto fail;
    X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(v);
    if (!param || X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_X509_STRICT) != 1)
        goto fail;
    X509_VERIFY_PARAM_set_auth_level(param, 2);
    X509_VERIFY_PARAM_set_depth(param, 8);
    if (purpose == 1 || purpose == 2) {
        if (X509_STORE_CTX_set_purpose(v, X509_PURPOSE_SSL_SERVER) != 1) goto fail;
        if (purpose == 1) {
            X509_VERIFY_PARAM_set_hostflags(param,
                X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if (X509_VERIFY_PARAM_set1_host(param, identity, 0) != 1) goto fail;
        } else if (X509_VERIFY_PARAM_set1_ip_asc(param, identity) != 1) {
            r->status = 1; goto done;
        }
    } else if (purpose == 3 &&
               X509_STORE_CTX_set_purpose(v, X509_PURPOSE_SSL_CLIENT) != 1)
        goto fail;
    int rc = X509_verify_cert(v);
    if (rc == 1) goto done;
    if (rc == 0) {
        int err = X509_STORE_CTX_get_error(v);
        int depth = X509_STORE_CTX_get_error_depth(v);
        if (err > 0 && err != X509_V_ERR_OUT_OF_MEM &&
            err != X509_V_ERR_UNSPECIFIED && err != X509_V_ERR_INVALID_CALL &&
            err != X509_V_ERR_STORE_LOOKUP && depth >= 0) {
            r->number = ((uint64_t)(uint32_t)depth << 32) | (uint32_t)err;
            goto done;
        }
    }
fail:
    capture(r);
done:
    X509_STORE_CTX_free(v);
    ERR_clear_error();
    return r;
}

const char *idris_openssl_verify_reason(uint32_t code) {
    return X509_verify_cert_error_string((long)code);
}

/* Separate clear forms avoid constructing a null pointer in Idris. */
void *idris_openssl_private_import_clear(void *ctx, int kind, int format,
                                        const void *src, uint64_t len) {
    return idris_openssl_private_import(ctx, kind, format, src, len, NULL, 0);
}

void *idris_openssl_private_export_clear(void *p, int format,
                                        void *out, uint64_t cap) {
    return idris_openssl_private_export(p, format, NULL, 0, 0, out, cap);
}

/* CA bundle paths are trusted application configuration, never peer input. */
void *idris_openssl_trust_file(void *p, const char *file) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    trust_handle *h = p;
    if (!h || !file || !*file || h->frozen) r->status = 1;
    else if (X509_STORE_load_file_ex(h->store, file, h->ctx, NULL) != 1)
        capture(r);
    ERR_clear_error();
    return r;
}

/* Phase 5. A TLS connection owns one bounded BIO pair. The caller drives
 * ciphertext I/O, so this layer neither owns sockets nor blocks in I/O.
 * Context configuration is frozen once the first connection is made. */
#define TLS_BIO_CAP 65536
#define TLS_RECORD_CAP 16384
#define TLS_ALPN_CAP 4096
#define TLS_WANT_READ (UINT64_MAX)
#define TLS_WANT_WRITE (UINT64_MAX - 1)
#define TLS_PEER_CLOSED (UINT64_MAX - 2)
#define TLS_CLOSE_SENT (UINT64_MAX - 3)

typedef struct {
    OSSL_LIB_CTX *lib;
    SSL_CTX *ssl;
    int role;                    /* 0 client, 1 server, 2 mutual TLS server */
    atomic_int frozen;
    int trust_set, identity_set, broken;
    unsigned char *alpn;
    unsigned int alpn_len;
} tls_context;

enum tls_phase { TLS_HANDSHAKE, TLS_OPEN, TLS_CLOSING, TLS_CLOSED, TLS_FAILED };
enum tls_pending { TLS_IDLE, TLS_READ_PENDING, TLS_WRITE_PENDING };

typedef struct {
    SSL *ssl;
    BIO *transport;
    tls_context *owner;
    enum tls_phase phase;
    enum tls_pending pending;
    int established, input_eof;
    unsigned char *scratch;
    size_t requested;
} tls_connection;

static int tls_alpn_select(SSL *ssl, const unsigned char **out,
                          unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg) {
    (void)ssl;
    tls_context *h = arg;
    unsigned char *choice = NULL;
    if (SSL_select_next_proto(&choice, outlen, h->alpn, h->alpn_len,
                              in, inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = choice;
    return SSL_TLSEXT_ERR_OK;
}

static int tls_valid_alpn(const unsigned char *p, uint64_t n) {
    if (!p || !n || n > TLS_ALPN_CAP) return 0;
    size_t i = 0;
    while (i < n) {
        size_t len = p[i++];
        if (!len || len > n - i) return 0;
        i += len;
    }
    return i == n;
}

void *idris_openssl_tls_context_new(void *lib, int role, int versions) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    if (!lib || role < 0 || role > 2 || versions < 0 || versions > 2) {
        r->status = 1; return r;
    }
    tls_context *h = OPENSSL_zalloc(sizeof *h);
    if (!h) goto fail;
    atomic_init(&h->frozen, 0);
    h->lib = lib;
    h->role = role;
    h->ssl = SSL_CTX_new_ex(lib, NULL, role == 0 ? TLS_client_method()
                                                 : TLS_server_method());
    if (!h->ssl ||
        !SSL_CTX_set_min_proto_version(h->ssl,
            versions == 0 ? TLS1_3_VERSION : TLS1_2_VERSION) ||
        !SSL_CTX_set_max_proto_version(h->ssl,
            versions == 2 ? TLS1_2_VERSION : TLS1_3_VERSION) ||
        SSL_CTX_set_cipher_list(h->ssl,
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256") != 1 ||
        SSL_CTX_set_ciphersuites(h->ssl,
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:"
            "TLS_AES_128_GCM_SHA256") != 1 ||
        SSL_CTX_set_max_early_data(h->ssl, 0) != 1 ||
        SSL_CTX_set_num_tickets(h->ssl, 0) != 1) goto fail;
    SSL_CTX_set_options(h->ssl, SSL_OP_NO_COMPRESSION |
        SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(h->ssl, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_security_level(h->ssl, 2);
    SSL_CTX_set_verify_depth(h->ssl, 8);
    SSL_CTX_set_verify(h->ssl, role == 0 ? SSL_VERIFY_PEER :
        role == 2 ? SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT :
                    SSL_VERIFY_NONE, NULL);
    X509_VERIFY_PARAM *param = SSL_CTX_get0_param(h->ssl);
    if (!param || X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_X509_STRICT)
                  != 1) goto fail;
    X509_VERIFY_PARAM_set_auth_level(param, 2);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
        X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    /* Limit memory used by peer certificate messages. */
    SSL_CTX_set_max_cert_list(h->ssl, 1024 * 1024);
    r->value = h;
    ERR_clear_error();
    return r;
fail:
    capture(r);
    if (h) { SSL_CTX_free(h->ssl); OPENSSL_free(h); }
    ERR_clear_error();
    return r;
}

void idris_openssl_tls_context_free(void *p) {
    tls_context *h = p;
    if (h) {
        SSL_CTX_free(h->ssl);
        OPENSSL_free(h->alpn);
        OPENSSL_free(h);
    }
}

void *idris_openssl_tls_trust(void *p, void *store) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_context *h = p;
    trust_handle *s = store;
    if (!h || !s || h->frozen || h->broken || h->lib != s->ctx || h->role == 1)
        r->status = 1;
    else if (SSL_CTX_set1_verify_cert_store(h->ssl, s->store) != 1) {
        capture(r); h->broken = 1;
    }
    else { h->trust_set = 1; s->frozen = 1; }
    ERR_clear_error();
    return r;
}

void *idris_openssl_tls_identity(void *p, void *cert, void *key, void *chain) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_context *h = p;
    cert_handle *c = cert;
    pkey_handle *k = key;
    chain_handle *ch = chain;
    if (!h || !c || !k || !ch || h->frozen || h->broken || h->identity_set ||
        !k->private_key ||
        h->lib != c->ctx || h->lib != k->ctx || h->lib != ch->ctx)
        r->status = 1;
    else if (X509_check_private_key(c->cert, k->key) != 1) capture(r);
    else if (SSL_CTX_use_cert_and_key(h->ssl, c->cert, k->key,
                                     ch->certs, 1) != 1) {
        capture(r); h->broken = 1;
    }
    else h->identity_set = 1;
    ERR_clear_error();
    return r;
}

void *idris_openssl_tls_alpn(void *p, const void *data, uint64_t n) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_context *h = p;
    if (!h || h->frozen || h->broken || !tls_valid_alpn(data, n)) {
        r->status = 1; return r;
    }
    unsigned char *copy = OPENSSL_memdup(data, (size_t)n);
    if (!copy) capture(r);
    else if (h->role == 0 &&
             SSL_CTX_set_alpn_protos(h->ssl, copy, (unsigned int)n) != 0) {
        capture(r); h->broken = 1; OPENSSL_free(copy);
    } else {
        OPENSSL_free(h->alpn);
        h->alpn = copy;
        h->alpn_len = (unsigned int)n;
        if (h->role != 0) SSL_CTX_set_alpn_select_cb(h->ssl, tls_alpn_select, h);
    }
    ERR_clear_error();
    return r;
}

void *idris_openssl_tls_connection_new(void *p, int identity_kind,
                                      const char *identity) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_context *h = p;
    if (!h || h->broken || !identity ||
        (h->role == 0 && (!h->trust_set || identity_kind < 1 ||
          identity_kind > 2 || (identity_kind == 1 && !valid_dns(identity)) ||
          (identity_kind == 2 && !*identity))) ||
        (h->role != 0 && (identity_kind || *identity || !h->identity_set)) ||
        (h->role == 2 && !h->trust_set)) {
        r->status = 1; return r;
    }
    tls_connection *c = OPENSSL_zalloc(sizeof *c);
    BIO *inside = NULL;
    if (!c) goto fail;
    c->owner = h;
    c->ssl = SSL_new(h->ssl);
    c->scratch = OPENSSL_malloc(TLS_RECORD_CAP);
    if (!c->ssl || !c->scratch ||
        BIO_new_bio_pair(&inside, TLS_BIO_CAP, &c->transport, TLS_BIO_CAP) != 1)
        goto fail;
    SSL_set_bio(c->ssl, inside, inside);
    inside = NULL;
    if (h->role == 0) {
        SSL_set_connect_state(c->ssl);
        if (identity_kind == 1) {
            if (SSL_set1_host(c->ssl, identity) != 1 ||
                SSL_set_tlsext_host_name(c->ssl, identity) != 1) goto fail;
        } else if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl),
                                                  identity) != 1) {
            r->status = 1; goto done;
        }
    } else SSL_set_accept_state(c->ssl);
    h->frozen = 1;
    r->value = c;
    ERR_clear_error();
    return r;
fail:
    capture(r);
done:
    BIO_free(inside);
    if (c) {
        SSL_free(c->ssl);
        BIO_free(c->transport);
        OPENSSL_clear_free(c->scratch, TLS_RECORD_CAP);
        OPENSSL_free(c);
    }
    ERR_clear_error();
    return r;
}

void idris_openssl_tls_connection_free(void *p) {
    tls_connection *c = p;
    if (c) {
        SSL_free(c->ssl);
        BIO_free(c->transport);
        OPENSSL_clear_free(c->scratch, TLS_RECORD_CAP);
        OPENSSL_free(c);
    }
}

static void tls_clear_pending(tls_connection *c) {
    OPENSSL_cleanse(c->scratch, TLS_RECORD_CAP);
    c->pending = TLS_IDLE;
    c->requested = 0;
}

/* SSL_get_error must run immediately after the failed SSL call on the
 * originating native thread, before any other OpenSSL operations. */
static void tls_progress(allocation_result *r, tls_connection *c, int rc,
                         int allow_close) {
    int err = SSL_get_error(c->ssl, rc);
    if (err == SSL_ERROR_WANT_READ) r->number = TLS_WANT_READ;
    else if (err == SSL_ERROR_WANT_WRITE) r->number = TLS_WANT_WRITE;
    else if (err == SSL_ERROR_ZERO_RETURN && allow_close) {
        c->phase = TLS_CLOSING;
        tls_clear_pending(c);
        r->number = TLS_PEER_CLOSED;
    } else {
        capture(r);
        c->phase = TLS_FAILED;
        tls_clear_pending(c);
    }
    ERR_clear_error();
}

void *idris_openssl_tls_handshake(void *p) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || c->phase != TLS_HANDSHAKE) { r->status = 1; return r; }
    int rc = SSL_do_handshake(c->ssl);
    if (rc != 1) tls_progress(r, c, rc, 0);
    else {
        const unsigned char *alpn = NULL;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);
        if ((c->owner->role != 1 && (!SSL_get0_peer_certificate(c->ssl) ||
             SSL_get_verify_result(c->ssl) != X509_V_OK)) ||
            (c->owner->alpn_len && !alpn_len)) {
            r->status = 2;
            c->phase = TLS_FAILED;
        } else {
            c->established = 1; /* protocol established under configured policy */
            c->phase = TLS_OPEN;
        }
    }
    ERR_clear_error();
    return r;
}

/* Start a write by making an owned immutable copy. On WANT the caller
 * resumes without passing any buffer, preventing changed-data retries. */
static void tls_write_step(allocation_result *r, tls_connection *c) {
    size_t n = 0;
    int rc = SSL_write_ex(c->ssl, c->scratch, c->requested, &n);
    if (rc != 1) tls_progress(r, c, rc, 1);
    else if (n != c->requested) {
        capture(r); c->phase = TLS_FAILED; tls_clear_pending(c);
    } else {
        r->number = n;
        tls_clear_pending(c);
    }
    ERR_clear_error();
}

void *idris_openssl_tls_write(void *p, const void *data, uint64_t n) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || c->phase != TLS_OPEN || c->pending != TLS_IDLE ||
        !data || !n || n > TLS_RECORD_CAP) { r->status = 1; return r; }
    memcpy(c->scratch, data, (size_t)n);
    c->requested = (size_t)n;
    c->pending = TLS_WRITE_PENDING;
    tls_write_step(r, c);
    return r;
}

void *idris_openssl_tls_resume_write(void *p) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || c->phase != TLS_OPEN || c->pending != TLS_WRITE_PENDING) {
        r->status = 1; return r;
    }
    tls_write_step(r, c);
    return r;
}

void *idris_openssl_tls_read(void *p, void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || c->phase != TLS_OPEN || c->pending == TLS_WRITE_PENDING ||
        !out || !cap || cap > TLS_RECORD_CAP ||
        (c->pending == TLS_READ_PENDING && c->requested != cap)) {
        r->status = 1; return r;
    }
    c->requested = (size_t)cap;
    c->pending = TLS_READ_PENDING;
    size_t n = 0;
    int rc = SSL_read_ex(c->ssl, c->scratch, c->requested, &n);
    if (rc != 1) tls_progress(r, c, rc, 1);
    else if (!n || n > cap) {
        capture(r); c->phase = TLS_FAILED; tls_clear_pending(c);
    } else {
        memcpy(out, c->scratch, n);
        r->number = n;
        tls_clear_pending(c);
    }
    ERR_clear_error();
    return r;
}

/* Ciphertext transport: zero means no current space/data, not EOF. */
void *idris_openssl_tls_feed(void *p, const void *data, uint64_t n) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || c->input_eof || c->phase == TLS_FAILED ||
        c->phase == TLS_CLOSED || !buffer_ok(data, n) || n > INT_MAX) {
        r->status = 1; return r;
    }
    if (n) {
        int rc = BIO_write(c->transport, data, (int)n);
        if (rc > 0) r->number = (uint64_t)rc;
        else if (!BIO_should_retry(c->transport)) capture(r);
    }
    ERR_clear_error();
    return r;
}

void *idris_openssl_tls_drain(void *p, void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || !buffer_ok(out, cap) || cap > INT_MAX) {
        r->status = 1; return r;
    }
    if (cap) {
        int rc = BIO_read(c->transport, out, (int)cap);
        if (rc > 0) r->number = (uint64_t)rc;
        else if (!BIO_should_retry(c->transport) && !BIO_eof(c->transport))
            capture(r);
    }
    ERR_clear_error();
    return r;
}

void *idris_openssl_tls_feed_capacity(void *p) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || c->phase == TLS_FAILED || c->phase == TLS_CLOSED || c->input_eof)
        r->status = 1;
    else r->number = BIO_ctrl_get_write_guarantee(c->transport);
    ERR_clear_error();
    return r;
}

void *idris_openssl_tls_input_eof(void *p) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c) r->status = 1;
    else if (!c->input_eof) {
        if (BIO_shutdown_wr(c->transport) != 1) capture(r);
        else c->input_eof = 1;
    }
    ERR_clear_error();
    return r;
}

void *idris_openssl_tls_shutdown(void *p) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || (c->phase != TLS_OPEN && c->phase != TLS_CLOSING) ||
        c->pending != TLS_IDLE) { r->status = 1; return r; }
    c->phase = TLS_CLOSING;
    int rc = SSL_shutdown(c->ssl);
    if (rc == 1) c->phase = TLS_CLOSED;
    else if (rc == 0) r->number = TLS_CLOSE_SENT;
    else tls_progress(r, c, rc, 1);
    ERR_clear_error();
    return r;
}

/* Negotiated information is valid only after protocol establishment. */
void *idris_openssl_tls_info(void *p, int field, void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || !c->established || c->phase == TLS_FAILED ||
        field < 0 || field > 2 || !buffer_ok(out, cap)) {
        r->status = 1; return r;
    }
    const unsigned char *s = NULL;
    size_t n = 0;
    if (field == 2) {
        unsigned int len = 0;
        SSL_get0_alpn_selected(c->ssl, &s, &len);
        n = len;
    } else {
        s = (const unsigned char *)(field == 0 ? SSL_get_version(c->ssl) :
                                                SSL_get_cipher_name(c->ssl));
        if (s) n = strlen((const char *)s);
    }
    if (n > cap) r->status = 1;
    else { if (n) memcpy(out, s, n); r->number = n; }
    ERR_clear_error();
    return r;
}

void *idris_openssl_tls_peer_cert(void *p, int format, void *out, uint64_t cap) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || !c->established || c->phase == TLS_FAILED) {
        r->status = 1; return r;
    }
    X509 *cert = SSL_get0_peer_certificate(c->ssl);
    unsigned char *der = NULL;
    if (!cert) { r->status = 1; return r; }
    int n = i2d_X509(cert, &der);
    if (n <= 0) capture(r);
    else write_encoded(r, format, "CERTIFICATE", der, (size_t)n, out, cap, 0);
    OPENSSL_free(der);
    ERR_clear_error();
    return r;
}

void *idris_openssl_tls_verify_code(void *p) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_connection *c = p;
    if (!c || c->owner->role == 1 ||
        (c->phase == TLS_HANDSHAKE && !c->established)) r->status = 1;
    else r->number = (uint64_t)SSL_get_verify_result(c->ssl);
    ERR_clear_error();
    return r;
}

/* Offset-aware feed: the caller can retry an unconsumed ciphertext suffix
 * without copying it or changing the underlying array. */
void *idris_openssl_tls_feed_at(void *p, const void *data, uint64_t cap,
                               uint64_t offset, uint64_t n) {
    if (!buffer_ok(data, cap) || offset > cap || n > cap - offset) {
        allocation_result *r = new_result();
        if (r) r->status = 1;
        return r;
    }
    return idris_openssl_tls_feed(p, n ? (const unsigned char *)data + offset
                                       : data, n);
}

/* Socket driver. Only the worker performs protocol I/O. The two request
 * slots have owned, scrubbed storage and independent completion pipes.
 * The mutex protects the short submission, completion and driver steps,
 * never the blocking poll. No caller buffer is retained across a call. */

#define SOCKET_STATUS_ERRNO UINT64_MAX
#define SOCKET_STATUS_CLOSED (UINT64_MAX - 1)
#define SOCKET_HANDSHAKE 0
#define SOCKET_READ 1
#define SOCKET_WRITE 2
#define SOCKET_SHUTDOWN 3

typedef struct {
    int state, kind, want; /* 0 idle, 1 pending, 2 complete */
    size_t len;
    unsigned char data[TLS_RECORD_CAP];
    allocation_result *result;
} socket_request;

typedef struct {
    tls_connection *tls;
    int fd, wake[2], notice[2][2];
    pthread_t thread;
    pthread_mutex_t lock;
    int stop, terminal, eof, terminal_errno, read_retired, shutdown_draining;
    socket_request rx, tx;
    unsigned char out[TLS_RECORD_CAP];
    size_t out_off, out_len;
} tls_socket;

static void socket_errno(allocation_result *r, int err) {
    if (r) { r->status = SOCKET_STATUS_ERRNO; r->number = (uint64_t)err; }
}

static int socket_pipe(int p[2]) {
    if (pipe(p) != 0) return -1;
    for (int i = 0; i < 2; ++i)
        if (fcntl(p[i], F_SETFD, FD_CLOEXEC) < 0 ||
            fcntl(p[i], F_SETFL, O_NONBLOCK) < 0) return -1;
    return 0;
}

static void socket_signal(int fd) {
    unsigned char b = 1;
    ssize_t n;
    do { n = write(fd, &b, 1); } while (n < 0 && errno == EINTR);
    /* A full pipe already signals readiness. Both ends remain owned. */
}

static void socket_clear_signal(int fd) {
    unsigned char b[64];
    while (read(fd, b, sizeof b) > 0) {}
}

static void socket_finish(tls_socket *s, socket_request *q,
                          allocation_result *r) {
    q->result = r;
    q->state = 2;
    q->want = 0;
    if (q->kind != SOCKET_READ || !r || r->status)
        OPENSSL_cleanse(q->data, sizeof q->data);
    socket_signal(s->notice[q == &s->tx][1]);
}

static void socket_fail(tls_socket *s, int err) {
    s->terminal = 1;
    if (err) s->terminal_errno = err;
    for (int i = 0; i < 2; ++i) {
        socket_request *q = i ? &s->tx : &s->rx;
        if (q->state == 1) {
            allocation_result *r = new_result();
            if (err) socket_errno(r, err);
            else if (r) r->status = SOCKET_STATUS_CLOSED;
            socket_finish(s, q, r);
        }
    }
}

/* Transfer ciphertext without changing the caller's descriptor flags.
 * A partial send retains its suffix. Input is restricted to BIO capacity. */
static int socket_pump(tls_socket *s, int *progress) {
    if (s->out_off == s->out_len) {
        s->out_off = s->out_len = 0;
        int n = BIO_read(s->tls->transport, s->out, sizeof s->out);
        if (n > 0) { s->out_len = (size_t)n; *progress = 1; }
    }
    if (s->out_off < s->out_len) {
        int flags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        ssize_t n = send(s->fd, s->out + s->out_off,
                         s->out_len - s->out_off, flags);
        if (n > 0) { s->out_off += (size_t)n; *progress = 1; }
        else if (n == 0) return EPIPE;
        else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            return errno;
    }
    size_t cap = BIO_ctrl_get_write_guarantee(s->tls->transport);
    if (!s->eof && cap) {
        unsigned char in[TLS_RECORD_CAP];
        if (cap > sizeof in) cap = sizeof in;
        ssize_t n = recv(s->fd, in, cap, MSG_DONTWAIT);
        if (n > 0) {
            if (BIO_write(s->tls->transport, in, (int)n) != n) return EIO;
            *progress = 1;
        } else if (n == 0) {
            s->eof = 1;
            if (BIO_shutdown_wr(s->tls->transport) != 1) return EIO;
            *progress = 1;
        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            return errno;
    }
    return 0;
}

static int socket_out_pending(const tls_socket *s) {
    return s->out_off < s->out_len || BIO_ctrl_pending(s->tls->transport) > 0;
}

/* Once the terminal reader has retired and our close alert is sent,
 * the peer can still have authenticated application records in flight.
 * SSL_shutdown alone rejects such records. Read them into the owned
 * request buffer, scrub immediately, and require the peer close alert.
 * WANT retries retain the same buffer and length. Errors remain fatal. */
static void socket_shutdown_drain(tls_socket *s, socket_request *q,
                                  int *progress) {
    allocation_result *r = new_result();
    if (!r) {
        socket_finish(s, q, NULL);
        socket_fail(s, 0);
        return;
    }
    size_t before = BIO_ctrl_pending(SSL_get_rbio(s->tls->ssl));
    size_t n = 0;
    ERR_clear_error();
    int rc = SSL_read_ex(s->tls->ssl, q->data, sizeof q->data, &n);
    if (rc == 1 && n > 0 && n <= sizeof q->data) {
        OPENSSL_cleanse(q->data, sizeof q->data);
        idris_openssl_result_free(r);
        q->want = 0;
        *progress = 1;
        return;
    }
    int e = rc == 1 ? SSL_ERROR_SSL : SSL_get_error(s->tls->ssl, rc);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
        q->want = e;
        if (BIO_ctrl_pending(SSL_get_rbio(s->tls->ssl)) < before) *progress = 1;
        idris_openssl_result_free(r);
    } else if (e == SSL_ERROR_ZERO_RETURN) {
        OPENSSL_cleanse(q->data, sizeof q->data);
        idris_openssl_result_free(r);
        s->tls->phase = TLS_CLOSED;
        *progress = 1;
    } else {
        capture(r);
        s->tls->phase = TLS_FAILED;
        socket_finish(s, q, r);
        socket_fail(s, 0);
    }
    ERR_clear_error();
}

/* Handshake and shutdown exclusively own the SSL state machine. Complete
 * shutdown only after the local close alert has left our output buffers. */
static void socket_control(tls_socket *s, int *progress) {
    socket_request *q = &s->rx;
    if (q->kind == SOCKET_SHUTDOWN && s->tls->phase == TLS_CLOSED) {
        if (!socket_out_pending(s)) {
            socket_finish(s, q, new_result());
            *progress = 1;
        }
        return;
    }
    if (q->kind == SOCKET_SHUTDOWN && s->shutdown_draining) {
        socket_shutdown_drain(s, q, progress);
        return;
    }
    size_t before = BIO_ctrl_pending(SSL_get_rbio(s->tls->ssl));
    allocation_result *r = q->kind == SOCKET_HANDSHAKE
        ? idris_openssl_tls_handshake(s->tls)
        : idris_openssl_tls_shutdown(s->tls);
    if (!r || r->status) {
        socket_finish(s, q, r);
        socket_fail(s, 0);
    } else if (q->kind == SOCKET_SHUTDOWN && s->read_retired &&
               r->number == TLS_CLOSE_SENT) {
        s->shutdown_draining = 1;
        idris_openssl_result_free(r);
        *progress = 1;
    } else if (r->number == TLS_WANT_READ || r->number == TLS_WANT_WRITE ||
               r->number == TLS_CLOSE_SENT || r->number == TLS_PEER_CLOSED ||
               (q->kind == SOCKET_SHUTDOWN && socket_out_pending(s))) {
        if (BIO_ctrl_pending(SSL_get_rbio(s->tls->ssl)) < before) *progress = 1;
        idris_openssl_result_free(r);
    } else {
        socket_finish(s, q, r);
        *progress = 1;
    }
}

/* Independent owned read/write buffers. A read waiting for input does
 * not prevent application writes. A write waiting for output must be
 * retried before any other SSL I/O. A read waiting for output is also
 * prioritized. No SSL call is made concurrently with another SSL call. */
static void socket_record(tls_socket *s, socket_request *q, int *progress) {
    allocation_result *r = new_result();
    if (!r) {
        socket_finish(s, q, NULL);
        socket_fail(s, 0);
        return;
    }
    size_t before = BIO_ctrl_pending(SSL_get_rbio(s->tls->ssl));
    size_t n = 0;
    int rc = q->kind == SOCKET_READ
        ? SSL_read_ex(s->tls->ssl, q->data, q->len, &n)
        : SSL_write_ex(s->tls->ssl, q->data, q->len, &n);
    if (rc == 1 && n && n <= q->len &&
        (q->kind == SOCKET_READ || n == q->len)) {
        r->number = n;
        socket_finish(s, q, r);
        *progress = 1;
        return;
    }
    int e = rc == 1 ? SSL_ERROR_SSL : SSL_get_error(s->tls->ssl, rc);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
        q->want = e;
        if (BIO_ctrl_pending(SSL_get_rbio(s->tls->ssl)) < before) *progress = 1;
        idris_openssl_result_free(r);
        ERR_clear_error();
        return;
    }
    if (e == SSL_ERROR_ZERO_RETURN && q->kind == SOCKET_READ) {
        s->tls->phase = TLS_CLOSING;
        socket_finish(s, q, r); /* zero is authenticated read EOF */
        if (s->tx.state == 1) {
            allocation_result *w = new_result();
            if (w) w->status = SOCKET_STATUS_CLOSED;
            socket_finish(s, &s->tx, w);
        }
        *progress = 1;
    } else {
        capture(r);
        s->tls->phase = TLS_FAILED;
        socket_finish(s, q, r);
        socket_fail(s, 0);
    }
}

static void *socket_worker(void *arg) {
    tls_socket *s = arg;
    for (;;) {
        pthread_mutex_lock(&s->lock);
        if (s->stop || s->terminal) {
            socket_fail(s, 0);
            pthread_mutex_unlock(&s->lock);
            shutdown(s->fd, SHUT_RDWR);
            OPENSSL_thread_stop_ex(s->tls->owner->lib);
            return NULL;
        }
        int progress = 0;
        int err = socket_pump(s, &progress);
        if (err) socket_fail(s, err);
        else if (s->rx.state == 1 && s->rx.kind != SOCKET_READ)
            socket_control(s, &progress);
        else if (s->tls->phase == TLS_OPEN) {
            if (s->tx.state == 1 && s->tx.want == SSL_ERROR_WANT_WRITE)
                socket_record(s, &s->tx, &progress);
            else {
                if (s->rx.state == 1) socket_record(s, &s->rx, &progress);
                /* Leave enough space for a full TLS record before starting
                 * a write, so socket backpressure does not lock out reads. */
                if (!s->terminal && s->tls->phase == TLS_OPEN &&
                    s->tx.state == 1 &&
                    !(s->rx.state == 1 && s->rx.want == SSL_ERROR_WANT_WRITE) &&
                    (s->tx.want || BIO_ctrl_get_write_guarantee(
                         SSL_get_wbio(s->tls->ssl)) >= 32768))
                    socket_record(s, &s->tx, &progress);
            }
        }
        if (!s->terminal) {
            err = socket_pump(s, &progress);
            if (err) socket_fail(s, err);
        }
        short events = 0;
        if (!s->eof && BIO_ctrl_get_write_guarantee(s->tls->transport))
            events |= POLLIN;
        if (socket_out_pending(s)) events |= POLLOUT;
        int terminal = s->terminal;
        pthread_mutex_unlock(&s->lock);
        if (terminal || progress) continue;
        struct pollfd fds[2] = {
            {s->wake[0], POLLIN, 0},
            {events ? s->fd : -1, events, 0}
        };
        int n;
        do { n = poll(fds, 2, -1); } while (n < 0 && errno == EINTR);
        if (n < 0 || (fds[1].revents & POLLNVAL)) {
            int e = n < 0 ? errno : EBADF;
            pthread_mutex_lock(&s->lock);
            socket_fail(s, e);
            pthread_mutex_unlock(&s->lock);
        }
        if (fds[0].revents & POLLIN) socket_clear_signal(s->wake[0]);
    }
}

static void socket_dispose(tls_socket *s) {
    if (!s) return;
    if (s->fd >= 0) close(s->fd);
    for (int i = 0; i < 2; ++i) {
        if (s->wake[i] >= 0) close(s->wake[i]);
        for (int j = 0; j < 2; ++j)
            if (s->notice[i][j] >= 0) close(s->notice[i][j]);
    }
    idris_openssl_result_free(s->rx.result);
    idris_openssl_result_free(s->tx.result);
    idris_openssl_tls_connection_free(s->tls);
    OPENSSL_clear_free(s, sizeof *s);
}

void *idris_openssl_socket_new(void *ctx, int kind, const char *name, int fd) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    int type = 0;
    socklen_t len = sizeof type;
    struct sockaddr_storage peer;
    socklen_t pl = sizeof peer;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) ||
        getpeername(fd, (struct sockaddr *)&peer, &pl)) {
        socket_errno(r, errno); return r;
    }
    if (type != SOCK_STREAM) { r->status = 1; return r; }
    tls_socket *s = OPENSSL_zalloc(sizeof *s);
    if (!s) { capture(r); return r; }
    s->fd = -1;
    for (int i = 0; i < 2; ++i) {
        s->wake[i] = -1;
        for (int j = 0; j < 2; ++j) s->notice[i][j] = -1;
    }
    s->fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (s->fd < 0 || socket_pipe(s->wake) ||
        socket_pipe(s->notice[0]) || socket_pipe(s->notice[1])) {
        socket_errno(r, errno); goto fail;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(s->fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)) {
        socket_errno(r, errno); goto fail;
    }
#endif
    allocation_result *c = idris_openssl_tls_connection_new(ctx, kind, name);
    if (!c || c->status) { idris_openssl_result_free(r); r = c; goto fail; }
    s->tls = c->value;
    idris_openssl_result_free(c);
    int err = pthread_mutex_init(&s->lock, NULL);
    if (err) { socket_errno(r, err); goto fail; }
    err = pthread_create(&s->thread, NULL, socket_worker, s);
    if (err) {
        pthread_mutex_destroy(&s->lock);
        socket_errno(r, err);
        goto fail;
    }
    r->value = s;
    return r;
fail:
    socket_dispose(s);
    return r;
}

/* Submit one request, returning the descriptor for its completion.
 * The caller must wait for and collect the result before another request
 * in that direction. Read and write requests can coexist. */
void *idris_openssl_socket_submit(void *p, int kind, const void *data,
                                  uint64_t len) {
    allocation_result *r = new_result();
    if (!r) return NULL;
    tls_socket *s = p;
    if (!s || kind < 0 || kind > 3 ||
        ((kind == SOCKET_READ || kind == SOCKET_WRITE) &&
         (!len || len > TLS_RECORD_CAP)) ||
        (kind == SOCKET_WRITE && !data) ||
        ((kind == SOCKET_HANDSHAKE || kind == SOCKET_SHUTDOWN) && len)) { r->status = 1; return r; }
    pthread_mutex_lock(&s->lock);
    socket_request *q = kind == SOCKET_WRITE ? &s->tx : &s->rx;
    if (s->terminal || s->stop) {
        if (s->terminal_errno && !s->stop) socket_errno(r, s->terminal_errno);
        else r->status = SOCKET_STATUS_CLOSED;
    }
    else if (q->state ||
             (kind == SOCKET_WRITE && s->rx.state &&
              s->rx.kind != SOCKET_READ) ||
             (kind == SOCKET_HANDSHAKE && s->tls->phase != TLS_HANDSHAKE) ||
             ((kind == SOCKET_READ || kind == SOCKET_WRITE) &&
              (s->read_retired || s->tls->phase != TLS_OPEN)) ||
             (kind == SOCKET_SHUTDOWN &&
              (s->tx.state || (s->tls->phase != TLS_OPEN &&
                               s->tls->phase != TLS_CLOSING)))) r->status = 1;
    else {
        q->kind = kind;
        q->len = (size_t)len;
        q->want = 0;
        if (kind == SOCKET_WRITE) memcpy(q->data, data, (size_t)len);
        q->state = 1;
        r->number = (uint64_t)s->notice[kind == SOCKET_WRITE][0];
        socket_signal(s->wake[1]);
    }
    pthread_mutex_unlock(&s->lock);
    return r;
}

void *idris_openssl_socket_take(void *p, int kind, void *out, uint64_t cap) {
    tls_socket *s = p;
    allocation_result *r;
    if (!s || kind < 0 || kind > 3) {
        r = new_result(); if (r) r->status = 1; return r;
    }
    pthread_mutex_lock(&s->lock);
    socket_request *q = kind == SOCKET_WRITE ? &s->tx : &s->rx;
    if (q->state != 2 || q->kind != kind ||
        (kind == SOCKET_READ && (!out || cap < q->len))) {
        r = new_result(); if (r) r->status = 1;
    } else {
        r = q->result;
        q->result = NULL;
        if (kind == SOCKET_READ && r && !r->status && r->number)
            memcpy(out, q->data, (size_t)r->number);
        OPENSSL_cleanse(q->data, sizeof q->data);
        q->state = 0;
        socket_clear_signal(s->notice[kind == SOCKET_WRITE][0]);
    }
    pthread_mutex_unlock(&s->lock);
    return r;
}

void *idris_openssl_socket_info(void *p, int field, void *out, uint64_t cap) {
    tls_socket *s = p;
    if (!s) { allocation_result *r = new_result(); if (r) r->status = 1; return r; }
    pthread_mutex_lock(&s->lock);
    allocation_result *r;
    if (s->terminal || s->stop) {
        r = new_result();
        if (r) r->status = SOCKET_STATUS_CLOSED;
    } else r = idris_openssl_tls_info(s->tls, field, out, cap);
    pthread_mutex_unlock(&s->lock);
    return r;
}

/* Terminal application read retirement. Only shutdown is allowed after
 * this operation. A read waiting to write must not be replaced by shutdown.
 * In that case abort rather than risk violating SSL retry requirements. */
void idris_openssl_socket_retire_read(void *p) {
    tls_socket *s = p;
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    socket_request *q = &s->rx;
    s->read_retired = 1;
    if (q->state && (q->kind != SOCKET_READ ||
                     (q->state == 1 && q->want == SSL_ERROR_WANT_WRITE))) {
        s->stop = 1;
    } else if (q->state) {
        idris_openssl_result_free(q->result);
        q->result = NULL;
        OPENSSL_cleanse(q->data, sizeof q->data);
        q->state = 0;
        q->want = 0;
        socket_clear_signal(s->notice[0][0]);
    }
    socket_signal(s->wake[1]);
    pthread_mutex_unlock(&s->lock);
}

void idris_openssl_socket_abort(void *p) {
    tls_socket *s = p;
    if (s) {
        pthread_mutex_lock(&s->lock);
        s->stop = 1;
        socket_signal(s->wake[1]);
        pthread_mutex_unlock(&s->lock);
    }
}

void idris_openssl_socket_free(void *p) {
    tls_socket *s = p;
    if (s) {
        idris_openssl_socket_abort(s);
        pthread_join(s->thread, NULL);
        shutdown(s->fd, SHUT_RDWR);
        pthread_mutex_destroy(&s->lock);
        socket_dispose(s);
    }
}
