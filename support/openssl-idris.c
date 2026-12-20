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
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <limits.h>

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
uint32_t idris_openssl_abi(void) { return 4; }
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
 * supplies resource limits; Argon2 uses one execution thread. */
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
