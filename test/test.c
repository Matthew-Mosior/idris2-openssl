#include "openssl-idris.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
int main(void) {
    unsigned char a[32], b[32], zero[32] = {0};
    assert(idris_openssl_init() == 0);
    assert(idris_openssl_abi() == 2);
    assert(idris_openssl_version());
    assert(idris_openssl_random(a, sizeof a, 0) == 0);
    assert(idris_openssl_random(b, sizeof b, 1) == 0);
    memcpy(b, a, sizeof a);
    assert(idris_openssl_equal(a, b, sizeof a) == 1);
    b[0] ^= 1;
    assert(idris_openssl_equal(a, b, sizeof a) == 0);
    assert(idris_openssl_cleanse(a, sizeof a) == 0);
    assert(idris_openssl_cleanse(b, sizeof b) == 0);
    assert(memcmp(a, zero, sizeof a) == 0);
    assert(memcmp(b, zero, sizeof b) == 0);
    assert(idris_openssl_random(NULL, 0, 0) == 0);
    assert(idris_openssl_random(NULL, 1, 0) == 1);
    assert(idris_openssl_equal(NULL, NULL, 0) == 1);
    assert(idris_openssl_equal(NULL, b, 1) == -1);
    assert(idris_openssl_cleanse(NULL, 1) == 1);
    assert(idris_openssl_provider("default") == 0);
    assert(idris_openssl_provider("base") == 0);
    uint64_t err = idris_openssl_provider("idris-nonexistent-provider");
    assert(err > 2);
    assert(ERR_peek_error() == 0);
    assert(idris_openssl_error_name(err - 3));
    assert(idris_openssl_random(a, sizeof a, 1) == 0);
    assert(idris_openssl_cleanse(a, sizeof a) == 0);
    /* Persistent context, nested provider references, and failure capture. */
    void *r = idris_openssl_context_new();
    assert(idris_openssl_result_status(r) == 0);
    void *ctx = idris_openssl_result_value(r);
    assert(ctx);
    idris_openssl_result_free(r);
    r = idris_openssl_provider_load(ctx, "default");
    assert(idris_openssl_result_status(r) == 0);
    void *p = idris_openssl_result_value(r);
    idris_openssl_result_free(r);
    r = idris_openssl_provider_load(ctx, "default");
    assert(idris_openssl_result_status(r) == 0);
    void *p2 = idris_openssl_result_value(r);
    idris_openssl_result_free(r);
    assert(idris_openssl_provider_unload(p2) == 0);
    assert(idris_openssl_random_in(ctx, a, sizeof a, 1) == 0);
    r = idris_openssl_provider_load(ctx, "idris-nonexistent-provider");
    assert(idris_openssl_result_status(r) > 2);
    assert(!idris_openssl_result_value(r));
    assert(ERR_peek_error() == 0);
    idris_openssl_result_free(r);
    assert(idris_openssl_random_in(ctx, a, sizeof a, 0) == 0);
    assert(idris_openssl_provider_unload(p) == 0);
    idris_openssl_context_free(ctx);
    assert(idris_openssl_random_in(NULL, a, sizeof a, 0) == 1);
    assert(idris_openssl_result_status(NULL) == 2);
    idris_openssl_result_free(NULL);
    assert(idris_openssl_cleanse(a, sizeof a) == 0);
    puts("OpenSSL native tests passed");
    return 0;
}
