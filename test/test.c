#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include "openssl-idris.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>

/* Known-answer tests and negative cases for the EVP shim. */
static void phase2_ok(void *r) {
    assert(r && idris_openssl_result_status(r) == 0);
    idris_openssl_result_free(r);
}
static void phase2_fail(void *r) {
    assert(r && idris_openssl_result_status(r) != 0);
    idris_openssl_result_free(r);
}
static void *phase2_value(void *r) {
    assert(r && idris_openssl_result_status(r) == 0);
    void *p = idris_openssl_result_value(r);
    assert(p);
    idris_openssl_result_free(r);
    return p;
}
static void phase2_hex(const unsigned char *p, size_t n, const char *hex) {
    static const char digits[] = "0123456789abcdef";
    assert(strlen(hex) == 2 * n);
    for (size_t i = 0; i < n; ++i) {
        assert(hex[2*i] == digits[p[i] >> 4]);
        assert(hex[2*i+1] == digits[p[i] & 15]);
    }
}
static void phase2_digest(void *ctx, const char *name, size_t n,
                          const char *expected) {
    unsigned char out[64];
    assert(n <= sizeof out);
    void *d = phase2_value(idris_openssl_digest_new(ctx, name));
    phase2_ok(idris_openssl_digest_update(d, "a", 1));
    phase2_ok(idris_openssl_digest_update(d, NULL, 0));
    phase2_ok(idris_openssl_digest_update(d, "bc", 2));
    phase2_ok(idris_openssl_digest_final(d, out, n));
    phase2_hex(out, n, expected);
    phase2_fail(idris_openssl_digest_update(d, "a", 1));
    phase2_fail(idris_openssl_digest_final(d, out, n));
    idris_openssl_digest_free(d);
}
static void phase2_mac(void *ctx, const char *name, const char *param,
                       const unsigned char *key, size_t k,
                       const void *msg, size_t m, size_t n,
                       const char *expected) {
    unsigned char out[64];
    assert(n <= sizeof out);
    void *d = phase2_value(idris_openssl_mac_new(ctx, name, param, key, k, n, NULL, 0));
    phase2_ok(idris_openssl_mac_update(d, NULL, 0));
    phase2_ok(idris_openssl_mac_update(d, msg, m));
    phase2_ok(idris_openssl_mac_final(d, out, n));
    phase2_hex(out, n, expected);
    phase2_fail(idris_openssl_mac_final(d, out, n));
    idris_openssl_mac_free(d);
}
static void phase2_aead(void *ctx, const char *name, size_t k,
                        const char *ciphertext, const char *tagtext) {
    unsigned char key[32] = {0}, nonce[12] = {0}, plain[16] = {0};
    unsigned char cipher[16], tag[16], out[16], sentinel[16];
    memset(sentinel, 0xa5, sizeof sentinel);
    phase2_ok(idris_openssl_aead(ctx, 1, name, key, k, nonce, NULL, 0,
                                plain, 16, cipher, tag));
    phase2_hex(cipher, 16, ciphertext);
    phase2_hex(tag, 16, tagtext);
    memset(out, 0xa5, sizeof out);
    phase2_ok(idris_openssl_aead(ctx, 0, name, key, k, nonce, NULL, 0,
                                cipher, 16, out, tag));
    assert(memcmp(out, plain, 16) == 0);
    tag[0] ^= 1;
    memcpy(out, sentinel, 16);
    phase2_fail(idris_openssl_aead(ctx, 0, name, key, k, nonce, NULL, 0,
                                  cipher, 16, out, tag));
    assert(memcmp(out, sentinel, 16) == 0);
    tag[0] ^= 1;
    cipher[0] ^= 1;
    phase2_fail(idris_openssl_aead(ctx, 0, name, key, k, nonce, NULL, 0,
                                  cipher, 16, out, tag));
    assert(memcmp(out, sentinel, 16) == 0);
    cipher[0] ^= 1;
    nonce[0] ^= 1;
    phase2_fail(idris_openssl_aead(ctx, 0, name, key, k, nonce, NULL, 0,
                                  cipher, 16, out, tag));
    assert(memcmp(out, sentinel, 16) == 0);
    nonce[0] = 0;
    phase2_fail(idris_openssl_aead(ctx, 1, name, key, k-1, nonce, NULL, 0,
                                  plain, 16, cipher, tag));
    /* Empty message, nonempty AAD (different nonce for same key). */
    nonce[0] = 1;
    phase2_ok(idris_openssl_aead(ctx, 1, name, key, k, nonce, "aad", 3,
                                NULL, 0, NULL, tag));
    phase2_ok(idris_openssl_aead(ctx, 0, name, key, k, nonce, "aad", 3,
                                NULL, 0, NULL, tag));
    phase2_fail(idris_openssl_aead(ctx, 0, name, key, k, nonce, "bad", 3,
                                  NULL, 0, NULL, tag));
}
static void phase2_tests(void) {
    void *ctx = phase2_value(idris_openssl_context_new());
    void *provider = phase2_value(idris_openssl_provider_load(ctx, "default"));
    phase2_digest(ctx, "SHA224", 28,
                  "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
    phase2_digest(ctx, "SHA256", 32,
                  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    phase2_digest(ctx, "SHA384", 48,
                  "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    phase2_digest(ctx, "SHA512", 64,
                  "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    phase2_digest(ctx, "SHA3-224", 28,
                  "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf");
    phase2_digest(ctx, "SHA3-256", 32,
                  "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    phase2_digest(ctx, "SHA3-384", 48,
                  "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25");
    phase2_digest(ctx, "SHA3-512", 64,
                  "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
    phase2_digest(ctx, "SHAKE128", 32,
                  "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8");
    phase2_digest(ctx, "SHAKE256", 32,
                  "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739");
    phase2_digest(ctx, "SHA512-224", 28,
                  "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa");
    phase2_digest(ctx, "SHA512-256", 32,
                  "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    void *bad = idris_openssl_digest_new(ctx, "NOT-A-DIGEST");
    assert(bad && idris_openssl_result_status(bad) != 0);
    assert(idris_openssl_result_count(bad) > 0);
    idris_openssl_result_free(bad);
    void *d = phase2_value(idris_openssl_digest_new(ctx, "SHA256"));
    unsigned char too_small[31] = {0};
    phase2_fail(idris_openssl_digest_final(d, too_small, sizeof too_small));
    idris_openssl_digest_free(d);
    phase2_mac(ctx, "HMAC", "SHA256", (const unsigned char *)"key", 3,
               "abc", 3, 32, "9c196e32dc0175f86f4b1cb89289d6619de6bee699e4c378e68309ed97a1a6ab");
    phase2_mac(ctx, "HMAC", "SHA384", (const unsigned char *)"key", 3,
               "abc", 3, 48, "30ddb9c8f347cffbfb44e519d814f074cf4047a55d6f563324f1c6a33920e5edfb2a34bac60bdc96cd33a95623d7d638");
    phase2_mac(ctx, "HMAC", "SHA512", (const unsigned char *)"key", 3,
               "abc", 3, 64, "3926a207c8c42b0c41792cbd3e1a1aaaf5f7a25704f62dfc939c4987dd7ce060009c5bb1c2447355b3216f10b537e9afa7b64a4e5391b0d631172d07939e087a");
    unsigned char mkey[32] = {0};
    phase2_mac(ctx, "CMAC", "AES-128-CBC", mkey, 16,
               "abc", 3, 16, "36539e108b28e049c6c076f613e52fd6");
    phase2_mac(ctx, "CMAC", "AES-192-CBC", mkey, 24,
               "abc", 3, 16, "ee8a8b963c1795e387be77f123a9a873");
    phase2_mac(ctx, "CMAC", "AES-256-CBC", mkey, 32,
               "abc", 3, 16, "474509234371bcb287bc867d505983a3");
    for (unsigned i = 0; i < 32; ++i) mkey[i] = (unsigned char)(0x40+i);
    const unsigned char kmacmsg[4] = {0, 1, 2, 3};
    phase2_mac(ctx, "KMAC-128", "", mkey, 32, kmacmsg, 4, 32,
               "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e");
    phase2_aead(ctx, "AES-128-GCM", 16,
                "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf");
    phase2_aead(ctx, "AES-192-GCM", 24,
                "98e7247c07f0fe411c267e4384b0f600", "2ff58d80033927ab8ef4d4587514f0fb");
    phase2_aead(ctx, "AES-256-GCM", 32,
                "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919");
    phase2_aead(ctx, "CHACHA20-POLY1305", 32,
                "9f07e7be5551387a98ba977c732d080d", "c34a88047320f52aa2c6683ef8084d2f");
    /* NIST SP 800-185 KMAC Sample #4 (binary customization parameter). */
    const char customization[] = "My Tagged Application";
    void *km = phase2_value(idris_openssl_mac_new(ctx, "KMAC-256", "",
        mkey, 32, 64, customization, sizeof customization - 1));
    unsigned char kmout[64];
    phase2_ok(idris_openssl_mac_update(km, kmacmsg, sizeof kmacmsg));
    phase2_ok(idris_openssl_mac_final(km, kmout, sizeof kmout));
    phase2_hex(kmout, sizeof kmout,
        "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f"
        "69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd");
    idris_openssl_mac_free(km);
    phase2_fail(idris_openssl_mac_new(ctx, "HMAC", "SHA256",
                                    mkey, 32, 32, customization, 1));
    unsigned char out[42], ikm[22], salt[13], info[10];
    memset(ikm, 0x0b, sizeof ikm);
    for (unsigned i = 0; i < sizeof salt; ++i) salt[i] = (unsigned char)i;
    for (unsigned i = 0; i < sizeof info; ++i) info[i] = (unsigned char)(0xf0+i);
    phase2_ok(idris_openssl_kdf(ctx, 0, "SHA256", ikm, 22, salt, 13,
                                info, 10, 0, 0, 0, 0, out, 42));
    phase2_hex(out, 42, "3cb25f25faacd57a90434f64d0362f2a"
                         "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865");
    phase2_ok(idris_openssl_kdf(ctx, 1, "SHA256", "password", 8,
                                "0123456789abcdef", 16, NULL, 0,
                                1000, 0, 0, 0, out, 32));
    phase2_hex(out, 32, "8514638175a45bc45eb1f22f04ff7d27"
                         "f4f8be480498c455ff4b494ce8d1e7d2");
    phase2_ok(idris_openssl_kdf(ctx, 2, "", "password", 8,
                                "0123456789abcdef", 16, NULL, 0,
                                16, 1, 1, 1048576, out, 32));
    phase2_hex(out, 32, "db885f03dc745e902eeb05b2da65ca0e"
                         "ccd5ed5bc3e7160a5ea7f35e217c929f");
    phase2_ok(idris_openssl_kdf(ctx, 3, "", "password", 8,
                                "0123456789abcdef", 16, NULL, 0,
                                2, 32, 1, 0, out, 32));
    phase2_hex(out, 32, "8682131e5250f414120c53371093f4c5"
                         "e539d0606c98cb5c2e74e198ba2296e3");
    memset(out, 0xa5, sizeof out);
    phase2_fail(idris_openssl_kdf(ctx, 2, "", "password", 8,
                                  "0123456789abcdef", 16, NULL, 0,
                                  16, 1, 1, 1, out, 32));
    for (size_t i = 0; i < sizeof out; ++i) assert(out[i] == 0xa5);
    /* A secure destination uses a secure temporary derivation buffer. */
    void *heap = idris_openssl_secure_init(65536, 32);
    assert(idris_openssl_result_status(heap) == 0 ||
           idris_openssl_result_status(heap) == 3);
    idris_openssl_result_free(heap);
    void *secret_out = phase2_value(idris_openssl_secret_new(42, 1));
    assert(CRYPTO_secure_allocated(secret_out));
    size_t before = CRYPTO_secure_used();
    phase2_ok(idris_openssl_kdf(ctx, 0, "SHA256", ikm, 22, salt, 13,
                                info, 10, 0, 0, 0, 0, secret_out, 42));
    phase2_hex(secret_out, 42, "3cb25f25faacd57a90434f64d0362f2a"
                                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                                "34007208d5b887185865");
    assert(CRYPTO_secure_used() == before);
    idris_openssl_secret_free(secret_out, 42);
    assert(CRYPTO_secure_used() == 0);
    assert(CRYPTO_secure_malloc_done() == 1);
    phase2_ok(idris_openssl_unload_result(provider));
    idris_openssl_context_free(ctx);
}

/* Managed public/private keys, actual signature lengths, and key exchange. */
static uint64_t pkey_number(void *r) {
    assert(r && idris_openssl_result_status(r) == 0);
    uint64_t n = idris_openssl_result_number(r);
    idris_openssl_result_free(r);
    return n;
}

/* RFC 8032 section 7.1, TEST 1: Ed25519, empty message.
 * The public key is wrapped in the RFC 8410 SPKI structure. */
static void phase3_ed25519_vector(void *ctx) {
    static const unsigned char der[] = {
        0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00,
        0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,
        0xc9,0x64,0x07,0x3a,0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,
        0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a
    };
    unsigned char sig[] = {
        0xe5,0x56,0x43,0x00,0xc3,0x60,0xac,0x72,0x90,0x86,0xe2,0xcc,
        0x80,0x6e,0x82,0x8a,0x84,0x87,0x7f,0x1e,0xb8,0xe5,0xd9,0x74,
        0xd8,0x73,0xe0,0x65,0x22,0x49,0x01,0x55,0x5f,0xb8,0x82,0x15,
        0x90,0xa3,0x3b,0xac,0xc6,0x1e,0x39,0x70,0x1c,0xf9,0xb4,0x6b,
        0xd2,0x5b,0xf5,0xf0,0x59,0x5b,0xbe,0x24,0x65,0x51,0x41,0x43,
        0x8e,0x7a,0x10,0x0b
    };
    void *pub = phase2_value(idris_openssl_pkey_import(ctx, 6, der, sizeof der));
    assert(pkey_number(idris_openssl_pkey_verify(pub, NULL, 0, sig,
                                               sizeof sig)) == 1);
    sig[0] ^= 1;
    assert(pkey_number(idris_openssl_pkey_verify(pub, NULL, 0, sig,
                                               sizeof sig)) == 0);
    idris_openssl_pkey_free(pub);
}

static void phase3_tests(void) {
    void *ctx = phase2_value(idris_openssl_context_new());
    phase3_ed25519_vector(ctx);
    unsigned char der[8192], sig[8192], out[66], other[66], ct[1568];
    for (int kind = 0; kind < 16; ++kind) {
        void *priv = phase2_value(idris_openssl_pkey_generate(ctx, kind));
        void *pub = phase2_value(idris_openssl_pkey_public(priv));
        uint64_t dn = pkey_number(idris_openssl_pkey_export(pub, der, sizeof der));
        assert(dn > 0 && dn < sizeof der);
        void *imported = phase2_value(idris_openssl_pkey_import(ctx, kind, der, dn));
        phase2_fail(idris_openssl_pkey_import(ctx, (kind + 1) % 16, der, dn));
        phase2_fail(idris_openssl_pkey_import(ctx, kind, der, dn + 1));
        phase2_fail(idris_openssl_pkey_export(priv, der, sizeof der));
        unsigned char small = 0xa5;
        phase2_fail(idris_openssl_pkey_export(pub, &small, 1));
        assert(small == 0xa5);
        if (kind <= 7 || (kind >= 10 && kind <= 12)) {
            uint64_t n = pkey_number(idris_openssl_pkey_sign(priv, "abc", 3,
                                                            sig, sizeof sig));
            assert(n > 0 && n <= sizeof sig);
            assert(pkey_number(idris_openssl_pkey_verify(imported, "abc", 3,
                                                        sig, n)) == 1);
            assert(pkey_number(idris_openssl_pkey_verify(imported, "abd", 3,
                                                        sig, n)) == 0);
            void *wrongpriv = phase2_value(idris_openssl_pkey_generate(ctx, kind));
            void *wrongpub = phase2_value(idris_openssl_pkey_public(wrongpriv));
            assert(pkey_number(idris_openssl_pkey_verify(wrongpub, "abc", 3,
                                                        sig, n)) == 0);
            idris_openssl_pkey_free(wrongpub);
            idris_openssl_pkey_free(wrongpriv);
            phase2_fail(idris_openssl_pkey_sign(pub, "abc", 3, sig, sizeof sig));
            phase2_fail(idris_openssl_pkey_sign(priv, "abc", 3, &small, 1));
            assert(small == 0xa5);
            assert(ERR_peek_error() == 0);
            n = pkey_number(idris_openssl_pkey_sign(priv, NULL, 0, sig, sizeof sig));
            assert(pkey_number(idris_openssl_pkey_verify(pub, NULL, 0, sig, n)));
        }
        size_t len = kind == 3 || kind == 8 ? 32 : kind == 4 ? 48 :
                     kind == 5 ? 66 : kind == 9 ? 56 : 0;
        if (len) {
            void *peer = phase2_value(idris_openssl_pkey_generate(ctx, kind));
            void *peerpub = phase2_value(idris_openssl_pkey_public(peer));
            phase2_ok(idris_openssl_pkey_derive(priv, peerpub, out, len));
            phase2_ok(idris_openssl_pkey_derive(peer, imported, other, len));
            assert(memcmp(out, other, len) == 0);
            memset(other, 0xa5, sizeof other);
            phase2_fail(idris_openssl_pkey_derive(priv, peerpub, other, len-1));
            for (size_t i = 0; i < sizeof other; ++i) assert(other[i] == 0xa5);
            void *ctx2 = phase2_value(idris_openssl_context_new());
            void *cross = phase2_value(idris_openssl_pkey_import(ctx2, kind, der, dn));
            phase2_fail(idris_openssl_pkey_derive(priv, cross, other, len));
            idris_openssl_pkey_free(cross);
            idris_openssl_context_free(ctx2);
            idris_openssl_pkey_free(peerpub);
            idris_openssl_pkey_free(peer);
        }
        if (kind <= 2) {
            size_t cn = kind == 0 ? 256 : kind == 1 ? 384 : 512;
            memset(out, 0x42, 32);
            phase2_ok(idris_openssl_pkey_oaep(imported, 1, out, 32, ct, cn));
            phase2_ok(idris_openssl_pkey_oaep(priv, 0, other, 32, ct, cn));
            assert(memcmp(out, other, 32) == 0);
            memset(other, 0xa5, sizeof other);
            phase2_fail(idris_openssl_pkey_oaep(priv, 0, other, 31, ct, cn));
            for (size_t i = 0; i < sizeof other; ++i) assert(other[i] == 0xa5);
            ct[0] ^= 1;
            phase2_fail(idris_openssl_pkey_oaep(priv, 0, other, 32, ct, cn));
            for (size_t i = 0; i < sizeof other; ++i) assert(other[i] == 0xa5);
        }
        if (kind >= 13) {
            size_t cn = kind == 13 ? 768 : kind == 14 ? 1088 : 1568;
            phase2_ok(idris_openssl_pkey_kem(imported, 1, ct, cn, out));
            phase2_ok(idris_openssl_pkey_kem(priv, 0, ct, cn, other));
            assert(memcmp(out, other, 32) == 0);
            ct[0] ^= 1;
            phase2_ok(idris_openssl_pkey_kem(priv, 0, ct, cn, other));
            assert(memcmp(out, other, 32) != 0);
            memset(other, 0xa5, sizeof other);
            phase2_fail(idris_openssl_pkey_kem(priv, 0, ct, cn-1, other));
            for (size_t i = 0; i < sizeof other; ++i) assert(other[i] == 0xa5);
        }
        idris_openssl_pkey_free(imported);
        idris_openssl_pkey_free(pub);
        idris_openssl_pkey_free(priv);
    }
    void *a = phase2_value(idris_openssl_pkey_generate(ctx, 8));
    void *b = phase2_value(idris_openssl_pkey_generate(ctx, 8));
    void *bp = phase2_value(idris_openssl_pkey_public(b));
    void *init = idris_openssl_secure_init(65536, 32);
    assert(idris_openssl_result_status(init) == 0 ||
           idris_openssl_result_status(init) == 3);
    idris_openssl_result_free(init);
    void *secret = phase2_value(idris_openssl_secret_new(32, 1));
    size_t used = CRYPTO_secure_used();
    phase2_ok(idris_openssl_pkey_derive(a, bp, secret, 32));
    assert(CRYPTO_secure_allocated(secret));
    assert(CRYPTO_secure_used() == used);
    idris_openssl_secret_free(secret, 32);
    idris_openssl_pkey_free(bp);
    idris_openssl_pkey_free(b);
    idris_openssl_pkey_free(a);
    assert(CRYPTO_secure_used() == 0);
    assert(CRYPTO_secure_malloc_done() == 1);
    idris_openssl_context_free(ctx);
}

/* PKCS#8 round trips (including provider-specific PQ keys) and strict
 * format, password, length, parameter-set, and capacity checks. */
static void phase4_encoding(void *ctx) {
    unsigned char data[16384], encrypted[16384], sig[8192], pass[] = {1,0,2,3};
    for (int kind = 0; kind < 16; ++kind) {
        void *key = phase2_value(idris_openssl_pkey_generate(ctx, kind));
        void *pub = phase2_value(idris_openssl_pkey_public(key));
        for (int format = 0; format < 2; ++format) {
            uint64_t n = pkey_number(idris_openssl_private_export_clear(
                key, format, data, sizeof data));
            assert(n > 0 && n < sizeof data);
            void *decoded = phase2_value(idris_openssl_private_import_clear(
                ctx, kind, format, data, n));
            void *dpub = phase2_value(idris_openssl_pkey_public(decoded));
            unsigned char a[8192], b[8192];
            uint64_t an = pkey_number(idris_openssl_pkey_export(pub, a, sizeof a));
            uint64_t bn = pkey_number(idris_openssl_pkey_export(dpub, b, sizeof b));
            assert(an == bn && memcmp(a, b, an) == 0);
            idris_openssl_pkey_free(dpub);
            idris_openssl_pkey_free(decoded);
            data[n] = 'x';
            phase2_fail(idris_openssl_private_import_clear(ctx, kind, format,
                                                          data, n+1));
            phase2_fail(idris_openssl_private_import_clear(ctx, (kind+1)%16,
                                                          format, data, n));
            OPENSSL_cleanse(data, sizeof data);
            n = pkey_number(idris_openssl_pkey_export_format(pub, format,
                                                           a, sizeof a));
            dpub = phase2_value(idris_openssl_pkey_import_format(ctx, kind,
                                                               format, a, n));
            idris_openssl_pkey_free(dpub);
            a[n] = 'x';
            phase2_fail(idris_openssl_pkey_import_format(ctx, kind, format, a, n+1));
        }
        idris_openssl_pkey_free(pub);
        idris_openssl_pkey_free(key);
    }
    void *key = phase2_value(idris_openssl_pkey_generate(ctx, 6));
    void *pub = phase2_value(idris_openssl_pkey_public(key));
    for (int format = 0; format < 2; ++format) {
        uint64_t n = pkey_number(idris_openssl_private_export(key, format,
            pass, sizeof pass, 100000, encrypted, sizeof encrypted));
        void *decoded = phase2_value(idris_openssl_private_import(ctx, 6,
            format, encrypted, n, pass, sizeof pass));
        uint64_t sn = pkey_number(idris_openssl_pkey_sign(decoded, "abc", 3,
                                                          sig, sizeof sig));
        assert(pkey_number(idris_openssl_pkey_verify(pub, "abc", 3, sig, sn)));
        idris_openssl_pkey_free(decoded);
        pass[0] ^= 1;
        phase2_fail(idris_openssl_private_import(ctx, 6, format, encrypted,
                                                n, pass, sizeof pass));
        pass[0] ^= 1;
        encrypted[n] = 'x';
        phase2_fail(idris_openssl_private_import(ctx, 6, format, encrypted,
                                                n+1, pass, sizeof pass));
        unsigned char small = 0xa5;
        phase2_fail(idris_openssl_private_export(key, format, pass,
                                                sizeof pass, 100000, &small, 1));
        assert(small == 0xa5);
        phase2_fail(idris_openssl_private_export(key, format, pass,
                                                sizeof pass, 99999, &small, 1));
        assert(small == 0xa5);
    }
    /* A secure destination must not leave shim-owned allocations live. */
    void *init = idris_openssl_secure_init(131072, 32);
    assert(idris_openssl_result_status(init) == 0 ||
           idris_openssl_result_status(init) == 3);
    idris_openssl_result_free(init);
    void *secure = phase2_value(idris_openssl_secret_new(4096, 1));
    size_t used = CRYPTO_secure_used();
    uint64_t n = pkey_number(idris_openssl_private_export_clear(key, 1,
                                                               secure, 4096));
    void *decoded = phase2_value(idris_openssl_private_import_clear(
        ctx, 6, 1, secure, n));
    idris_openssl_pkey_free(decoded);
    assert(CRYPTO_secure_used() == used);
    idris_openssl_secret_free(secure, 4096);
    idris_openssl_pkey_free(pub);
    idris_openssl_pkey_free(key);
    assert(CRYPTO_secure_used() == 0);
    assert(CRYPTO_secure_malloc_done() == 1);
}

static void add_ext(X509 *x, X509 *issuer, int nid, const char *val) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, x, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, val);
    assert(ext && X509_add_ext(x, ext, -1));
    X509_EXTENSION_free(ext);
}

/* Test-only certificate issuance. Production verification consumes
 * externally issued certificates. It does not implement a CA. */
static X509 *make_cert(OSSL_LIB_CTX *ctx, EVP_PKEY *key, X509 *issuer,
                       EVP_PKEY *issuerkey, long serial, int ca,
                       int expired, int san) {
    X509 *x = X509_new_ex(ctx, NULL);
    assert(x && X509_set_version(x, 2));
    assert(ASN1_INTEGER_set(X509_get_serialNumber(x), serial));
    assert(X509_gmtime_adj(X509_getm_notBefore(x), -7200));
    assert(X509_gmtime_adj(X509_getm_notAfter(x), expired ? -3600 : 86400));
    assert(X509_set_pubkey(x, key));
    X509_NAME *name = X509_get_subject_name(x);
    const unsigned char *cn = (const unsigned char *)(ca ?
        (issuer ? "Intermediate" : "Root") : "example.test");
    assert(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, cn, -1, -1, 0));
    assert(X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer) : name));
    add_ext(x, issuer ? issuer : x, NID_basic_constraints,
            ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
    add_ext(x, issuer ? issuer : x, NID_key_usage,
            ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
    add_ext(x, issuer ? issuer : x, NID_subject_key_identifier, "hash");
    add_ext(x, issuer ? issuer : x, NID_authority_key_identifier, "keyid:always");
    if (!ca) {
        add_ext(x, issuer, NID_ext_key_usage, "serverAuth");
        if (san) add_ext(x, issuer, NID_subject_alt_name,
                        "DNS:example.test,IP:127.0.0.1");
    }
    assert(X509_sign(x, issuerkey, NULL) > 0);
    return x;
}

static void *import_cert(void *ctx, X509 *x) {
    unsigned char *der = NULL;
    int n = i2d_X509(x, &der);
    assert(n > 0);
    void *cert = phase2_value(idris_openssl_cert_import(ctx, 0, der, n));
    OPENSSL_free(der);
    return cert;
}

static void phase4_certificates(OSSL_LIB_CTX *ctx) {
    EVP_PKEY *rk = EVP_PKEY_Q_keygen(ctx, NULL, "ED25519");
    EVP_PKEY *ik = EVP_PKEY_Q_keygen(ctx, NULL, "ED25519");
    EVP_PKEY *lk = EVP_PKEY_Q_keygen(ctx, NULL, "ED25519");
    assert(rk && ik && lk);
    X509 *root = make_cert(ctx, rk, NULL, rk, 1, 1, 0, 0);
    X509 *inter = make_cert(ctx, ik, root, rk, 2, 1, 0, 0);
    X509 *leaf = make_cert(ctx, lk, inter, ik, 3, 0, 0, 1);
    X509 *expired = make_cert(ctx, lk, inter, ik, 4, 0, 1, 1);
    X509 *cnonly = make_cert(ctx, lk, inter, ik, 5, 0, 0, 0);
    void *r = import_cert(ctx, root), *i = import_cert(ctx, inter);
    void *l = import_cert(ctx, leaf), *e = import_cert(ctx, expired);
    void *cn = import_cert(ctx, cnonly);
    void *store = phase2_value(idris_openssl_trust_new(ctx, 0));
    void *chain = phase2_value(idris_openssl_chain_new(ctx));
    assert(pkey_number(idris_openssl_cert_verify(store, chain, l, 1,
                                                  "example.test")) != 0);
    phase2_ok(idris_openssl_trust_add(store, r));
    idris_openssl_cert_free(r); /* store has its own reference */
    assert(pkey_number(idris_openssl_cert_verify(store, chain, l, 1,
                                                  "example.test")) != 0);
    phase2_ok(idris_openssl_chain_add(chain, i));
    idris_openssl_cert_free(i); /* chain has its own reference */
    assert(pkey_number(idris_openssl_cert_verify(store, chain, l, 1,
                                                  "example.test")) == 0);
    assert(pkey_number(idris_openssl_cert_verify(store, chain, l, 2,
                                                  "127.0.0.1")) == 0);
    assert(pkey_number(idris_openssl_cert_verify(store, chain, l, 0, "")) == 0);
    assert((uint32_t)pkey_number(idris_openssl_cert_verify(store, chain, l, 1,
                      "wrong.test")) == X509_V_ERR_HOSTNAME_MISMATCH);
    assert((uint32_t)pkey_number(idris_openssl_cert_verify(store, chain, l, 2,
                      "127.0.0.2")) == X509_V_ERR_IP_ADDRESS_MISMATCH);
    assert((uint32_t)pkey_number(idris_openssl_cert_verify(store, chain, l, 3,
                      "")) == X509_V_ERR_INVALID_PURPOSE);
    assert((uint32_t)pkey_number(idris_openssl_cert_verify(store, chain, e, 1,
                      "example.test")) == X509_V_ERR_CERT_HAS_EXPIRED);
    assert((uint32_t)pkey_number(idris_openssl_cert_verify(store, chain, cn, 1,
                      "example.test")) == X509_V_ERR_HOSTNAME_MISMATCH);
    phase2_fail(idris_openssl_cert_verify(store, chain, l, 1, "*.test"));
    phase2_fail(idris_openssl_cert_verify(store, chain, l, 2, "bad-ip"));
    unsigned char pem[4096], der[4096], fp[32], exp[32], field[512];
    uint64_t n = pkey_number(idris_openssl_cert_export(l, 1, pem, sizeof pem));
    void *copy = phase2_value(idris_openssl_cert_import(ctx, 1, pem, n));
    pem[n] = 'x';
    phase2_fail(idris_openssl_cert_import(ctx, 1, pem, n+1));
    memcpy(pem+n, pem, n);
    phase2_fail(idris_openssl_cert_import(ctx, 1, pem, n*2));
    n = pkey_number(idris_openssl_cert_export(copy, 0, der, sizeof der));
    der[n] = 0;
    phase2_fail(idris_openssl_cert_import(ctx, 0, der, n+1));
    phase2_ok(idris_openssl_cert_fingerprint(l, fp));
    unsigned int fn = 0;
    assert(X509_digest(leaf, EVP_sha256(), exp, &fn) && fn == 32);
    assert(memcmp(fp, exp, 32) == 0);
    n = pkey_number(idris_openssl_cert_field(l, 0, field, sizeof field));
    assert(n == strlen("CN=example.test") && !memcmp(field, "CN=example.test", n));
    for (int f = 1; f <= 4; ++f)
        assert(pkey_number(idris_openssl_cert_field(l, f, field, sizeof field)));
    n = pkey_number(idris_openssl_cert_public(l, 0, der, sizeof der));
    void *pub = phase2_value(idris_openssl_pkey_import(ctx, 6, der, n));
    idris_openssl_pkey_free(pub);
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(lk);
    assert(p8);
    unsigned char *keyder = NULL;
    int kn = i2d_PKCS8_PRIV_KEY_INFO(p8, &keyder);
    assert(kn > 0);
    void *priv = phase2_value(idris_openssl_private_import_clear(ctx, 6, 0,
                                                               keyder, kn));
    assert(pkey_number(idris_openssl_cert_matches(l, priv)) == 1);
    void *wrong = phase2_value(idris_openssl_pkey_generate(ctx, 6));
    assert(pkey_number(idris_openssl_cert_matches(l, wrong)) == 0);
    idris_openssl_pkey_free(wrong);
    idris_openssl_pkey_free(priv);
    OPENSSL_clear_free(keyder, kn);
    PKCS8_PRIV_KEY_INFO_free(p8);
    OSSL_LIB_CTX *other = OSSL_LIB_CTX_new();
    assert(other);
    void *foreign = import_cert(other, root);
    phase2_fail(idris_openssl_chain_add(chain, foreign));
    phase2_fail(idris_openssl_trust_add(store, foreign));
    idris_openssl_cert_free(foreign);
    OSSL_LIB_CTX_free(other);
    idris_openssl_cert_free(copy);
    idris_openssl_cert_free(cn);
    idris_openssl_cert_free(e);
    idris_openssl_cert_free(l);
    idris_openssl_chain_free(chain);
    idris_openssl_trust_free(store);
    X509_free(cnonly); X509_free(expired); X509_free(leaf);
    X509_free(inter); X509_free(root);
    EVP_PKEY_free(lk); EVP_PKEY_free(ik); EVP_PKEY_free(rk);
}

static void phase4_tests(void) {
    void *ctx = phase2_value(idris_openssl_context_new());
    phase4_encoding(ctx);
    phase4_certificates(ctx);
    idris_openssl_context_free(ctx);
}

/* TLS integration tests: the same bounded BIO transport exposed to Idris. */
#define T_WANT_READ UINT64_MAX
#define T_WANT_WRITE (UINT64_MAX - 1)
#define T_PEER_CLOSED (UINT64_MAX - 2)
#define T_CLOSE_SENT (UINT64_MAX - 3)

static void tls_pump(void *from, void *to) {
    unsigned char buf[137];
    for (;;) {
        uint64_t cap = pkey_number(idris_openssl_tls_feed_capacity(to));
        if (!cap) return;
        if (cap > sizeof buf) cap = sizeof buf;
        uint64_t n = pkey_number(idris_openssl_tls_drain(from, buf, cap));
        if (!n) return;
        assert(pkey_number(idris_openssl_tls_feed_at(to, buf, sizeof buf, 0, n)) == n);
    }
}

/* Return 1 on both endpoints' completion, 0 on fatal rejection.
 * Bound the loop so an accidental transport deadlock fails the test. */
static int tls_handshake_pair(void *client, void *server) {
    int cd = 0, sd = 0;
    for (int i = 0; i < 1000 && (!cd || !sd); ++i) {
        if (!cd) {
            void *r = idris_openssl_tls_handshake(client);
            assert(r);
            if (idris_openssl_result_status(r)) {
                idris_openssl_result_free(r); return 0;
            }
            uint64_t n = pkey_number(r);
            assert(n == 0 || n == T_WANT_READ || n == T_WANT_WRITE);
            cd = n == 0;
        }
        tls_pump(client, server);
        if (!sd) {
            void *r = idris_openssl_tls_handshake(server);
            assert(r);
            if (idris_openssl_result_status(r)) {
                idris_openssl_result_free(r); return 0;
            }
            uint64_t n = pkey_number(r);
            assert(n == 0 || n == T_WANT_READ || n == T_WANT_WRITE);
            sd = n == 0;
        }
        tls_pump(server, client);
    }
    assert(cd && sd);
    return 1;
}

static void *import_test_key(OSSL_LIB_CTX *ctx, EVP_PKEY *key) {
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(key);
    unsigned char *der = NULL;
    assert(p8);
    int n = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);
    assert(n > 0);
    void *p = phase2_value(idris_openssl_private_import_clear(ctx, 6, 0, der, n));
    OPENSSL_clear_free(der, n);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return p;
}

static void tls_test_payload(void *client, void *server) {
    unsigned char msg[16384], out[16384], tiny[3] = {0xa5,0xa5,0xa5};
    memset(msg, 0x42, sizeof msg);
    /* WANT_READ must not change destination. Capacity is fixed on retry. */
    assert(pkey_number(idris_openssl_tls_read(server, tiny, sizeof tiny))
           == T_WANT_READ);
    assert(tiny[0] == 0xa5 && tiny[1] == 0xa5 && tiny[2] == 0xa5);
    phase2_fail(idris_openssl_tls_read(server, out, sizeof out));
    phase2_fail(idris_openssl_tls_write(server, msg, 1));
    assert(pkey_number(idris_openssl_tls_write(client, msg, sizeof tiny)) == 3);
    tls_pump(client, server);
    assert(pkey_number(idris_openssl_tls_read(server, tiny, sizeof tiny)) == 3);
    assert(!memcmp(tiny, msg, sizeof tiny));
    /* Fill the bounded BIO until a native write needs to be retried. */
    unsigned count = 0;
    uint64_t n = 0;
    while (count < 20) {
        n = pkey_number(idris_openssl_tls_write(client, msg, sizeof msg));
        if (n == T_WANT_WRITE || n == T_WANT_READ) break;
        assert(n == sizeof msg);
        ++count;
    }
    assert(count > 0 && count < 20);
    assert(n == T_WANT_WRITE);
    phase2_fail(idris_openssl_tls_write(client, msg, sizeof msg));
    phase2_fail(idris_openssl_tls_shutdown(client));
    /* Change the caller buffer: resume must still transmit original bytes. */
    memset(msg, 0x99, sizeof msg);
    unsigned received = 0;
    int finished = 0;
    for (int steps = 0; steps < 1000 && received < count + 1; ++steps) {
        tls_pump(client, server);
        if (!finished) {
            n = pkey_number(idris_openssl_tls_resume_write(client));
            if (n == sizeof msg) finished = 1;
            else assert(n == T_WANT_WRITE || n == T_WANT_READ);
        }
        n = pkey_number(idris_openssl_tls_read(server, out, sizeof out));
        if (n == T_WANT_READ || n == T_WANT_WRITE) continue;
        assert(n == sizeof out);
        for (size_t j = 0; j < n; ++j) assert(out[j] == 0x42);
        ++received;
    }
    assert(finished && received == count + 1);
    /* Reverse direction application data. */
    assert(pkey_number(idris_openssl_tls_write(server, "reply", 5)) == 5);
    tls_pump(server, client);
    assert(pkey_number(idris_openssl_tls_read(client, out, sizeof out)) == 5);
    assert(!memcmp(out, "reply", 5));
    phase2_fail(idris_openssl_tls_feed_at(client, msg, sizeof msg, sizeof msg, 1));
    OPENSSL_cleanse(out, sizeof out);
    OPENSSL_cleanse(msg, sizeof msg);
}

static void tls_test_shutdown(void *client, void *server) {
    uint64_t n = pkey_number(idris_openssl_tls_shutdown(client));
    assert(n == T_CLOSE_SENT || n == T_WANT_READ);
    tls_pump(client, server);
    unsigned char out[8] = {0xa5};
    assert(pkey_number(idris_openssl_tls_read(server, out, sizeof out))
           == T_PEER_CLOSED);
    assert(out[0] == 0xa5);
    assert(pkey_number(idris_openssl_tls_shutdown(server)) == 0);
    tls_pump(server, client);
    assert(pkey_number(idris_openssl_tls_shutdown(client)) == 0);
    phase2_fail(idris_openssl_tls_write(client, "x", 1));
}

/* Wait on a real completion descriptor, with a finite test deadline. */
static void socket_wait(int fd) {
    struct pollfd p = {fd, POLLIN, 0};
    assert(poll(&p, 1, 5000) == 1);
    assert(p.revents & POLLIN);
}

static int socket_req(void *s, int kind, const void *data, size_t n) {
    return (int)pkey_number(idris_openssl_socket_submit(s, kind, data, n));
}

static void socket_pair(void *cx, void *sx, void **c, void **s) {
    int fds[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    int cap = 4096;
    assert(setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &cap, sizeof cap) == 0);
    assert(setsockopt(fds[1], SOL_SOCKET, SO_SNDBUF, &cap, sizeof cap) == 0);
    *c = phase2_value(idris_openssl_socket_new(cx, 1, "example.test", fds[0]));
    *s = phase2_value(idris_openssl_socket_new(sx, 0, "", fds[1]));
    close(fds[0]);
    close(fds[1]);
    int a = socket_req(*c, 0, NULL, 0), b = socket_req(*s, 0, NULL, 0);
    socket_wait(a); socket_wait(b);
    phase2_ok(idris_openssl_socket_take(*c, 0, NULL, 0));
    phase2_ok(idris_openssl_socket_take(*s, 0, NULL, 0));
}

static void socket_tests(void *cx, void *sx) {
    void *c, *s;
    socket_pair(cx, sx, &c, &s);
    unsigned char info[32];
    assert(pkey_number(idris_openssl_socket_info(c, 2, info, sizeof info)) == 2);
    assert(!memcmp(info, "h2", 2));
    unsigned char cm[16384], sm[16384], co[16384], so[16384];
    memset(cm, 0x42, sizeof cm);
    memset(sm, 0x71, sizeof sm);
    /* Submit reads first on both sides. Both writes must still progress. */
    for (int i = 0; i < 40; ++i) {
        int cr = socket_req(c, 1, NULL, sizeof co);
        int sr = socket_req(s, 1, NULL, sizeof so);
        phase2_fail(idris_openssl_socket_submit(c, 1, NULL, sizeof co));
        int cw = socket_req(c, 2, cm, sizeof cm);
        int sw = socket_req(s, 2, sm, sizeof sm);
        socket_wait(cw); socket_wait(sw);
        assert(pkey_number(idris_openssl_socket_take(c, 2, NULL, 0)) == sizeof cm);
        assert(pkey_number(idris_openssl_socket_take(s, 2, NULL, 0)) == sizeof sm);
        socket_wait(cr); socket_wait(sr);
        assert(pkey_number(idris_openssl_socket_take(c, 1, co, sizeof co)) == sizeof co);
        assert(pkey_number(idris_openssl_socket_take(s, 1, so, sizeof so)) == sizeof so);
        assert(!memcmp(cm, so, sizeof cm) && !memcmp(sm, co, sizeof sm));
    }
    int cs = socket_req(c, 3, NULL, 0), ss = socket_req(s, 3, NULL, 0);
    socket_wait(cs); socket_wait(ss);
    phase2_ok(idris_openssl_socket_take(c, 3, NULL, 0));
    phase2_ok(idris_openssl_socket_take(s, 3, NULL, 0));
    idris_openssl_socket_free(c); idris_openssl_socket_free(s);

    /* An aborted read wakes with failure and never writes output. The
     * other endpoint must reject truncation without a close alert. */
    socket_pair(cx, sx, &c, &s);
    int cr = socket_req(c, 1, NULL, sizeof co);
    int sr = socket_req(s, 1, NULL, sizeof so);
    memset(co, 0xa5, sizeof co);
    memset(so, 0xa5, sizeof so);
    idris_openssl_socket_abort(c);
    socket_wait(cr); socket_wait(sr);
    phase2_fail(idris_openssl_socket_take(c, 1, co, sizeof co));
    phase2_fail(idris_openssl_socket_take(s, 1, so, sizeof so));
    for (size_t i = 0; i < sizeof co; ++i) assert(co[i] == 0xa5 && so[i] == 0xa5);
    idris_openssl_socket_free(c); idris_openssl_socket_free(s);

    /* Verify that the worker captures the original TLS error stack on
     * the worker thread, not the caller's error queue. */
    int fds[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    c = phase2_value(idris_openssl_socket_new(cx, 1, "wrong.test", fds[0]));
    s = phase2_value(idris_openssl_socket_new(sx, 0, "", fds[1]));
    close(fds[0]); close(fds[1]);
    int ch = socket_req(c, 0, NULL, 0);
    int sh = socket_req(s, 0, NULL, 0);
    socket_wait(ch); socket_wait(sh);
    void *err = idris_openssl_socket_take(c, 0, NULL, 0);
    assert(idris_openssl_result_status(err) > 3);
    assert(idris_openssl_result_count(err) > 0);
    idris_openssl_result_free(err);
    phase2_fail(idris_openssl_socket_take(s, 0, NULL, 0));
    idris_openssl_socket_free(c); idris_openssl_socket_free(s);
}

static void phase5_tests(void) {
    OSSL_LIB_CTX *lib = phase2_value(idris_openssl_context_new());
    EVP_PKEY *rk = EVP_PKEY_Q_keygen(lib, NULL, "ED25519");
    EVP_PKEY *ik = EVP_PKEY_Q_keygen(lib, NULL, "ED25519");
    EVP_PKEY *sk = EVP_PKEY_Q_keygen(lib, NULL, "ED25519");
    EVP_PKEY *ck = EVP_PKEY_Q_keygen(lib, NULL, "ED25519");
    assert(rk && ik && sk && ck);
    X509 *root = make_cert(lib, rk, NULL, rk, 1, 1, 0, 0);
    X509 *inter = make_cert(lib, ik, root, rk, 2, 1, 0, 0);
    X509 *server_cert = make_cert(lib, sk, inter, ik, 3, 0, 0, 1);
    X509 *client_cert = make_cert(lib, ck, root, rk, 4, 0, 0, 0);
    X509_EXTENSION *old = X509_delete_ext(client_cert,
        X509_get_ext_by_NID(client_cert, NID_ext_key_usage, -1));
    assert(old);
    X509_EXTENSION_free(old);
    add_ext(client_cert, root, NID_ext_key_usage, "clientAuth");
    assert(X509_sign(client_cert, rk, NULL) > 0);
    void *ca = import_cert(lib, root), *ic = import_cert(lib, inter);
    void *sc = import_cert(lib, server_cert), *cc = import_cert(lib, client_cert);
    void *skey = import_test_key(lib, sk), *ckey = import_test_key(lib, ck);
    void *trust = phase2_value(idris_openssl_trust_new(lib, 0));
    void *empty = phase2_value(idris_openssl_trust_new(lib, 0));
    void *chain = phase2_value(idris_openssl_chain_new(lib));
    void *emptychain = phase2_value(idris_openssl_chain_new(lib));
    phase2_ok(idris_openssl_trust_add(trust, ca));
    phase2_ok(idris_openssl_chain_add(chain, ic));
    unsigned char protocols[] = {2,'h','2',8,'h','t','t','p','/','1','.','1'};
    unsigned char other[] = {3,'f','o','o'};
    unsigned char invalid[] = {0};
    void *cx = phase2_value(idris_openssl_tls_context_new(lib, 0, 0));
    void *sx = phase2_value(idris_openssl_tls_context_new(lib, 1, 0));
    phase2_fail(idris_openssl_tls_connection_new(cx, 1, "example.test"));
    phase2_fail(idris_openssl_tls_connection_new(sx, 0, ""));
    phase2_ok(idris_openssl_tls_trust(cx, trust));
    phase2_fail(idris_openssl_trust_add(trust, ca)); /* frozen */
    phase2_fail(idris_openssl_tls_identity(sx, sc, ckey, chain));
    phase2_ok(idris_openssl_tls_identity(sx, sc, skey, chain));
    phase2_fail(idris_openssl_tls_alpn(cx, invalid, sizeof invalid));
    phase2_ok(idris_openssl_tls_alpn(cx, protocols, sizeof protocols));
    phase2_ok(idris_openssl_tls_alpn(sx, protocols, sizeof protocols));
    socket_tests(cx, sx);
    /* SSL_CTX retains independent references after all input handles close. */
    idris_openssl_cert_free(ic);
    void *c = phase2_value(idris_openssl_tls_connection_new(cx, 1, "example.test"));
    void *s = phase2_value(idris_openssl_tls_connection_new(sx, 0, ""));
    phase2_fail(idris_openssl_tls_alpn(cx, other, sizeof other));
    phase2_fail(idris_openssl_tls_write(c, "x", 1));
    assert(tls_handshake_pair(c, s));
    unsigned char info[4096];
    uint64_t n = pkey_number(idris_openssl_tls_info(c, 0, info, sizeof info));
    assert(n == 7 && memcmp(info, "TLSv1.3", n) == 0);
    n = pkey_number(idris_openssl_tls_info(c, 1, info, sizeof info));
    assert(n > 0);
    n = pkey_number(idris_openssl_tls_info(c, 2, info, sizeof info));
    assert(n == 2 && !memcmp(info, "h2", n));
    assert(pkey_number(idris_openssl_tls_verify_code(c)) == 0);
    n = pkey_number(idris_openssl_tls_peer_cert(c, 0, info, sizeof info));
    void *pc = phase2_value(idris_openssl_cert_import(lib, 0, info, n));
    assert(pkey_number(idris_openssl_cert_matches(pc, skey)) == 1);
    idris_openssl_cert_free(pc);
    tls_test_payload(c, s);
    tls_test_shutdown(c, s);
    idris_openssl_tls_connection_free(c);
    idris_openssl_tls_connection_free(s);
    /* Reuse the immutable context for a new connection and IP checking. */
    c = phase2_value(idris_openssl_tls_connection_new(cx, 2, "127.0.0.1"));
    s = phase2_value(idris_openssl_tls_connection_new(sx, 0, ""));
    assert(tls_handshake_pair(c, s));
    phase2_ok(idris_openssl_tls_input_eof(c));
    phase2_fail(idris_openssl_tls_read(c, info, sizeof info));
    phase2_fail(idris_openssl_tls_write(c, "x", 1));
    idris_openssl_tls_connection_free(c);
    idris_openssl_tls_connection_free(s);
    /* A changed AEAD record must not expose plaintext to the caller. */
    c = phase2_value(idris_openssl_tls_connection_new(cx, 1, "example.test"));
    s = phase2_value(idris_openssl_tls_connection_new(sx, 0, ""));
    assert(tls_handshake_pair(c, s));
    assert(pkey_number(idris_openssl_tls_write(c, "secret", 6)) == 6);
    n = pkey_number(idris_openssl_tls_drain(c, info, sizeof info));
    assert(n > 6);
    info[n-1] ^= 1;
    assert(pkey_number(idris_openssl_tls_feed(s, info, n)) == n);
    memset(info, 0xa5, sizeof info);
    phase2_fail(idris_openssl_tls_read(s, info, sizeof info));
    for (size_t j = 0; j < sizeof info; ++j) assert(info[j] == 0xa5);
    idris_openssl_tls_connection_free(c);
    idris_openssl_tls_connection_free(s);
    c = phase2_value(idris_openssl_tls_connection_new(cx, 1, "wrong.test"));
    s = phase2_value(idris_openssl_tls_connection_new(sx, 0, ""));
    assert(!tls_handshake_pair(c, s));
    assert(pkey_number(idris_openssl_tls_verify_code(c)) == X509_V_ERR_HOSTNAME_MISMATCH);
    idris_openssl_tls_connection_free(c);
    idris_openssl_tls_connection_free(s);
    void *bad = phase2_value(idris_openssl_tls_context_new(lib, 0, 1));
    phase2_ok(idris_openssl_tls_trust(bad, empty));
    c = phase2_value(idris_openssl_tls_connection_new(bad, 1, "example.test"));
    s = phase2_value(idris_openssl_tls_connection_new(sx, 0, ""));
    assert(!tls_handshake_pair(c, s));
    idris_openssl_tls_connection_free(c);
    idris_openssl_tls_connection_free(s);
    idris_openssl_tls_context_free(bad);
    bad = phase2_value(idris_openssl_tls_context_new(lib, 0, 0));
    phase2_ok(idris_openssl_tls_trust(bad, trust));
    phase2_ok(idris_openssl_tls_alpn(bad, other, sizeof other));
    c = phase2_value(idris_openssl_tls_connection_new(bad, 1, "example.test"));
    s = phase2_value(idris_openssl_tls_connection_new(sx, 0, ""));
    assert(!tls_handshake_pair(c, s));
    idris_openssl_tls_connection_free(c);
    idris_openssl_tls_connection_free(s);
    idris_openssl_tls_context_free(bad);
    /* Mutual TLS: a server requiring a certificate rejects a bare client. */
    void *mx = phase2_value(idris_openssl_tls_context_new(lib, 2, 2));
    phase2_ok(idris_openssl_tls_identity(mx, sc, skey, chain));
    phase2_ok(idris_openssl_tls_trust(mx, trust));
    void *bare = phase2_value(idris_openssl_tls_context_new(lib, 0, 2));
    phase2_ok(idris_openssl_tls_trust(bare, trust));
    c = phase2_value(idris_openssl_tls_connection_new(bare, 1, "example.test"));
    s = phase2_value(idris_openssl_tls_connection_new(mx, 0, ""));
    assert(!tls_handshake_pair(c, s));
    idris_openssl_tls_connection_free(c);
    idris_openssl_tls_connection_free(s);
    idris_openssl_tls_context_free(bare);
    void *mc = phase2_value(idris_openssl_tls_context_new(lib, 0, 2));
    phase2_ok(idris_openssl_tls_trust(mc, trust));
    phase2_ok(idris_openssl_tls_identity(mc, cc, ckey, emptychain));
    c = phase2_value(idris_openssl_tls_connection_new(mc, 1, "example.test"));
    s = phase2_value(idris_openssl_tls_connection_new(mx, 0, ""));
    assert(tls_handshake_pair(c, s));
    n = pkey_number(idris_openssl_tls_info(c, 0, info, sizeof info));
    assert(n == 7 && !memcmp(info, "TLSv1.2", n));
    n = pkey_number(idris_openssl_tls_peer_cert(s, 0, info, sizeof info));
    pc = phase2_value(idris_openssl_cert_import(lib, 0, info, n));
    assert(pkey_number(idris_openssl_cert_matches(pc, ckey)) == 1);
    idris_openssl_cert_free(pc);
    idris_openssl_tls_connection_free(c);
    idris_openssl_tls_connection_free(s);
    idris_openssl_tls_context_free(mc);
    idris_openssl_tls_context_free(mx);
    idris_openssl_tls_context_free(cx);
    idris_openssl_tls_context_free(sx);
    idris_openssl_chain_free(emptychain);
    idris_openssl_chain_free(chain);
    idris_openssl_trust_free(empty);
    idris_openssl_trust_free(trust);
    idris_openssl_pkey_free(ckey);
    idris_openssl_pkey_free(skey);
    idris_openssl_cert_free(cc);
    idris_openssl_cert_free(sc);
    idris_openssl_cert_free(ca);
    X509_free(client_cert); X509_free(server_cert); X509_free(inter); X509_free(root);
    EVP_PKEY_free(ck); EVP_PKEY_free(sk); EVP_PKEY_free(ik); EVP_PKEY_free(rk);
    idris_openssl_context_free(lib);
}

int main(void) {
    unsigned char a[32], b[32], zero[32] = {0};
    assert(idris_openssl_init() == 0);
    assert(idris_openssl_abi() == 8);
    phase2_tests();
    phase3_tests();
    phase4_tests();
    phase5_tests();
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
    r = idris_openssl_probe_result("idris-nonexistent-provider");
    assert(idris_openssl_result_status(r) > 2);
    assert(idris_openssl_result_count(r) > 1);
    assert(!idris_openssl_result_incomplete(r));
    assert(idris_openssl_result_code(r, 0) == idris_openssl_result_status(r) - 3);
    assert(idris_openssl_result_code(r, idris_openssl_result_count(r)) == 0);
    assert(idris_openssl_result_file(r, 0));
    assert(idris_openssl_result_function(r, 0));
    assert(idris_openssl_result_data(r, 0));
    assert(idris_openssl_result_line(r, 0) > 0);
    assert(strlen(idris_openssl_result_file(r, 0)) > 0);
    uint64_t first_code = idris_openssl_result_code(r, 0);
    assert(idris_openssl_provider("default") == 0);
    assert(idris_openssl_result_code(r, 0) == first_code);
    assert(strlen(idris_openssl_result_file(r, 0)) > 0);
    assert(ERR_peek_error() == 0);
    idris_openssl_result_free(r);
    /* RAND must fail with an explicit context containing only null. */
    r = idris_openssl_context_new();
    assert(idris_openssl_result_status(r) == 0);
    ctx = idris_openssl_result_value(r);
    idris_openssl_result_free(r);
    r = idris_openssl_provider_load(ctx, "null");
    assert(idris_openssl_result_status(r) == 0);
    p = idris_openssl_result_value(r);
    idris_openssl_result_free(r);
    memset(a, 0xa5, sizeof a);
    r = idris_openssl_random_result(ctx, a, sizeof a, 1, 1);
    assert(idris_openssl_result_status(r) > 3);
    assert(idris_openssl_result_count(r) > 0);
    assert(memcmp(a, zero, sizeof a) == 0);
    idris_openssl_result_free(r);
    r = idris_openssl_unload_result(p);
    assert(idris_openssl_result_status(r) == 0);
    idris_openssl_result_free(r);
    idris_openssl_context_free(ctx);
    r = idris_openssl_secret_new(32, 1);
    assert(idris_openssl_result_status(r) == 1);
    idris_openssl_result_free(r);
    r = idris_openssl_secret_new(32, 0);
    assert(idris_openssl_result_status(r) == 0);
    void *secret = idris_openssl_result_value(r);
    idris_openssl_result_free(r);
    assert(memcmp(secret, zero, 32) == 0);
    assert(idris_openssl_secret_copy(secret, a, 32) == 0);
    r = idris_openssl_random_default_result(secret, 32, 1);
    assert(idris_openssl_result_status(r) == 0);
    idris_openssl_result_free(r);
    assert(idris_openssl_cleanse(secret, 32) == 0);
    assert(memcmp(secret, zero, 32) == 0);
    idris_openssl_secret_free(secret, 32);
    r = idris_openssl_secure_init(65536, 32);
    assert(idris_openssl_result_status(r) == 0 ||
           idris_openssl_result_status(r) == 3);
    assert(CRYPTO_secure_malloc_initialized());
    idris_openssl_result_free(r);
    r = idris_openssl_secret_new(32, 1);
    assert(idris_openssl_result_status(r) == 0);
    secret = idris_openssl_result_value(r);
    idris_openssl_result_free(r);
    assert(CRYPTO_secure_allocated(secret));
    assert(memcmp(secret, zero, 32) == 0);
    memset(secret, 0xa5, 32);
    idris_openssl_secret_free(secret, 32);
    assert(CRYPTO_secure_used() == 0);
    r = idris_openssl_secret_new(32, 1);
    assert(idris_openssl_result_status(r) == 0);
    secret = idris_openssl_result_value(r);
    idris_openssl_result_free(r);
    assert(memcmp(secret, zero, 32) == 0);
    idris_openssl_secret_free(secret, 32);
    r = idris_openssl_secret_new(131072, 1);
    assert(idris_openssl_result_status(r) != 0);
    assert(!idris_openssl_result_value(r));
    idris_openssl_result_free(r);
    assert(CRYPTO_secure_used() == 0);
    assert(CRYPTO_secure_malloc_done() == 1);
    puts("OpenSSL native tests passed");
    return 0;
}
