#ifndef OPENSSL_IDRIS_H
#define OPENSSL_IDRIS_H
#include <stdint.h>
/* Status: zero succeeds. 1 is invalid input. 2 is an unreported failure.
 * 3 indicates incomplete secure heap protection. Other failures encode
 * the OpenSSL error code plus 3. */
uint64_t idris_openssl_init(void);
uint32_t idris_openssl_abi(void);
const char *idris_openssl_version(void);
uint64_t idris_openssl_random(void *, uint64_t, int);
uint64_t idris_openssl_cleanse(void *, uint64_t);
int idris_openssl_equal(const void *, const void *, uint64_t);
uint64_t idris_openssl_provider(const char *);
const char *idris_openssl_error_name(uint64_t);
/* Allocation results own only their wrapper, not the returned value. */
void *idris_openssl_context_new(void);
void idris_openssl_context_free(void *);
void *idris_openssl_provider_load(void *, const char *);
uint64_t idris_openssl_provider_unload(void *);
uint64_t idris_openssl_result_status(const void *);
void *idris_openssl_result_value(const void *);
void idris_openssl_result_free(void *);
uint64_t idris_openssl_random_in(void *, void *, uint64_t, int);
uint64_t idris_openssl_result_count(const void *);
uint64_t idris_openssl_result_code(const void *, uint64_t);
const char *idris_openssl_result_file(const void *, uint64_t);
int idris_openssl_result_line(const void *, uint64_t);
const char *idris_openssl_result_function(const void *, uint64_t);
const char *idris_openssl_result_data(const void *, uint64_t);
int idris_openssl_result_flags(const void *, uint64_t);
int idris_openssl_result_incomplete(const void *);
void *idris_openssl_init_result(void);
void *idris_openssl_random_result(void *, void *, uint64_t, int, int);
void *idris_openssl_unload_result(void *);
void *idris_openssl_probe_result(const char *);
void *idris_openssl_secure_init(uint64_t, uint64_t);
void *idris_openssl_secret_new(uint64_t, int);
void idris_openssl_secret_free(void *, uint64_t);
void *idris_openssl_random_default_result(void *, uint64_t, int);
uint64_t idris_openssl_secret_copy(void *, const void *, uint64_t);
/* EVP bindings. */
void *idris_openssl_digest_new(void *, const char *);
void idris_openssl_digest_free(void *);
void *idris_openssl_digest_update(void *, const void *, uint64_t);
void *idris_openssl_digest_final(void *, void *, uint64_t);
void *idris_openssl_mac_new(void *, const char *, const char *,
                            const void *, uint64_t, uint64_t,
                            const void *, uint64_t);
void idris_openssl_mac_free(void *);
void *idris_openssl_mac_update(void *, const void *, uint64_t);
void *idris_openssl_mac_final(void *, void *, uint64_t);
void *idris_openssl_aead(void *, int, const char *, const void *, uint64_t, const void *, const void *, uint64_t, const void *, uint64_t, void *, void *);
void *idris_openssl_kdf(void *, int, const char *, const void *, uint64_t, const void *, uint64_t, const void *, uint64_t, uint64_t, uint32_t, uint32_t, uint64_t, void *, uint64_t);
/* Managed EVP_PKEY and scalar results. */
uint64_t idris_openssl_result_number(const void *);
void *idris_openssl_pkey_generate(void *, int);
void idris_openssl_pkey_free(void *);
void *idris_openssl_pkey_public(void *);
void *idris_openssl_pkey_import(void *, int, const void *, uint64_t);
void *idris_openssl_pkey_export(void *, void *, uint64_t);
void *idris_openssl_pkey_sign(void *, const void *, uint64_t, void *, uint64_t);
void *idris_openssl_pkey_verify(void *, const void *, uint64_t, const void *,
                               uint64_t);
void *idris_openssl_pkey_derive(void *, void *, void *, uint64_t);
void *idris_openssl_pkey_kem(void *, int, void *, uint64_t, void *);
void *idris_openssl_pkey_oaep(void *, int, void *, uint64_t, void *, uint64_t);
/* Phase 4 encoding and X.509. */
void *idris_openssl_pkey_import_format(void *, int, int, const void *, uint64_t);
void *idris_openssl_pkey_export_format(void *, int, void *, uint64_t);
void *idris_openssl_private_import(void *, int, int, const void *, uint64_t,
                                  const void *, uint64_t);
void *idris_openssl_private_export(void *, int, const void *, uint64_t,
                                  uint32_t, void *, uint64_t);
void *idris_openssl_cert_import(void *, int, const void *, uint64_t);
void idris_openssl_cert_free(void *);
void *idris_openssl_cert_export(void *, int, void *, uint64_t);
void *idris_openssl_cert_public(void *, int, void *, uint64_t);
void *idris_openssl_cert_field(void *, int, void *, uint64_t);
void *idris_openssl_cert_fingerprint(void *, void *);
void *idris_openssl_cert_matches(void *, void *);
void *idris_openssl_trust_new(void *, int);
void idris_openssl_trust_free(void *);
void *idris_openssl_trust_add(void *, void *);
void *idris_openssl_chain_new(void *);
void idris_openssl_chain_free(void *);
void *idris_openssl_chain_add(void *, void *);
void *idris_openssl_cert_verify(void *, void *, void *, int, const char *);
const char *idris_openssl_verify_reason(uint32_t);
void *idris_openssl_private_import_clear(void *, int, int, const void *, uint64_t);
void *idris_openssl_private_export_clear(void *, int, void *, uint64_t);
void *idris_openssl_trust_file(void *, const char *);
/* Phase 5 TLS contexts and bounded memory BIO transport. */
void *idris_openssl_tls_context_new(void *, int, int);
void idris_openssl_tls_context_free(void *);
void *idris_openssl_tls_trust(void *, void *);
void *idris_openssl_tls_identity(void *, void *, void *, void *);
void *idris_openssl_tls_alpn(void *, const void *, uint64_t);
void *idris_openssl_tls_connection_new(void *, int, const char *);
void idris_openssl_tls_connection_free(void *);
void *idris_openssl_tls_handshake(void *);
void *idris_openssl_tls_write(void *, const void *, uint64_t);
void *idris_openssl_tls_resume_write(void *);
void *idris_openssl_tls_read(void *, void *, uint64_t);
void *idris_openssl_tls_feed(void *, const void *, uint64_t);
void *idris_openssl_tls_drain(void *, void *, uint64_t);
void *idris_openssl_tls_feed_capacity(void *);
void *idris_openssl_tls_input_eof(void *);
void *idris_openssl_tls_shutdown(void *);
void *idris_openssl_tls_info(void *, int, void *, uint64_t);
void *idris_openssl_tls_peer_cert(void *, int, void *, uint64_t);
void *idris_openssl_tls_verify_code(void *);
void *idris_openssl_tls_feed_at(void *, const void *, uint64_t, uint64_t, uint64_t);
/* Connected stream socket driver. */
void *idris_openssl_socket_new(void *, int, const char *, int);
void *idris_openssl_socket_submit(void *, int, const void *, uint64_t);
void *idris_openssl_socket_take(void *, int, void *, uint64_t);
void *idris_openssl_socket_info(void *, int, void *, uint64_t);
void idris_openssl_socket_retire_read(void *);
void idris_openssl_socket_abort(void *);
void idris_openssl_socket_free(void *);
#endif
