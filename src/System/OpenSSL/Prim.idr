module System.OpenSSL.Prim

import System.FFI

%default total

||| Initializes OpenSSL.
|||
export
%foreign "C:idris_openssl_init, openssl-idris"
prim__init : PrimIO Bits64

||| Returns the shim ABI version.
|||
export
%foreign "C:idris_openssl_abi, openssl-idris"
prim__abiVersion : PrimIO Bits32

||| Returns the runtime OpenSSL version.
|||
export
%foreign "C:idris_openssl_version, openssl-idris"
prim__version : PrimIO String

||| Fills a writable buffer with random bytes.
|||
export
%foreign "C:idris_openssl_random, openssl-idris"
prim__random : AnyPtr -> Bits64 -> Int -> PrimIO Bits64

||| Overwrites a writable buffer.
|||
export
%foreign "C:idris_openssl_cleanse, openssl-idris"
prim__cleanse : AnyPtr -> Bits64 -> PrimIO Bits64

||| Compares equal-length buffers in constant time.
|||
export
%foreign "C:idris_openssl_equal, openssl-idris"
prim__equal : AnyPtr -> AnyPtr -> Bits64 -> PrimIO Int

||| Probes a provider in a temporary library context.
|||
export
%foreign "C:idris_openssl_provider, openssl-idris"
prim__provider : String -> PrimIO Bits64

||| Looks up an OpenSSL reason code.
|||
export
%foreign "C:idris_openssl_error_name, openssl-idris"
prim__errorName : Bits64 -> PrimIO String

||| Allocate an isolated OpenSSL library context and return its result wrapper.
|||
export
%foreign "C:idris_openssl_context_new, openssl-idris"
prim__contextNew : PrimIO AnyPtr

||| Release a native OpenSSL library context.
|||
export
%foreign "C:idris_openssl_context_free, openssl-idris"
prim__contextFree : AnyPtr -> PrimIO ()

||| Load a named provider into the given library context.
|||
export
%foreign "C:idris_openssl_provider_load, openssl-idris"
prim__providerLoad : AnyPtr -> String -> PrimIO AnyPtr

||| Unload a native provider and return the legacy scalar status.
|||
export
%foreign "C:idris_openssl_provider_unload, openssl-idris"
prim__providerUnload : AnyPtr -> PrimIO Bits64

||| Read the status stored in a native result wrapper.
|||
export
%foreign "C:idris_openssl_result_status, openssl-idris"
prim__resultStatus : AnyPtr -> PrimIO Bits64

||| Read the native resource pointer stored in a result wrapper.
|||
export
%foreign "C:idris_openssl_result_value, openssl-idris"
prim__resultValue : AnyPtr -> PrimIO AnyPtr

||| Release a result wrapper and its captured error metadata.
|||
export
%foreign "C:idris_openssl_result_free, openssl-idris"
prim__resultFree : AnyPtr -> PrimIO ()

||| Fill a buffer using the selected generator in a library context.
|||
export
%foreign "C:idris_openssl_random_in, openssl-idris"
prim__randomIn : AnyPtr -> AnyPtr -> Bits64 -> Int -> PrimIO Bits64

||| Return the number of captured native error frames.
|||
export
%foreign "C:idris_openssl_result_count, openssl-idris"
prim__resultCount : AnyPtr -> PrimIO Bits64

||| Read the error code at the specified frame index.
|||
export
%foreign "C:idris_openssl_result_code, openssl-idris"
prim__resultCode : AnyPtr -> Bits64 -> PrimIO Bits64

||| Indicate whether the captured error stack is incomplete.
|||
export
%foreign "C:idris_openssl_result_incomplete, openssl-idris"
prim__resultIncomplete : AnyPtr -> PrimIO Int

||| Initialize OpenSSL and return a result with captured error information.
|||
export
%foreign "C:idris_openssl_init_result, openssl-idris"
prim__initResult : PrimIO AnyPtr

||| Fill a buffer using the specified context and capture the native status.
|||
export
%foreign "C:idris_openssl_random_result, openssl-idris"
prim__randomResult : AnyPtr -> AnyPtr -> Bits64 -> Int -> Int -> PrimIO AnyPtr

||| Unload a provider and capture the native cleanup status.
|||
export
%foreign "C:idris_openssl_unload_result, openssl-idris"
prim__unloadResult : AnyPtr -> PrimIO AnyPtr

||| Probe a provider in an isolated context and capture the native status.
|||
export
%foreign "C:idris_openssl_probe_result, openssl-idris"
prim__probeResult : String -> PrimIO AnyPtr

||| Initialize the process-global secure heap and capture the result.
|||
export
%foreign "C:idris_openssl_secure_init, openssl-idris"
prim__secureInit : Bits64 -> Bits64 -> PrimIO AnyPtr

||| Allocate a zeroed native secret buffer using the requested storage policy.
|||
export
%foreign "C:idris_openssl_secret_new, openssl-idris"
prim__secretNew : Bits64 -> Int -> PrimIO AnyPtr

||| Scrub and release a native secret buffer of the specified length.
|||
export
%foreign "C:idris_openssl_secret_free, openssl-idris"
prim__secretFree : AnyPtr -> Bits64 -> PrimIO ()

||| Fill a buffer from the selected default-context random generator.
|||
export
%foreign "C:idris_openssl_random_default_result, openssl-idris"
prim__randomDefaultResult : AnyPtr -> Bits64 -> Int -> PrimIO AnyPtr

||| Copy bytes between native buffers and return the legacy scalar status.
|||
export
%foreign "C:idris_openssl_secret_copy, openssl-idris"
prim__secretCopy : AnyPtr -> AnyPtr -> Bits64 -> PrimIO Bits64

||| Read the native source file at the specified error frame index.
|||
export
%foreign "C:idris_openssl_result_file, openssl-idris"
prim__resultFile : AnyPtr -> Bits64 -> PrimIO String

||| Read the native source line at the specified error frame index.
|||
export
%foreign "C:idris_openssl_result_line, openssl-idris"
prim__resultLine : AnyPtr -> Bits64 -> PrimIO Int

||| Read the native function at the specified error frame index.
|||
export
%foreign "C:idris_openssl_result_function, openssl-idris"
prim__resultFunction : AnyPtr -> Bits64 -> PrimIO String

||| Read additional error data at the specified frame index.
|||
export
%foreign "C:idris_openssl_result_data, openssl-idris"
prim__resultData : AnyPtr -> Bits64 -> PrimIO String

||| Read the native error data flags at the specified frame index.
|||
export
%foreign "C:idris_openssl_result_flags, openssl-idris"
prim__resultFlags : AnyPtr -> Bits64 -> PrimIO Int

||| Allocate and initialize a fetched EVP message digest.
|||
export
%foreign "C:idris_openssl_digest_new, openssl-idris"
prim__digestNew : AnyPtr -> String -> PrimIO AnyPtr

||| Release a native digest and its fetched algorithm.
|||
export
%foreign "C:idris_openssl_digest_free, openssl-idris"
prim__digestFree : AnyPtr -> PrimIO ()

||| Feed bytes into a live digest context.
|||
export
%foreign "C:idris_openssl_digest_update, openssl-idris"
prim__digestUpdate : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Finalize a fixed digest or SHAKE output once.
|||
export
%foreign "C:idris_openssl_digest_final, openssl-idris"
prim__digestFinal : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Allocate and initialize an EVP MAC with optional customization.
|||
export
%foreign "C:idris_openssl_mac_new, openssl-idris"
prim__macNew : AnyPtr -> String -> String -> AnyPtr -> Bits64 -> Bits64
           -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Release a native MAC and its fetched algorithm.
|||
export
%foreign "C:idris_openssl_mac_free, openssl-idris"
prim__macFree : AnyPtr -> PrimIO ()

||| Feed bytes into a live MAC context.
|||
export
%foreign "C:idris_openssl_mac_update, openssl-idris"
prim__macUpdate : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Finalize a MAC into an exact-length destination.
|||
export
%foreign "C:idris_openssl_mac_final, openssl-idris"
prim__macFinal : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Encrypt or authenticate and decrypt a complete AEAD message.
|||
export
%foreign "C:idris_openssl_aead, openssl-idris"
prim__aead : AnyPtr -> Int -> String -> AnyPtr -> Bits64 -> AnyPtr
          -> AnyPtr -> Bits64 -> AnyPtr -> Bits64 -> AnyPtr -> AnyPtr
          -> PrimIO AnyPtr

||| Derive key material using a fetched EVP KDF.
|||
export
%foreign "C:idris_openssl_kdf, openssl-idris"
prim__kdf : AnyPtr -> Int -> String -> AnyPtr -> Bits64 -> AnyPtr
         -> Bits64 -> AnyPtr -> Bits64 -> Bits64 -> Bits32 -> Bits32
         -> Bits64 -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Read a successful scalar result (length or verification flag).
|||
export
%foreign "C:idris_openssl_result_number, openssl-idris"
prim__resultNumber : AnyPtr -> PrimIO Bits64

||| Generate a provider-managed key pair.
|||
export
%foreign "C:idris_openssl_pkey_generate, openssl-idris"
prim__pkeyGenerate : AnyPtr -> Int -> PrimIO AnyPtr

||| Free a native key handle and its EVP_PKEY.
|||
export
%foreign "C:idris_openssl_pkey_free, openssl-idris"
prim__pkeyFree : AnyPtr -> PrimIO ()

||| Create a separate public-only key.
|||
export
%foreign "C:idris_openssl_pkey_public, openssl-idris"
prim__pkeyPublic : AnyPtr -> PrimIO AnyPtr

||| Decode a public SubjectPublicKeyInfo into the requested algorithm.
|||
export
%foreign "C:idris_openssl_pkey_import, openssl-idris"
prim__pkeyImport : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Encode public SubjectPublicKeyInfo and return the bytes written.
|||
export
%foreign "C:idris_openssl_pkey_export, openssl-idris"
prim__pkeyExport : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Sign a complete message and return the bytes written.
|||
export
%foreign "C:idris_openssl_pkey_sign, openssl-idris"
prim__pkeySign : AnyPtr -> AnyPtr -> Bits64 -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Verify a complete message against a signature.
|||
export
%foreign "C:idris_openssl_pkey_verify, openssl-idris"
prim__pkeyVerify : AnyPtr -> AnyPtr -> Bits64 -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Derive a fixed-length ECDH or XDH secret.
|||
export
%foreign "C:idris_openssl_pkey_derive, openssl-idris"
prim__pkeyDerive : AnyPtr -> AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Encapsulate or decapsulate an ML-KEM shared secret.
|||
export
%foreign "C:idris_openssl_pkey_kem, openssl-idris"
prim__pkeyKEM : AnyPtr -> Int -> AnyPtr -> Bits64 -> AnyPtr -> PrimIO AnyPtr

||| RSA-OAEP encryption/decryption of a managed secret.
|||
export
%foreign "C:idris_openssl_pkey_oaep, openssl-idris"
prim__pkeyOAEP : AnyPtr -> Int -> AnyPtr -> Bits64 -> AnyPtr -> Bits64
              -> PrimIO AnyPtr

||| Decode a public key in DER or PEM.
|||
export
%foreign "C:idris_openssl_pkey_import_format, openssl-idris"
prim__publicImportFormat : AnyPtr -> Int -> Int -> AnyPtr -> Bits64
                        -> PrimIO AnyPtr

||| Encode a public key in DER or PEM.
|||
export
%foreign "C:idris_openssl_pkey_export_format, openssl-idris"
prim__publicExportFormat : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Import a clear PKCS#8 private key from managed secret storage.
|||
export
%foreign "C:idris_openssl_private_import_clear, openssl-idris"
prim__privateImportClear : AnyPtr -> Int -> Int -> AnyPtr -> Bits64
                        -> PrimIO AnyPtr

||| Export a clear PKCS#8 private key into managed secret storage.
|||
export
%foreign "C:idris_openssl_private_export_clear, openssl-idris"
prim__privateExportClear : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Import password-encrypted PKCS#8 without interactive prompting.
|||
export
%foreign "C:idris_openssl_private_import, openssl-idris"
prim__privateImportEncrypted : AnyPtr -> Int -> Int -> AnyPtr -> Bits64
                            -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Export password-encrypted PKCS#8 using bounded PBKDF2 iterations.
|||
export
%foreign "C:idris_openssl_private_export, openssl-idris"
prim__privateExportEncrypted : AnyPtr -> Int -> AnyPtr -> Bits64 -> Bits32
                            -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Parse a single DER or PEM certificate.
|||
export
%foreign "C:idris_openssl_cert_import, openssl-idris"
prim__certImport : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Release a native certificate.
|||
export
%foreign "C:idris_openssl_cert_free, openssl-idris"
prim__certFree : AnyPtr -> PrimIO ()

||| Encode a certificate.
|||
export
%foreign "C:idris_openssl_cert_export, openssl-idris"
prim__certExport : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Encode a certificate's public key.
|||
export
%foreign "C:idris_openssl_cert_public, openssl-idris"
prim__certPublic : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Read a textual certificate field into an array.
|||
export
%foreign "C:idris_openssl_cert_field, openssl-idris"
prim__certField : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Compute a SHA-256 certificate fingerprint.
|||
export
%foreign "C:idris_openssl_cert_fingerprint, openssl-idris"
prim__certFingerprint : AnyPtr -> AnyPtr -> PrimIO AnyPtr

||| Compare a certificate's public key with a private key.
|||
export
%foreign "C:idris_openssl_cert_matches, openssl-idris"
prim__certMatches : AnyPtr -> AnyPtr -> PrimIO AnyPtr

||| Allocate an empty or default-path trust store.
|||
export
%foreign "C:idris_openssl_trust_new, openssl-idris"
prim__trustNew : AnyPtr -> Int -> PrimIO AnyPtr

||| Release a trust store and its certificate references.
|||
export
%foreign "C:idris_openssl_trust_free, openssl-idris"
prim__trustFree : AnyPtr -> PrimIO ()

||| Add an explicitly trusted certificate.
|||
export
%foreign "C:idris_openssl_trust_add, openssl-idris"
prim__trustAdd : AnyPtr -> AnyPtr -> PrimIO AnyPtr

||| Allocate an untrusted intermediate certificate chain.
|||
export
%foreign "C:idris_openssl_chain_new, openssl-idris"
prim__chainNew : AnyPtr -> PrimIO AnyPtr

||| Release the chain and its certificate references.
|||
export
%foreign "C:idris_openssl_chain_free, openssl-idris"
prim__chainFree : AnyPtr -> PrimIO ()

||| Add an intermediate without granting trust.
|||
export
%foreign "C:idris_openssl_chain_add, openssl-idris"
prim__chainAdd : AnyPtr -> AnyPtr -> PrimIO AnyPtr

||| Verify a path, purpose and optional reference identity.
|||
export
%foreign "C:idris_openssl_cert_verify, openssl-idris"
prim__certVerify : AnyPtr -> AnyPtr -> AnyPtr -> Int -> String -> PrimIO AnyPtr

||| Resolve an X.509 verification rejection code.
|||
export
%foreign "C:idris_openssl_verify_reason, openssl-idris"
prim__verifyReason : Bits32 -> PrimIO String

||| Load explicitly configured trusted certificates from a CA file.
|||
export
%foreign "C:idris_openssl_trust_file, openssl-idris"
prim__trustFile : AnyPtr -> String -> PrimIO AnyPtr

||| Allocate a TLS context with the given role and version policy.
|||
export
%foreign "C:idris_openssl_tls_context_new, openssl-idris"
prim__tlsContextNew : AnyPtr -> Int -> Int -> PrimIO AnyPtr

||| Release the native TLS context and its configuration.
|||
export
%foreign "C:idris_openssl_tls_context_free, openssl-idris"
prim__tlsContextFree : AnyPtr -> PrimIO ()

||| Retain the trust store and freeze its configuration.
|||
export
%foreign "C:idris_openssl_tls_trust, openssl-idris"
prim__tlsTrust : AnyPtr -> AnyPtr -> PrimIO AnyPtr

||| Retain the certificate, matching private key and intermediate chain.
|||
export
%foreign "C:idris_openssl_tls_identity, openssl-idris"
prim__tlsIdentity : AnyPtr -> AnyPtr -> AnyPtr -> AnyPtr -> PrimIO AnyPtr

||| Configure a length-prefixed vector of ALPN protocol identifiers.
|||
export
%foreign "C:idris_openssl_tls_alpn, openssl-idris"
prim__tlsALPN : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Allocate a TLS connection and its bounded transport BIO pair.
|||
export
%foreign "C:idris_openssl_tls_connection_new, openssl-idris"
prim__tlsConnectionNew : AnyPtr -> Int -> String -> PrimIO AnyPtr

||| Release the TLS connection, its BIO pair and its plaintext staging buffer.
|||
export
%foreign "C:idris_openssl_tls_connection_free, openssl-idris"
prim__tlsConnectionFree : AnyPtr -> PrimIO ()

||| Drive a single handshake step.
|||
export
%foreign "C:idris_openssl_tls_handshake, openssl-idris"
prim__tlsHandshake : AnyPtr -> PrimIO AnyPtr

||| Stage and write one plaintext chunk.
|||
export
%foreign "C:idris_openssl_tls_write, openssl-idris"
prim__tlsWrite : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Retry a pending write with the original owned staging buffer.
|||
export
%foreign "C:idris_openssl_tls_resume_write, openssl-idris"
prim__tlsResumeWrite : AnyPtr -> PrimIO AnyPtr

||| Read a plaintext chunk into native staging and copy on success.
|||
export
%foreign "C:idris_openssl_tls_read, openssl-idris"
prim__tlsRead : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Feed an occupied ciphertext slice, returning bytes consumed.
|||
export
%foreign "C:idris_openssl_tls_feed_at, openssl-idris"
prim__tlsFeedAt : AnyPtr -> AnyPtr -> Bits64 -> Bits64 -> Bits64
               -> PrimIO AnyPtr

||| Drain a ciphertext prefix, returning bytes written.
|||
export
%foreign "C:idris_openssl_tls_drain, openssl-idris"
prim__tlsDrain : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Current available ciphertext input capacity.
|||
export
%foreign "C:idris_openssl_tls_feed_capacity, openssl-idris"
prim__tlsFeedCapacity : AnyPtr -> PrimIO AnyPtr

||| Mark the underlying transport's read side EOF.
|||
export
%foreign "C:idris_openssl_tls_input_eof, openssl-idris"
prim__tlsInputEOF : AnyPtr -> PrimIO AnyPtr

||| Drive the close_notify exchange.
|||
export
%foreign "C:idris_openssl_tls_shutdown, openssl-idris"
prim__tlsShutdown : AnyPtr -> PrimIO AnyPtr

||| Obtain version, cipher name or negotiated ALPN.
|||
export
%foreign "C:idris_openssl_tls_info, openssl-idris"
prim__tlsInfo : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Export the negotiated peer's leaf certificate.
|||
export
%foreign "C:idris_openssl_tls_peer_cert, openssl-idris"
prim__tlsPeerCert : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Return the native verification result after handshake success/failure.
|||
export
%foreign "C:idris_openssl_tls_verify_code, openssl-idris"
prim__tlsVerifyCode : AnyPtr -> PrimIO AnyPtr

||| Allocate a connected stream socket driver and its TLS connection.
|||
export
%foreign "C:idris_openssl_socket_new, openssl-idris"
prim__socketNew : AnyPtr -> Int -> String -> Int -> PrimIO AnyPtr

||| Submit one owned request and return its completion descriptor.
|||
export
%foreign "C:idris_openssl_socket_submit, openssl-idris"
prim__socketSubmit : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Consume a completed request and copy plaintext only on success.
|||
export
%foreign "C:idris_openssl_socket_take, openssl-idris"
prim__socketTake : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Read negotiated TLS information under the driver lock.
|||
export
%foreign "C:idris_openssl_socket_info, openssl-idris"
prim__socketInfo : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Retire an application read before terminal TLS shutdown.
|||
export
%foreign "C:idris_openssl_socket_retire_read, openssl-idris"
prim__socketRetireRead : AnyPtr -> PrimIO ()

||| Request termination of the socket driver.
|||
export
%foreign "C:idris_openssl_socket_abort, openssl-idris"
prim__socketAbort : AnyPtr -> PrimIO ()

||| Stop and join the driver before releasing all owned resources.
|||
export
%foreign "C:idris_openssl_socket_free, openssl-idris"
prim__socketFree : AnyPtr -> PrimIO ()
