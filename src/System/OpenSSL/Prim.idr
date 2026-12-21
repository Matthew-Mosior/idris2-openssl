module System.OpenSSL.Prim

import System.FFI

%default total

||| Initializes OpenSSL.
export
%foreign "C:idris_openssl_init, openssl-idris"
prim__init : PrimIO Bits64

||| Returns the shim ABI version.
export
%foreign "C:idris_openssl_abi, openssl-idris"
prim__abiVersion : PrimIO Bits32

||| Returns the runtime OpenSSL version.
export
%foreign "C:idris_openssl_version, openssl-idris"
prim__version : PrimIO String

||| Fills a writable buffer with random bytes.
export
%foreign "C:idris_openssl_random, openssl-idris"
prim__random : AnyPtr -> Bits64 -> Int -> PrimIO Bits64

||| Overwrites a writable buffer.
export
%foreign "C:idris_openssl_cleanse, openssl-idris"
prim__cleanse : AnyPtr -> Bits64 -> PrimIO Bits64

||| Compares equal-length buffers in constant time.
export
%foreign "C:idris_openssl_equal, openssl-idris"
prim__equal : AnyPtr -> AnyPtr -> Bits64 -> PrimIO Int

||| Probes a provider in a temporary library context.
export
%foreign "C:idris_openssl_provider, openssl-idris"
prim__provider : String -> PrimIO Bits64

||| Looks up an OpenSSL reason code.
export
%foreign "C:idris_openssl_error_name, openssl-idris"
prim__errorName : Bits64 -> PrimIO String


export
%foreign "C:idris_openssl_context_new, openssl-idris"
prim__contextNew : PrimIO AnyPtr


export
%foreign "C:idris_openssl_context_free, openssl-idris"
prim__contextFree : AnyPtr -> PrimIO ()


export
%foreign "C:idris_openssl_provider_load, openssl-idris"
prim__providerLoad : AnyPtr -> String -> PrimIO AnyPtr


export
%foreign "C:idris_openssl_provider_unload, openssl-idris"
prim__providerUnload : AnyPtr -> PrimIO Bits64


export
%foreign "C:idris_openssl_result_status, openssl-idris"
prim__resultStatus : AnyPtr -> PrimIO Bits64


export
%foreign "C:idris_openssl_result_value, openssl-idris"
prim__resultValue : AnyPtr -> PrimIO AnyPtr


export
%foreign "C:idris_openssl_result_free, openssl-idris"
prim__resultFree : AnyPtr -> PrimIO ()


export
%foreign "C:idris_openssl_random_in, openssl-idris"
prim__randomIn : AnyPtr -> AnyPtr -> Bits64 -> Int -> PrimIO Bits64

export
%foreign "C:idris_openssl_result_count, openssl-idris"
prim__resultCount : AnyPtr -> PrimIO Bits64

export
%foreign "C:idris_openssl_result_code, openssl-idris"
prim__resultCode : AnyPtr -> Bits64 -> PrimIO Bits64

export
%foreign "C:idris_openssl_result_incomplete, openssl-idris"
prim__resultIncomplete : AnyPtr -> PrimIO Int

export
%foreign "C:idris_openssl_init_result, openssl-idris"
prim__initResult : PrimIO AnyPtr

export
%foreign "C:idris_openssl_random_result, openssl-idris"
prim__randomResult : AnyPtr -> AnyPtr -> Bits64 -> Int -> Int -> PrimIO AnyPtr

export
%foreign "C:idris_openssl_unload_result, openssl-idris"
prim__unloadResult : AnyPtr -> PrimIO AnyPtr

export
%foreign "C:idris_openssl_probe_result, openssl-idris"
prim__probeResult : String -> PrimIO AnyPtr

export
%foreign "C:idris_openssl_secure_init, openssl-idris"
prim__secureInit : Bits64 -> Bits64 -> PrimIO AnyPtr

export
%foreign "C:idris_openssl_secret_new, openssl-idris"
prim__secretNew : Bits64 -> Int -> PrimIO AnyPtr

export
%foreign "C:idris_openssl_secret_free, openssl-idris"
prim__secretFree : AnyPtr -> Bits64 -> PrimIO ()

export
%foreign "C:idris_openssl_random_default_result, openssl-idris"
prim__randomDefaultResult : AnyPtr -> Bits64 -> Int -> PrimIO AnyPtr

export
%foreign "C:idris_openssl_secret_copy, openssl-idris"
prim__secretCopy : AnyPtr -> AnyPtr -> Bits64 -> PrimIO Bits64

export
%foreign "C:idris_openssl_result_file, openssl-idris"
prim__resultFile : AnyPtr -> Bits64 -> PrimIO String

export
%foreign "C:idris_openssl_result_line, openssl-idris"
prim__resultLine : AnyPtr -> Bits64 -> PrimIO Int

export
%foreign "C:idris_openssl_result_function, openssl-idris"
prim__resultFunction : AnyPtr -> Bits64 -> PrimIO String

export
%foreign "C:idris_openssl_result_data, openssl-idris"
prim__resultData : AnyPtr -> Bits64 -> PrimIO String

export
%foreign "C:idris_openssl_result_flags, openssl-idris"
prim__resultFlags : AnyPtr -> Bits64 -> PrimIO Int

||| Allocate and initialize a fetched EVP message digest.
export
%foreign "C:idris_openssl_digest_new, openssl-idris"
prim__digestNew : AnyPtr -> String -> PrimIO AnyPtr

||| Release a native digest and its fetched algorithm.
export
%foreign "C:idris_openssl_digest_free, openssl-idris"
prim__digestFree : AnyPtr -> PrimIO ()

||| Feed bytes into a live digest context.
export
%foreign "C:idris_openssl_digest_update, openssl-idris"
prim__digestUpdate : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Finalize a fixed digest or SHAKE output once.
export
%foreign "C:idris_openssl_digest_final, openssl-idris"
prim__digestFinal : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Allocate and initialize an EVP MAC with optional customization.
export
%foreign "C:idris_openssl_mac_new, openssl-idris"
prim__macNew : AnyPtr -> String -> String -> AnyPtr -> Bits64 -> Bits64
           -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Release a native MAC and its fetched algorithm.
export
%foreign "C:idris_openssl_mac_free, openssl-idris"
prim__macFree : AnyPtr -> PrimIO ()

||| Feed bytes into a live MAC context.
export
%foreign "C:idris_openssl_mac_update, openssl-idris"
prim__macUpdate : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Finalize a MAC into an exact-length destination.
export
%foreign "C:idris_openssl_mac_final, openssl-idris"
prim__macFinal : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Encrypt or authenticate and decrypt a complete AEAD message.
export
%foreign "C:idris_openssl_aead, openssl-idris"
prim__aead : AnyPtr -> Int -> String -> AnyPtr -> Bits64 -> AnyPtr
          -> AnyPtr -> Bits64 -> AnyPtr -> Bits64 -> AnyPtr -> AnyPtr
          -> PrimIO AnyPtr

||| Derive key material using a fetched EVP KDF.
export
%foreign "C:idris_openssl_kdf, openssl-idris"
prim__kdf : AnyPtr -> Int -> String -> AnyPtr -> Bits64 -> AnyPtr
         -> Bits64 -> AnyPtr -> Bits64 -> Bits64 -> Bits32 -> Bits32
         -> Bits64 -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Read a successful scalar result (length or verification flag).
export
%foreign "C:idris_openssl_result_number, openssl-idris"
prim__resultNumber : AnyPtr -> PrimIO Bits64

||| Generate a provider-managed key pair.
export
%foreign "C:idris_openssl_pkey_generate, openssl-idris"
prim__pkeyGenerate : AnyPtr -> Int -> PrimIO AnyPtr

||| Free a native key handle and its EVP_PKEY.
export
%foreign "C:idris_openssl_pkey_free, openssl-idris"
prim__pkeyFree : AnyPtr -> PrimIO ()

||| Create a separate public-only key.
export
%foreign "C:idris_openssl_pkey_public, openssl-idris"
prim__pkeyPublic : AnyPtr -> PrimIO AnyPtr

||| Decode a public SubjectPublicKeyInfo into the requested algorithm.
export
%foreign "C:idris_openssl_pkey_import, openssl-idris"
prim__pkeyImport : AnyPtr -> Int -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Encode public SubjectPublicKeyInfo; return bytes written.
export
%foreign "C:idris_openssl_pkey_export, openssl-idris"
prim__pkeyExport : AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Sign a complete message; return bytes written.
export
%foreign "C:idris_openssl_pkey_sign, openssl-idris"
prim__pkeySign : AnyPtr -> AnyPtr -> Bits64 -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Verify a complete message against a signature.
export
%foreign "C:idris_openssl_pkey_verify, openssl-idris"
prim__pkeyVerify : AnyPtr -> AnyPtr -> Bits64 -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Derive a fixed-length ECDH or XDH secret.
export
%foreign "C:idris_openssl_pkey_derive, openssl-idris"
prim__pkeyDerive : AnyPtr -> AnyPtr -> AnyPtr -> Bits64 -> PrimIO AnyPtr

||| Encapsulate or decapsulate an ML-KEM shared secret.
export
%foreign "C:idris_openssl_pkey_kem, openssl-idris"
prim__pkeyKEM : AnyPtr -> Int -> AnyPtr -> Bits64 -> AnyPtr -> PrimIO AnyPtr

||| RSA-OAEP encryption/decryption of a managed secret.
export
%foreign "C:idris_openssl_pkey_oaep, openssl-idris"
prim__pkeyOAEP : AnyPtr -> Int -> AnyPtr -> Bits64 -> AnyPtr -> Bits64
              -> PrimIO AnyPtr
