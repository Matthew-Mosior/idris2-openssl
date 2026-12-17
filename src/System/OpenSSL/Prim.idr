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
