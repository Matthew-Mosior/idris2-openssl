module Crypto.OpenSSL.KDF

import Data.C.Array
import Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Error
import System.OpenSSL.Internal.Resource
import System.OpenSSL.Prim
import Crypto.OpenSSL.Secret

%default total

||| Digest choices for HKDF and PBKDF2.
|||
public export
data KDFDigest = KDF_SHA256 | KDF_SHA384 | KDF_SHA512

||| Return the OpenSSL digest name used by key derivation.
|||
kdfDigestName : KDFDigest -> String
kdfDigestName KDF_SHA256 = "SHA256"
kdfDigestName KDF_SHA384 = "SHA384"
kdfDigestName KDF_SHA512 = "SHA512"

||| Explicit resource costs. Do not accept untrusted costs without caps.
|||
public export
data KDFAlgorithm
  = HKDF KDFDigest
  | PBKDF2 KDFDigest Bits32
  | Scrypt Bits64 Bits32 Bits32 Bits64
  | Argon2id Bits32 Bits32 Bits32

||| Translate a KDF choice and its resource costs into native parameters.
|||
kdfParams : KDFAlgorithm -> (Int, String, Bits64, Bits32, Bits32, Bits64)
kdfParams (HKDF d) = (0, kdfDigestName d, 0, 0, 0, 0)
kdfParams (PBKDF2 d i) = (1, kdfDigestName d, cast i, 0, 0, 0)
kdfParams (Scrypt cost block parallel memory) = (2, "", cost, block, parallel, memory)
kdfParams (Argon2id iterations memory lanes) = (3, "", cast iterations, memory, lanes, 0)

||| Derive into a live secret using a raw pointer to the context info.
|||
derivePtr : {k, s, n : Nat} -> LibraryContext World -> KDFAlgorithm
         -> SecretBuffer k -> CArray World s Bits8 -> AnyPtr -> Nat
         -> SecretBuffer n -> F1 World (Either OpenSSLError ())
derivePtr ctx alg key salt info i out t =
  if s > 4294967295 || i > 4294967295 then Left LengthOverflow # t
  else let (kind, d, cost, block, parallel, memory) = kdfParams alg in
    unsafeWithContextPtr ctx (\p => unsafeWithSecretPtr key (\q =>
      unsafeWithSecretPtr out (\o => statusResult
        (prim__kdf p kind d q (cast k) (unsafeUnwrap salt) (cast s)
          info (cast i) cost block parallel memory o (cast n))))) t

||| Derive into a managed secret. HKDF uses extract-and-expand.
||| Info must be empty for other algorithms. PBKDF2 enables OpenSSL's
||| lower-bound checks. Scrypt parameters: N, r, p, max memory in bytes.
||| Argon2id parameters: iterations, memory in KiB, lanes (one thread).
|||
export
deriveKey : {k, s, i, n : Nat} -> LibraryContext World -> KDFAlgorithm
         -> SecretBuffer k -> CArray World s Bits8 -> CArray World i Bits8
         -> SecretBuffer n -> F1 World (Either OpenSSLError ())
deriveKey ctx alg key salt info out =
  derivePtr ctx alg key salt (unsafeUnwrap info) i out

||| Extract and expand using a caller-supplied salt and context info.
|||
export
hkdf : {k, s, i, n : Nat} -> LibraryContext World -> KDFDigest
    -> SecretBuffer k -> CArray World s Bits8 -> CArray World i Bits8
    -> SecretBuffer n -> F1 World (Either OpenSSLError ())
hkdf ctx d = deriveKey ctx (HKDF d)

||| Password-based derivation. Iterations must be chosen by the caller.
|||
export
pbkdf2 : {k, s, n : Nat} -> LibraryContext World -> KDFDigest -> Bits32
      -> SecretBuffer k -> CArray World s Bits8 -> SecretBuffer n
      -> F1 World (Either OpenSSLError ())
pbkdf2 ctx d iterations key salt =
  derivePtr ctx (PBKDF2 d iterations) key salt (unsafeUnwrap salt) 0

||| Scrypt with explicit N, r, p and maximum memory in bytes.
|||
export
scrypt : {k, s, n : Nat} -> LibraryContext World
      -> Bits64 -> Bits32 -> Bits32 -> Bits64
      -> SecretBuffer k -> CArray World s Bits8 -> SecretBuffer n
      -> F1 World (Either OpenSSLError ())
scrypt ctx cost block parallel memory key salt =
  derivePtr ctx (Scrypt cost block parallel memory) key salt
    (unsafeUnwrap salt) 0

||| Argon2id with iterations, memory in KiB and lanes. Uses one thread.
|||
export
argon2id : {k, s, n : Nat} -> LibraryContext World -> Bits32 -> Bits32 -> Bits32
        -> SecretBuffer k -> CArray World s Bits8 -> SecretBuffer n
        -> F1 World (Either OpenSSLError ())
argon2id ctx iterations memory lanes key salt =
  derivePtr ctx (Argon2id iterations memory lanes) key salt
    (unsafeUnwrap salt) 0
