module Crypto.OpenSSL.PKey

import Crypto.OpenSSL.Secret
import Data.C.Array
import Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Error
import System.OpenSSL.Internal.Resource
import System.OpenSSL.Prim

%default total

||| Supported EVP_PKEY algorithms and parameter sets.
public export
data KeyAlgorithm
  = RSA2048 | RSA3072 | RSA4096
  | P256 | P384 | P521
  | Ed25519 | Ed448 | X25519 | X448
  | MLDSA44 | MLDSA65 | MLDSA87
  | MLKEM512 | MLKEM768 | MLKEM1024

keyKind : KeyAlgorithm -> Int
keyKind RSA2048 = 0
keyKind RSA3072 = 1
keyKind RSA4096 = 2
keyKind P256 = 3
keyKind P384 = 4
keyKind P521 = 5
keyKind Ed25519 = 6
keyKind Ed448 = 7
keyKind X25519 = 8
keyKind X448 = 9
keyKind MLDSA44 = 10
keyKind MLDSA65 = 11
keyKind MLDSA87 = 12
keyKind MLKEM512 = 13
keyKind MLKEM768 = 14
keyKind MLKEM1024 = 15

||| Provider-managed key pair. Private bytes are not exposed.
export
data PrivateKey : KeyAlgorithm -> Type where
  MkPrivateKey : LibraryContext World -> Resource World -> PrivateKey alg

||| Independently allocated public-only key.
export
data PublicKey : KeyAlgorithm -> Type where
  MkPublicKey : LibraryContext World -> Resource World -> PublicKey alg

releaseKey : AnyPtr -> F1 World (Either OpenSSLError ())
releaseKey p t =
  let () # t := ffi (prim__pkeyFree p) t in Right () # t

withPrivatePtr : PrivateKey alg
              -> (AnyPtr -> F1 World (Either OpenSSLError a))
              -> F1 World (Either OpenSSLError a)
withPrivatePtr (MkPrivateKey ctx r) use =
  unsafeWithContextPtr ctx $ \_ => withLive r use

withPublicPtr : PublicKey alg
             -> (AnyPtr -> F1 World (Either OpenSSLError a))
             -> F1 World (Either OpenSSLError a)
withPublicPtr (MkPublicKey ctx r) use =
  unsafeWithContextPtr ctx $ \_ => withLive r use

||| Generate a key pair in the given context and free it on return.
export
withPrivateKey : LibraryContext World -> (alg : KeyAlgorithm)
              -> (PrivateKey alg -> F1 World (Either OpenSSLError a))
              -> F1 World (Either OpenSSLError a)
withPrivateKey ctx alg use = unsafeWithContextPtr ctx $ \p =>
  withResource (prim__pkeyGenerate p (keyKind alg)) releaseKey
    (\r => use (MkPrivateKey ctx r))

||| Scope a separate public-only key inside the private key's scope.
export
withPublicKey : PrivateKey alg
             -> (PublicKey alg -> F1 World (Either OpenSSLError a))
             -> F1 World (Either OpenSSLError a)
withPublicKey key@(MkPrivateKey ctx _) use = withPrivatePtr key $ \p =>
  withResource (prim__pkeyPublic p) releaseKey
    (\r => use (MkPublicKey ctx r))

||| Decode DER SubjectPublicKeyInfo from the given prefix of an array.
||| Reject trailing data, unexpected algorithms and invalid public keys.
export
withImportedPublicKey : {n : Nat} -> LibraryContext World
                     -> (alg : KeyAlgorithm) -> CArray World n Bits8
                     -> Bits64
                     -> (PublicKey alg -> F1 World (Either OpenSSLError a))
                     -> F1 World (Either OpenSSLError a)
withImportedPublicKey ctx alg der len use t =
  if n > 4294967295 then Left LengthOverflow # t
  else if len == 0 || len > cast n then Left InvalidArgument # t
  else unsafeWithContextPtr ctx (\p =>
    withResource (prim__pkeyImport p (keyKind alg) (unsafeUnwrap der) len)
      releaseKey (\r => use (MkPublicKey ctx r))) t

||| Write DER SubjectPublicKeyInfo, returning its actual byte length.
||| The destination is unchanged on failure.
export
exportPublicKey : {n : Nat} -> PublicKey alg -> CArray World n Bits8
               -> F1 World (Either OpenSSLError Bits64)
exportPublicKey key out t =
  if n > 4294967295 then Left LengthOverflow # t
  else withPublicPtr key (\p => numberResult
    (prim__pkeyExport p (unsafeUnwrap out) (cast n))) t

||| Signing capability and its fixed digest/padding policy.
public export
data SignatureAlgorithm : KeyAlgorithm -> Type where
  RSAPSS256 : SignatureAlgorithm RSA2048
  RSAPSS384 : SignatureAlgorithm RSA3072
  RSAPSS512 : SignatureAlgorithm RSA4096
  ECDSA256 : SignatureAlgorithm P256
  ECDSA384 : SignatureAlgorithm P384
  ECDSA512 : SignatureAlgorithm P521
  EdDSA25519 : SignatureAlgorithm Ed25519
  EdDSA448 : SignatureAlgorithm Ed448
  MLDSA_44 : SignatureAlgorithm MLDSA44
  MLDSA_65 : SignatureAlgorithm MLDSA65
  MLDSA_87 : SignatureAlgorithm MLDSA87

||| Sufficient output capacity for each supported signature format.
||| ECDSA signatures are variable-length DER; use the returned byte count.
export
signatureCapacity : SignatureAlgorithm alg -> Nat
signatureCapacity RSAPSS256 = 256
signatureCapacity RSAPSS384 = 384
signatureCapacity RSAPSS512 = 512
signatureCapacity ECDSA256 = 72
signatureCapacity ECDSA384 = 104
signatureCapacity ECDSA512 = 144
signatureCapacity EdDSA25519 = 64
signatureCapacity EdDSA448 = 114
signatureCapacity MLDSA_44 = 2420
signatureCapacity MLDSA_65 = 3309
signatureCapacity MLDSA_87 = 4627

||| Sign the complete message and return its actual signature length.
||| RSA uses PSS with digest-length salt and matching MGF1; ECDSA
||| returns DER signatures. EdDSA and ML-DSA use pure message signing.
export
sign : {m, n : Nat} -> SignatureAlgorithm alg -> PrivateKey alg
    -> PrimCArray World b m Bits8 -> CArray World n Bits8
    -> F1 World (Either OpenSSLError Bits64)
sign _ key msg out t =
  if m > 4294967295 || n > 4294967295 then Left LengthOverflow # t
  else withPrivatePtr key (\p => numberResult
    (prim__pkeySign p (unsafeUnwrap msg) (cast m)
      (unsafeUnwrap out) (cast n))) t

||| Verify the specified signature prefix. A verification mismatch is
||| Right False; native operational errors are returned separately.
export
verify : {m, n : Nat} -> SignatureAlgorithm alg -> PublicKey alg
      -> PrimCArray World b m Bits8 -> CArray World n Bits8 -> Bits64
      -> F1 World (Either OpenSSLError Bool)
verify _ key msg sig len t =
  if m > 4294967295 || n > 4294967295 then Left LengthOverflow # t
  else if len == 0 || len > cast n then Left InvalidArgument # t
  else withPublicPtr key (\p, t =>
    let res # t := numberResult
          (prim__pkeyVerify p (unsafeUnwrap msg) (cast m)
            (unsafeUnwrap sig) len) t
     in map (== 1) res # t) t

||| Compatible key exchange algorithms and exact shared secret lengths.
public export
data Agreement : KeyAlgorithm -> Nat -> Type where
  ECDH256 : Agreement P256 32
  ECDH384 : Agreement P384 48
  ECDH521 : Agreement P521 66
  XDH25519 : Agreement X25519 32
  XDH448 : Agreement X448 56

||| Compute the raw agreement secret with a peer in the same context.
||| Feed the result into an appropriate KDF before using it as a key.
export
deriveSharedSecret : {n : Nat} -> Agreement alg n -> PrivateKey alg
                  -> PublicKey alg -> SecretBuffer n
                  -> F1 World (Either OpenSSLError ())
deriveSharedSecret _ key peer out = withPrivatePtr key $ \p =>
  withPublicPtr peer $ \q => unsafeWithSecretPtr out $ \o =>
    statusResult (prim__pkeyDerive p q o (cast n))

||| ML-KEM parameter sets indexed by ciphertext bytes.
public export
data KEM : KeyAlgorithm -> Nat -> Type where
  MLKEM_512 : KEM MLKEM512 768
  MLKEM_768 : KEM MLKEM768 1088
  MLKEM_1024 : KEM MLKEM1024 1568

||| Encapsulate a fresh 32-byte shared secret and its ciphertext.
export
encapsulate : {n : Nat} -> KEM alg n -> PublicKey alg
           -> CArray World n Bits8 -> SecretBuffer 32
           -> F1 World (Either OpenSSLError ())
encapsulate _ key cipher out = withPublicPtr key $ \p =>
  unsafeWithSecretPtr out $ \o => statusResult
    (prim__pkeyKEM p 1 (unsafeUnwrap cipher) (cast n) o)

||| Decapsulate a 32-byte shared secret. ML-KEM implicitly rejects
||| invalid same-length ciphertexts; success does not authenticate peers.
export
decapsulate : {n : Nat} -> KEM alg n -> PrivateKey alg
           -> CArray World n Bits8 -> SecretBuffer 32
           -> F1 World (Either OpenSSLError ())
decapsulate _ key cipher out = withPrivatePtr key $ \p =>
  unsafeWithSecretPtr out $ \o => statusResult
    (prim__pkeyKEM p 0 (unsafeUnwrap cipher) (cast n) o)

||| RSA-OAEP with SHA-256, MGF1 SHA-256 and an empty label.
||| The ciphertext length is fixed by the modulus.
public export
data OAEP : KeyAlgorithm -> Nat -> Type where
  OAEP2048 : OAEP RSA2048 256
  OAEP3072 : OAEP RSA3072 384
  OAEP4096 : OAEP RSA4096 512

||| Encrypt a managed secret of at most modulusBytes - 66 bytes.
export
encryptOAEP : {m, n : Nat} -> OAEP alg n -> PublicKey alg
           -> SecretBuffer m -> CArray World n Bits8
           -> F1 World (Either OpenSSLError ())
encryptOAEP _ key plain cipher = withPublicPtr key $ \p =>
  unsafeWithSecretPtr plain $ \q => statusResult
    (prim__pkeyOAEP p 1 q (cast m) (unsafeUnwrap cipher) (cast n))

||| Decrypt into a managed secret of the expected exact length.
||| Failed decryption leaves the destination unchanged.
export
decryptOAEP : {m, n : Nat} -> OAEP alg n -> PrivateKey alg
           -> CArray World n Bits8 -> SecretBuffer m
           -> F1 World (Either OpenSSLError ())
decryptOAEP _ key cipher plain = withPrivatePtr key $ \p =>
  unsafeWithSecretPtr plain $ \q => statusResult
    (prim__pkeyOAEP p 0 q (cast m) (unsafeUnwrap cipher) (cast n))
