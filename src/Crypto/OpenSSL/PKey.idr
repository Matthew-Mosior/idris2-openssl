module Crypto.OpenSSL.PKey

import Crypto.OpenSSL.Secret
import Crypto.OpenSSL.Encoding
import Data.C.Array
import Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Error
import System.OpenSSL.Internal.Resource
import System.OpenSSL.Prim

%default total

||| Supported EVP_PKEY algorithms and parameter sets.
|||
public export
data KeyAlgorithm
  = RSA2048 | RSA3072 | RSA4096
  | P256 | P384 | P521
  | Ed25519 | Ed448 | X25519 | X448
  | MLDSA44 | MLDSA65 | MLDSA87
  | MLKEM512 | MLKEM768 | MLKEM1024

||| Encode the selected key algorithm for the native shim.
|||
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

||| Provider-managed key pair. Clear encoding requires managed storage.
|||
export
data PrivateKey : KeyAlgorithm -> Type where
  MkPrivateKey : LibraryContext World -> Resource World -> PrivateKey alg

||| Independently allocated public-only key.
|||
export
data PublicKey : KeyAlgorithm -> Type where
  MkPublicKey : LibraryContext World -> Resource World -> PublicKey alg

||| Release a native key handle and its EVP_PKEY.
|||
releaseKey : AnyPtr -> F1 World (Either OpenSSLError ())
releaseKey p t =
  let () # t := ffi (prim__pkeyFree p) t in Right () # t

||| Unsafe native borrowing for other bindings. Do not retain the pointer.
|||
export
unsafeWithPrivateKeyPtr : PrivateKey alg
              -> (AnyPtr -> F1 World (Either OpenSSLError a))
              -> F1 World (Either OpenSSLError a)
unsafeWithPrivateKeyPtr (MkPrivateKey ctx r) use =
  unsafeWithContextPtr ctx $ \_ => withLive r use

||| Borrow a public key pointer while its key and library context are live.
|||
withPublicPtr : PublicKey alg
             -> (AnyPtr -> F1 World (Either OpenSSLError a))
             -> F1 World (Either OpenSSLError a)
withPublicPtr (MkPublicKey ctx r) use =
  unsafeWithContextPtr ctx $ \_ => withLive r use

||| Generate a key pair in the given context and free it on return.
|||
export
withPrivateKey : LibraryContext World -> (alg : KeyAlgorithm)
              -> (PrivateKey alg -> F1 World (Either OpenSSLError a))
              -> F1 World (Either OpenSSLError a)
withPrivateKey ctx alg use = unsafeWithContextPtr ctx $ \p =>
  withResource (prim__pkeyGenerate p (keyKind alg)) releaseKey
    (\r => use (MkPrivateKey ctx r))

||| Scope a separate public-only key inside the private key's scope.
|||
export
withPublicKey : PrivateKey alg
             -> (PublicKey alg -> F1 World (Either OpenSSLError a))
             -> F1 World (Either OpenSSLError a)
withPublicKey key@(MkPrivateKey ctx _) use = unsafeWithPrivateKeyPtr key $ \p =>
  withResource (prim__pkeyPublic p) releaseKey
    (\r => use (MkPublicKey ctx r))

||| Decode DER SubjectPublicKeyInfo from the given prefix of an array.
||| Reject trailing data, unexpected algorithms and invalid public keys.
|||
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
|||
export
exportPublicKey : {n : Nat} -> PublicKey alg -> CArray World n Bits8
               -> F1 World (Either OpenSSLError Bits64)
exportPublicKey key out t =
  if n > 4294967295 then Left LengthOverflow # t
  else withPublicPtr key (\p => numberResult
    (prim__pkeyExport p (unsafeUnwrap out) (cast n))) t

||| Signing capability and its fixed digest/padding policy.
|||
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
||| ECDSA signatures are variable-length DER. Use the returned byte count.
|||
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
||| RSA uses PSS with digest-length salt and matching MGF1. ECDSA
||| returns DER signatures. EdDSA and ML-DSA use pure message signing.
|||
export
sign : {m, n : Nat} -> SignatureAlgorithm alg -> PrivateKey alg
    -> PrimCArray World b m Bits8 -> CArray World n Bits8
    -> F1 World (Either OpenSSLError Bits64)
sign _ key msg out t =
  if m > 4294967295 || n > 4294967295 then Left LengthOverflow # t
  else unsafeWithPrivateKeyPtr key (\p => numberResult
    (prim__pkeySign p (unsafeUnwrap msg) (cast m)
      (unsafeUnwrap out) (cast n))) t

||| Verify the specified signature prefix. A verification mismatch is
||| Right False. Native operational errors are returned separately.
|||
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
|||
public export
data Agreement : KeyAlgorithm -> Nat -> Type where
  ECDH256 : Agreement P256 32
  ECDH384 : Agreement P384 48
  ECDH521 : Agreement P521 66
  XDH25519 : Agreement X25519 32
  XDH448 : Agreement X448 56

||| Compute the raw agreement secret with a peer in the same context.
||| Feed the result into an appropriate KDF before using it as a key.
|||
export
deriveSharedSecret : {n : Nat} -> Agreement alg n -> PrivateKey alg
                  -> PublicKey alg -> SecretBuffer n
                  -> F1 World (Either OpenSSLError ())
deriveSharedSecret _ key peer out = unsafeWithPrivateKeyPtr key $ \p =>
  withPublicPtr peer $ \q => unsafeWithSecretPtr out $ \o =>
    statusResult (prim__pkeyDerive p q o (cast n))

||| ML-KEM parameter sets indexed by ciphertext bytes.
|||
public export
data KEM : KeyAlgorithm -> Nat -> Type where
  MLKEM_512 : KEM MLKEM512 768
  MLKEM_768 : KEM MLKEM768 1088
  MLKEM_1024 : KEM MLKEM1024 1568

||| Encapsulate a fresh 32-byte shared secret and its ciphertext.
|||
export
encapsulate : {n : Nat} -> KEM alg n -> PublicKey alg
           -> CArray World n Bits8 -> SecretBuffer 32
           -> F1 World (Either OpenSSLError ())
encapsulate _ key cipher out = withPublicPtr key $ \p =>
  unsafeWithSecretPtr out $ \o => statusResult
    (prim__pkeyKEM p 1 (unsafeUnwrap cipher) (cast n) o)

||| Decapsulate a 32-byte shared secret. ML-KEM implicitly rejects
||| invalid same-length ciphertexts. Success does not authenticate peers.
|||
export
decapsulate : {n : Nat} -> KEM alg n -> PrivateKey alg
           -> CArray World n Bits8 -> SecretBuffer 32
           -> F1 World (Either OpenSSLError ())
decapsulate _ key cipher out = unsafeWithPrivateKeyPtr key $ \p =>
  unsafeWithSecretPtr out $ \o => statusResult
    (prim__pkeyKEM p 0 (unsafeUnwrap cipher) (cast n) o)

||| RSA-OAEP with SHA-256, MGF1 SHA-256 and an empty label.
||| The ciphertext length is fixed by the modulus.
|||
public export
data OAEP : KeyAlgorithm -> Nat -> Type where
  OAEP2048 : OAEP RSA2048 256
  OAEP3072 : OAEP RSA3072 384
  OAEP4096 : OAEP RSA4096 512

||| Encrypt a managed secret of at most modulusBytes - 66 bytes.
|||
export
encryptOAEP : {m, n : Nat} -> OAEP alg n -> PublicKey alg
           -> SecretBuffer m -> CArray World n Bits8
           -> F1 World (Either OpenSSLError ())
encryptOAEP _ key plain cipher = withPublicPtr key $ \p =>
  unsafeWithSecretPtr plain $ \q => statusResult
    (prim__pkeyOAEP p 1 q (cast m) (unsafeUnwrap cipher) (cast n))

||| Decrypt into a managed secret of the expected exact length.
||| Failed decryption leaves the destination unchanged.
|||
export
decryptOAEP : {m, n : Nat} -> OAEP alg n -> PrivateKey alg
           -> CArray World n Bits8 -> SecretBuffer m
           -> F1 World (Either OpenSSLError ())
decryptOAEP _ key cipher plain = unsafeWithPrivateKeyPtr key $ \p =>
  unsafeWithSecretPtr plain $ \q => statusResult
    (prim__pkeyOAEP p 0 q (cast m) (unsafeUnwrap cipher) (cast n))

||| Import SubjectPublicKeyInfo in DER or PEM into an opaque key.
|||
export
withPublicKeyEncoded : {n : Nat} -> LibraryContext World
                    -> (alg : KeyAlgorithm) -> EncodingFormat
                    -> CArray World n Bits8 -> Bits64
                    -> (PublicKey alg -> F1 World (Either OpenSSLError a))
                    -> F1 World (Either OpenSSLError a)
withPublicKeyEncoded ctx alg fmt src len use t =
  if n > 4294967295 then Left LengthOverflow # t
  else if len == 0 || len > cast n then Left InvalidArgument # t
  else unsafeWithContextPtr ctx (\p =>
    withResource
      (prim__publicImportFormat p (keyKind alg) (encodingFlag fmt)
        (unsafeUnwrap src) len) releaseKey
      (\r => use (MkPublicKey ctx r))) t

||| Export a public key, returning the occupied prefix length.
|||
export
exportPublicKeyEncoded : {n : Nat} -> EncodingFormat -> PublicKey alg
                      -> CArray World n Bits8
                      -> F1 World (Either OpenSSLError Bits64)
exportPublicKeyEncoded fmt key out t =
  if n > 4294967295 then Left LengthOverflow # t
  else withPublicPtr key (\p => numberResult
    (prim__publicExportFormat p (encodingFlag fmt)
      (unsafeUnwrap out) (cast n))) t

||| Import a clear PKCS#8 key from an occupied managed secret prefix.
|||
export
withPrivateKeyEncoded : {n : Nat} -> LibraryContext World
                     -> (alg : KeyAlgorithm) -> EncodingFormat
                     -> SecretBuffer n -> Bits64
                     -> (PrivateKey alg -> F1 World (Either OpenSSLError a))
                     -> F1 World (Either OpenSSLError a)
withPrivateKeyEncoded ctx alg fmt src len use t =
  if len == 0 || len > cast n then Left InvalidArgument # t
  else unsafeWithContextPtr ctx (\c =>
    unsafeWithSecretPtr src (\p =>
      withResource
        (prim__privateImportClear c (keyKind alg) (encodingFlag fmt) p len)
        releaseKey (\r => use (MkPrivateKey ctx r)))) t

||| Export clear PKCS#8 directly into managed storage.
||| Only the returned prefix contains the encoded key.
|||
export
exportPrivateKeyEncoded : {n : Nat} -> EncodingFormat -> PrivateKey alg
                       -> SecretBuffer n
                       -> F1 World (Either OpenSSLError Bits64)
exportPrivateKeyEncoded fmt key out = unsafeWithPrivateKeyPtr key $ \p =>
  unsafeWithSecretPtr out $ \q => numberResult
    (prim__privateExportClear p (encodingFlag fmt) q (cast n))

||| Import PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC encrypted PKCS#8.
||| The password is binary and never converted to an Idris String.
|||
export
withEncryptedPrivateKey : {n, k : Nat} -> LibraryContext World
                       -> (alg : KeyAlgorithm) -> EncodingFormat
                       -> CArray World n Bits8 -> Bits64 -> SecretBuffer k
                       -> (PrivateKey alg -> F1 World (Either OpenSSLError a))
                       -> F1 World (Either OpenSSLError a)
withEncryptedPrivateKey ctx alg fmt src len pass use t =
  if n > 4294967295 then Left LengthOverflow # t
  else if len == 0 || len > cast n then Left InvalidArgument # t
  else unsafeWithContextPtr ctx (\c =>
    unsafeWithSecretPtr pass (\p =>
      withResource
        (prim__privateImportEncrypted c (keyKind alg) (encodingFlag fmt)
          (unsafeUnwrap src) len p (cast k))
        releaseKey (\r => use (MkPrivateKey ctx r)))) t

||| Export encrypted PKCS#8 with random salt and caller-selected
||| PBKDF2 iterations in the range 100000 to 10000000.
|||
export
exportEncryptedPrivateKey : {n, k : Nat} -> EncodingFormat
                         -> PrivateKey alg -> SecretBuffer k -> Bits32
                         -> CArray World n Bits8
                         -> F1 World (Either OpenSSLError Bits64)
exportEncryptedPrivateKey fmt key pass iter out t =
  if n > 4294967295 then Left LengthOverflow # t
  else unsafeWithPrivateKeyPtr key (\p =>
    unsafeWithSecretPtr pass (\q => numberResult
      (prim__privateExportEncrypted p (encodingFlag fmt) q (cast k) iter
        (unsafeUnwrap out) (cast n)))) t
