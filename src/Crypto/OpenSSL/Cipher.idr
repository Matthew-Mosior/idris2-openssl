module Crypto.OpenSSL.Cipher

import Data.C.Array
import Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Error
import System.OpenSSL.Internal.Resource
import System.OpenSSL.Prim
import Crypto.OpenSSL.Secret

%default total

||| AEAD algorithms with type-indexed key lengths. All use a 12-byte
||| nonce and a 16-byte authentication tag.
|||
public export
data AEAD : Nat -> Type where
  AES128GCM : AEAD 16
  AES192GCM : AEAD 24
  AES256GCM : AEAD 32
  ChaCha20Poly1305 : AEAD 32

||| Return the OpenSSL cipher name for the selected AEAD algorithm.
|||
cipherName : AEAD k -> String
cipherName AES128GCM = "AES-128-GCM"
cipherName AES192GCM = "AES-192-GCM"
cipherName AES256GCM = "AES-256-GCM"
cipherName ChaCha20Poly1305 = "CHACHA20-POLY1305"

||| Encrypt with a unique nonce for each key. Input and output are
||| caller-owned and must not overlap the nonce, AAD or tag buffers.
|||
export
encryptAEAD : {k, a, n : Nat} -> LibraryContext World -> AEAD k
           -> SecretBuffer k -> CArray World 12 Bits8
           -> CArray World a Bits8 -> CArrayS World n Bits8
           -> CArray World n Bits8 -> CArray World 16 Bits8
           -> F1 World (Either OpenSSLError ())
encryptAEAD ctx alg key nonce aad plain cipher tag t =
  if a > 2147483647 || n > 2147483647 then Left LengthOverflow # t
  else unsafeWithContextPtr ctx (\p => unsafeWithSecretPtr key (\q =>
    statusResult (prim__aead p 1 (cipherName alg) q (cast k)
      (unsafeUnwrap nonce) (unsafeUnwrap aad) (cast a)
      (unsafeUnwrap plain) (cast n) (unsafeUnwrap cipher)
      (unsafeUnwrap tag)))) t

||| Authenticate before writing plaintext. On failure the destination
||| is unchanged. Never use it as a successful result after Left.
|||
export
decryptAEAD : {k, a, n : Nat} -> LibraryContext World -> AEAD k
           -> SecretBuffer k -> CArray World 12 Bits8
           -> CArray World a Bits8 -> CArray World n Bits8
           -> CArray World 16 Bits8 -> CArrayS World n Bits8
           -> F1 World (Either OpenSSLError ())
decryptAEAD ctx alg key nonce aad cipher tag plain t =
  if a > 2147483647 || n > 2147483647 then Left LengthOverflow # t
  else unsafeWithContextPtr ctx (\p => unsafeWithSecretPtr key (\q =>
    statusResult (prim__aead p 0 (cipherName alg) q (cast k)
      (unsafeUnwrap nonce) (unsafeUnwrap aad) (cast a)
      (unsafeUnwrap cipher) (cast n) (unsafeUnwrap plain)
      (unsafeUnwrap tag)))) t
