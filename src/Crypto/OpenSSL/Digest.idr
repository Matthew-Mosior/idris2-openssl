module Crypto.OpenSSL.Digest

import Crypto.OpenSSL.Secret
import Data.C.Array
import Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Error
import System.OpenSSL.Internal.Resource
import System.OpenSSL.Prim

%default total

||| Fixed-output digests and SHAKE with a caller-selected output length.
|||
public export
data DigestAlgorithm : Nat -> Type where
  SHA224 : DigestAlgorithm 28
  SHA256 : DigestAlgorithm 32
  SHA384 : DigestAlgorithm 48
  SHA512 : DigestAlgorithm 64
  SHA512_224 : DigestAlgorithm 28
  SHA512_256 : DigestAlgorithm 32
  SHA3_224 : DigestAlgorithm 28
  SHA3_256 : DigestAlgorithm 32
  SHA3_384 : DigestAlgorithm 48
  SHA3_512 : DigestAlgorithm 64
  SHAKE128 : (n : Nat) -> DigestAlgorithm n
  SHAKE256 : (n : Nat) -> DigestAlgorithm n

||| Return the OpenSSL name of the selected digest algorithm.
|||
export
digestName : DigestAlgorithm n -> String
digestName SHA224 = "SHA224"
digestName SHA256 = "SHA256"
digestName SHA384 = "SHA384"
digestName SHA512 = "SHA512"
digestName SHA512_224 = "SHA512-224"
digestName SHA512_256 = "SHA512-256"
digestName SHA3_224 = "SHA3-224"
digestName SHA3_256 = "SHA3-256"
digestName SHA3_384 = "SHA3-384"
digestName SHA3_512 = "SHA3-512"
digestName (SHAKE128 _) = "SHAKE128"
digestName (SHAKE256 _) = "SHAKE256"

||| A managed digest context indexed by its output length.
|||
export
data DigestContext : Nat -> Type where
  MkDigest : Resource World -> DigestContext n

||| Release the native digest context and its fetched algorithm.
|||
release : AnyPtr -> F1 World (Either OpenSSLError ())
release p t = let () # t := ffi (prim__digestFree p) t in Right () # t

||| Scope a digest context inside its owning library context.
|||
export
withDigest : {n : Nat} -> LibraryContext World -> DigestAlgorithm n
          -> (DigestContext n -> F1 World (Either OpenSSLError a))
          -> F1 World (Either OpenSSLError a)
withDigest ctx alg use t =
  if n == 0 || n > 4294967295 then Left InvalidArgument # t
  else unsafeWithContextPtr ctx (\p =>
    withResource (prim__digestNew p (digestName alg)) release
      (\r => use (MkDigest r))) t

||| Feed another chunk. A finalized or failed context cannot be reused.
|||
export
updateDigest : {m : Nat} -> DigestContext n -> PrimCArray World b m Bits8
            -> F1 World (Either OpenSSLError ())
updateDigest (MkDigest r) input t =
  if m > 4294967295 then Left LengthOverflow # t
  else withLive r (\p => statusResult
    (prim__digestUpdate p (unsafeUnwrap input) (cast m))) t

||| Finalize once. The output size is indexed by the selected algorithm.
|||
export
finalDigest : {n : Nat} -> DigestContext n -> PrimCArray World b n Bits8
           -> F1 World (Either OpenSSLError ())
finalDigest (MkDigest r) out = withLive r $ \p =>
  statusResult (prim__digestFinal p (unsafeUnwrap out) (cast n))

||| One-shot digest, implemented through the incremental API.
|||
export
digest : {m, n : Nat} -> LibraryContext World -> DigestAlgorithm n
      -> PrimCArray World b m Bits8 -> PrimCArray World c n Bits8
      -> F1 World (Either OpenSSLError ())
digest ctx alg input out = withDigest ctx alg $ \d, t =>
  let result # t := updateDigest d input t
   in case result of
        Left e => Left e # t
        Right () => finalDigest d out t

||| Feed a managed secret without copying it to caller-owned memory.
|||
export
updateDigestSecret : {m : Nat} -> DigestContext n -> SecretBuffer m
                  -> F1 World (Either OpenSSLError ())
updateDigestSecret (MkDigest r) input = withLive r $ \p =>
  unsafeWithSecretPtr input $ \q =>
    statusResult (prim__digestUpdate p q (cast m))

||| Finalize into managed storage when the digest itself is sensitive.
|||
export
finalDigestSecret : {n : Nat} -> DigestContext n -> SecretBuffer n
                 -> F1 World (Either OpenSSLError ())
finalDigestSecret (MkDigest r) out = withLive r $ \p =>
  unsafeWithSecretPtr out $ \q =>
    statusResult (prim__digestFinal p q (cast n))
