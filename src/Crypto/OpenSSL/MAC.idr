module Crypto.OpenSSL.MAC

import Data.C.Array
import Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Error
import System.OpenSSL.Internal.Resource
import System.OpenSSL.Prim
import Crypto.OpenSSL.Secret

%default total

||| Fixed-size HMAC/CMAC and variable-size KMAC.
|||
public export
data MACAlgorithm : Nat -> Type where
  HMAC_SHA256 : MACAlgorithm 32
  HMAC_SHA384 : MACAlgorithm 48
  HMAC_SHA512 : MACAlgorithm 64
  CMAC_AES128 : MACAlgorithm 16
  CMAC_AES192 : MACAlgorithm 16
  CMAC_AES256 : MACAlgorithm 16
  KMAC128 : (n : Nat) -> MACAlgorithm n
  KMAC256 : (n : Nat) -> MACAlgorithm n

||| Return the native MAC name and digest or cipher parameter.
|||
macParams : MACAlgorithm n -> (String, String)
macParams HMAC_SHA256 = ("HMAC", "SHA256")
macParams HMAC_SHA384 = ("HMAC", "SHA384")
macParams HMAC_SHA512 = ("HMAC", "SHA512")
macParams CMAC_AES128 = ("CMAC", "AES-128-CBC")
macParams CMAC_AES192 = ("CMAC", "AES-192-CBC")
macParams CMAC_AES256 = ("CMAC", "AES-256-CBC")
macParams (KMAC128 _) = ("KMAC-128", "")
macParams (KMAC256 _) = ("KMAC-256", "")

||| A managed MAC context indexed by its output length.
|||
export
data MACContext : Nat -> Type where
  MkMAC : Resource World -> MACContext n

||| Release the native MAC context and its fetched algorithm.
|||
release : AnyPtr -> F1 World (Either OpenSSLError ())
release p t = let () # t := ffi (prim__macFree p) t in Right () # t

||| OpenSSL reads the key during initialization, and the key stays owned
||| by its secret scope. Invalid key lengths are rejected by OpenSSL.
|||
export
withMAC : {k, n : Nat} -> LibraryContext World -> MACAlgorithm n
       -> SecretBuffer k -> (MACContext n -> F1 World (Either OpenSSLError a))
       -> F1 World (Either OpenSSLError a)
withMAC ctx alg key use t =
  if n == 0 || n > 4294967295 then Left InvalidArgument # t
  else unsafeWithContextPtr ctx (\p => unsafeWithSecretPtr key (\q =>
    let (name, param) = macParams alg in
      withResource (prim__macNew p name param q (cast k) (cast n) q 0) release
        (\r => use (MkMAC r)))) t

||| KMAC with an explicit binary customization string. Nonempty
||| customization for HMAC or CMAC is rejected by the native shim.
|||
export
withMACCustomized : {k, n, m : Nat} -> LibraryContext World -> MACAlgorithm n
                 -> SecretBuffer k -> CArray World m Bits8
                 -> (MACContext n -> F1 World (Either OpenSSLError a))
                 -> F1 World (Either OpenSSLError a)
withMACCustomized ctx alg key custom use t =
  if n == 0 || n > 4294967295 then Left InvalidArgument # t
  else if m > 4294967295 then Left LengthOverflow # t
  else unsafeWithContextPtr ctx (\p => unsafeWithSecretPtr key (\q =>
    let (name, param) = macParams alg in
      withResource (prim__macNew p name param q (cast k) (cast n)
        (unsafeUnwrap custom) (cast m)) release
        (\r => use (MkMAC r)))) t

||| Feed a chunk of bytes into a live, unfinished MAC context.
|||
export
updateMAC : {m : Nat} -> MACContext n -> PrimCArray World b m Bits8
         -> F1 World (Either OpenSSLError ())
updateMAC (MkMAC r) input t =
  if m > 4294967295 then Left LengthOverflow # t
  else withLive r (\p => statusResult
    (prim__macUpdate p (unsafeUnwrap input) (cast m))) t

||| Finalize a MAC into an array of the indexed output length.
|||
export
finalMAC : {n : Nat} -> MACContext n -> PrimCArray World b n Bits8
        -> F1 World (Either OpenSSLError ())
finalMAC (MkMAC r) out = withLive r $ \p =>
  statusResult (prim__macFinal p (unsafeUnwrap out) (cast n))

||| Compute a complete message authentication code using the incremental API.
|||
export
mac : {k, m, n : Nat} -> LibraryContext World -> MACAlgorithm n
   -> SecretBuffer k -> PrimCArray World b m Bits8
   -> PrimCArray World c n Bits8 -> F1 World (Either OpenSSLError ())
mac ctx alg key input out = withMAC ctx alg key $ \mctx, t =>
  let result # t := updateMAC mctx input t
   in case result of
        Left e => Left e # t
        Right () => finalMAC mctx out t

||| Finalize into managed storage when the tag itself is sensitive.
|||
export
finalMACSecret : {n : Nat} -> MACContext n -> SecretBuffer n
              -> F1 World (Either OpenSSLError ())
finalMACSecret (MkMAC r) out = withLive r $ \p =>
  unsafeWithSecretPtr out $ \q =>
    statusResult (prim__macFinal p q (cast n))

||| Finalize once and compare the expected tag in constant time. A mismatch
||| is Right False, whereas an operation failure is Left.
|||
export
verifyFinalMAC : {n : Nat} -> MACContext n -> PrimCArray World b n Bits8
              -> F1 World (Either OpenSSLError Bool)
verifyFinalMAC ctx expected = withSecret n ClearedMemory $ \tmp, t =>
  let result # t := finalMACSecret ctx tmp t
   in case result of
        Left e => Left e # t
        Right () => unsafeWithSecretPtr tmp (\p, t =>
          let rc # t := ffi (prim__equal p (unsafeUnwrap expected) (cast n)) t
           in case rc of
                0 => Right False # t
                1 => Right True # t
                _ => Left InvalidArgument # t) t

||| One-shot MAC verification without exposing the computed tag.
|||
export
verifyMAC : {k, m, n : Nat} -> LibraryContext World -> MACAlgorithm n
         -> SecretBuffer k -> PrimCArray World b m Bits8
         -> PrimCArray World c n Bits8 -> F1 World (Either OpenSSLError Bool)
verifyMAC ctx alg key input expected = withMAC ctx alg key $ \mctx, t =>
  let result # t := updateMAC mctx input t
   in case result of
        Left e => Left e # t
        Right () => verifyFinalMAC mctx expected t

||| Feed a managed secret without creating an ordinary array copy.
|||
export
updateMACSecret : {m : Nat} -> MACContext n -> SecretBuffer m
               -> F1 World (Either OpenSSLError ())
updateMACSecret (MkMAC r) input = withLive r $ \p =>
  unsafeWithSecretPtr input $ \q =>
    statusResult (prim__macUpdate p q (cast m))
