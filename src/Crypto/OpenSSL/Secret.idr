module Crypto.OpenSSL.Secret

import Control.Monad.MCancel
import Data.Linear.ELift1
import Data.C.Array
import Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Error
import System.OpenSSL.Prim
import System.OpenSSL.Context
import System.OpenSSL.Internal.Resource

%default total

||| Ordinary native memory cleared on release, or OpenSSL's secure heap.
|||
public export
data SecretStorage = ClearedMemory | SecureHeap

||| A managed, length-indexed buffer. No Show instance or byte extraction.
||| All aliases are invalidated before its native allocation is released.
|||
export
data SecretBuffer : Nat -> Type where
  MkSecret : Resource World -> SecretBuffer n

||| Encode the secret storage policy for the native shim.
|||
storageFlag : SecretStorage -> Int
storageFlag ClearedMemory = 0
storageFlag SecureHeap = 1

||| Initialize the process-global secure heap at application startup.
||| The application must serialize initialization and must not tear down
||| the heap while this library is in use. An unsuccessful result may
||| mean the heap was initialized with incomplete platform protections
||| (SecureHeapProtectionUnavailable). Applications must decide whether
||| this is acceptable before performing cryptographic operations.
|||
export
initializeSecureHeap : (size, minimum : Bits64) -> IO (Either OpenSSLError ())
initializeSecureHeap size minimum =
  runIO (statusResult (prim__secureInit size minimum))

||| Clear and release the native allocation for a secret of known length.
|||
releaseSecretPtr : Nat -> AnyPtr -> F1 World (Either OpenSSLError ())
releaseSecretPtr n p t =
  let () # t := ffi (prim__secretFree p (cast n)) t
   in Right () # t

||| Allocate a zeroed buffer and clear/free it on normal or typed return.
||| SecureHeap never silently falls back to ordinary memory.
|||
export
withSecret : (n : Nat) -> SecretStorage
          -> (SecretBuffer n -> F1 World (Either OpenSSLError a))
          -> F1 World (Either OpenSSLError a)
withSecret n storage use t =
  if n == 0 then Left InvalidArgument # t
  else if n > 4294967295 then Left LengthOverflow # t
  else withResource (prim__secretNew (cast n) (storageFlag storage))
                    (releaseSecretPtr n) (\r => use (MkSecret r)) t

||| Allocate a managed secret after validating its length.
|||
acquireSecret : (n : Nat) -> SecretStorage
             -> F1 World (Either OpenSSLError (SecretBuffer n))
acquireSecret n storage t =
  if n == 0 then Left InvalidArgument # t
  else if n > 4294967295 then Left LengthOverflow # t
  else let res # t := acquireResource
                       (prim__secretNew (cast n) (storageFlag storage)) t
        in map MkSecret res # t

||| Invalidate a managed secret and release its native allocation.
|||
releaseSecret : {n : Nat} -> SecretBuffer n -> F1' World
releaseSecret (MkSecret r) t =
  let _ # t := releaseResource r (releaseSecretPtr n) t
   in () # t

||| Use a secret buffer in a typed-error/cancellation-aware computation.
||| Acquisition and release are masked by the supplied MCancel instance.
||| Do not share the buffer with concurrent or detached computations.
||| Elin handles typed errors. Actual cancellation requires a runtime
||| implementing MCancel with cancellation semantics, such as Async.
|||
export
withSecretM : {0 f : List Type -> Type -> Type}
           -> MCancel f => ELift1 World f
           => (n : Nat) -> SecretStorage
           -> (SecretBuffer n -> f [OpenSSLError] a)
           -> f [OpenSSLError] a
withSecretM n storage use =
  bracket (eliftEither (acquireSecret n storage)) use
          (\s => lift1 (releaseSecret s))

||| Internal binding escape hatch. Never retain, free, or share the pointer.
|||
export
unsafeWithSecretPtr : SecretBuffer n
                   -> (AnyPtr -> F1 World (Either OpenSSLError a))
                   -> F1 World (Either OpenSSLError a)
unsafeWithSecretPtr (MkSecret r) = withLive r

||| Fill a live secret buffer using OpenSSL's private random generator.
|||
export
randomSecret : {n : Nat} -> SecretBuffer n -> F1 World (Either OpenSSLError ())
randomSecret dst = unsafeWithSecretPtr dst $ \p =>
  statusResult (prim__randomDefaultResult p (cast n) 1)

||| Fill a live secret buffer using an explicitly managed library context.
|||
export
randomSecretIn : {n : Nat} -> LibraryContext World -> SecretBuffer n
              -> F1 World (Either OpenSSLError ())
randomSecretIn ctx dst = unsafeWithContextPtr ctx $ \c =>
  unsafeWithSecretPtr dst $ \p =>
    statusResult (prim__randomResult c p (cast n) 1 1)

||| Overwrite a live secret buffer without releasing it.
|||
export
clearSecret : {n : Nat} -> SecretBuffer n -> F1 World (Either OpenSSLError ())
clearSecret dst = unsafeWithSecretPtr dst $ \p, t =>
  let rc # t := ffi (prim__cleanse p (cast n)) t
   in fromStatus rc # t

||| Copy a scrubbable array into managed storage. The source remains owned
||| by the caller and must be released separately using frees1.
|||
export
copySecret : {n : Nat} -> CArrayS World n Bits8 -> SecretBuffer n
          -> F1 World (Either OpenSSLError ())
copySecret src dst = unsafeWithSecretPtr dst $ \p, t =>
  let rc # t := ffi (prim__secretCopy p (unsafeUnwrap src) (cast n)) t
   in fromStatus rc # t

||| Compare live secret buffers of equal length in constant time.
|||
export
secretEqual : {n : Nat} -> SecretBuffer n -> SecretBuffer n
           -> F1 World (Either OpenSSLError Bool)
secretEqual lhs rhs = unsafeWithSecretPtr lhs $ \p =>
  unsafeWithSecretPtr rhs $ \q, t =>
    let rc # t := ffi (prim__equal p q (cast n)) t
     in case rc of
          0 => Right False # t
          1 => Right True # t
          _ => Left InvalidArgument # t

||| Explicitly copy a managed secret out to separately owned scrubbable
||| storage. The destination must be released with frees1 by the caller.
|||
export
copySecretToArray : {n : Nat} -> SecretBuffer n -> CArrayS World n Bits8
                 -> F1 World (Either OpenSSLError ())
copySecretToArray src dst = unsafeWithSecretPtr src $ \p, t =>
  let rc # t := ffi (prim__secretCopy (unsafeUnwrap dst) p (cast n)) t
   in fromStatus rc # t
