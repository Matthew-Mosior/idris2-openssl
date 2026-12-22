module System.OpenSSL.Internal.Resource

import public Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Error
import System.OpenSSL.Prim

%default total

||| Internal, sequentially managed native resource. All aliases share
||| the same liveness reference. Do not use concurrently.
|||
export
data Resource : Type -> Type where
  MkResource : Ref s (Maybe AnyPtr) -> Resource s

||| Decode an allocation result and release its temporary native wrapper.
|||
export
acquire : PrimIO AnyPtr -> F1 World (Either OpenSSLError AnyPtr)
acquire alloc t =
  let r # t := ffi alloc t
      rc # t := resultStatus r t
   in case rc of
        Left e => let () # t := ffi (prim__resultFree r) t
                   in Left e # t
        Right () => let p # t := ffi (prim__resultValue r) t
                        () # t := ffi (prim__resultFree r) t
                     in Right p # t

||| Borrow a live pointer for an internal operation. Never return or
||| retain the pointer outside the operation.
|||
export
withLive : Resource World
        -> (AnyPtr -> F1 World (Either OpenSSLError a))
        -> F1 World (Either OpenSSLError a)
withLive (MkResource r) f t =
  let v # t := read1 r t
   in case v of
        Nothing => Left ResourceClosed # t
        Just p => f p t

||| Combine the operation and cleanup results, preserving both errors when
||| present.
|||
combine : Either OpenSSLError a -> Either OpenSSLError ()
       -> Either OpenSSLError a
combine v (Right ()) = v
combine (Right _) (Left e) = Left e
combine (Left e) (Left c) = Left (CleanupFailure e c)

||| Allocate a managed resource. Only a matching scope may release it.
|||
export
acquireResource : PrimIO AnyPtr -> F1 World (Either OpenSSLError (Resource World))
acquireResource alloc t =
  let res # t := acquire alloc t
   in case res of
        Left e => Left e # t
        Right p => let r # t := ref1 (Just p) t
                    in Right (MkResource r) # t

||| Invalidate all aliases before releasing the native allocation.
||| Sequential only. Repeated release is a no-op.
|||
export
releaseResource : Resource World
               -> (AnyPtr -> F1 World (Either OpenSSLError ()))
               -> F1 World (Either OpenSSLError ())
releaseResource (MkResource r) release t =
  let v # t := read1 r t
   in case v of
        Nothing => Right () # t
        Just p => let () # t := write1 r Nothing t
                   in release p t

||| Acquire, use, invalidate, and release a resource on normal returns,
||| including typed failures. Not an asynchronous exception bracket.
|||
export
withResource : PrimIO AnyPtr
            -> (AnyPtr -> F1 World (Either OpenSSLError ()))
            -> (Resource World -> F1 World (Either OpenSSLError a))
            -> F1 World (Either OpenSSLError a)
withResource alloc release use t =
  let res # t := acquireResource alloc t
   in case res of
        Left e => Left e # t
        Right r =>
          let v # t := use r t
              c # t := releaseResource r release t
           in combine v c # t
