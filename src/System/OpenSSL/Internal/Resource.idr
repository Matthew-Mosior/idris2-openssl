module System.OpenSSL.Internal.Resource

import public Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Error
import System.OpenSSL.Prim

%default total

||| Internal, sequentially managed native resource. All aliases share
||| the same liveness reference. Do not use concurrently.
export
data Resource : Type -> Type where
  MkResource : Ref s (Maybe AnyPtr) -> Resource s

||| Decode an allocation result and release its temporary native wrapper.
export
acquire : PrimIO AnyPtr -> F1 World (Either OpenSSLError AnyPtr)
acquire alloc t =
  let r # t := ffi alloc t
      rc # t := ffi (prim__resultStatus r) t
   in case fromStatus rc of
        Left e => let () # t := ffi (prim__resultFree r) t
                   in Left e # t
        Right () => let p # t := ffi (prim__resultValue r) t
                        () # t := ffi (prim__resultFree r) t
                     in Right p # t

||| Borrow a live pointer for an internal operation. Never return or
||| retain the pointer outside the operation.
export
withLive : Resource World
        -> (AnyPtr -> F1 World (Either OpenSSLError a))
        -> F1 World (Either OpenSSLError a)
withLive (MkResource r) f t =
  let v # t := read1 r t
   in case v of
        Nothing => Left ResourceClosed # t
        Just p => f p t

combine : Either OpenSSLError a -> Either OpenSSLError ()
       -> Either OpenSSLError a
combine v (Right ()) = v
combine (Right _) (Left e) = Left e
combine (Left e) (Left c) = Left (CleanupFailure e c)

||| Acquire, use, invalidate, and release a resource on normal returns,
||| including typed failures. Not an asynchronous exception bracket.
export
withResource : PrimIO AnyPtr
            -> (AnyPtr -> F1 World (Either OpenSSLError ()))
            -> (Resource World -> F1 World (Either OpenSSLError a))
            -> F1 World (Either OpenSSLError a)
withResource alloc release use t =
  let res # t := acquire alloc t
   in case res of
        Left e => Left e # t
        Right p =>
          let r # t := ref1 (Just p) t
              v # t := use (MkResource r) t
              () # t := write1 r Nothing t
              c # t := release p t
           in combine v c # t
