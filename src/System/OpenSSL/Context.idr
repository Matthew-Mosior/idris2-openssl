module System.OpenSSL.Context

import public Data.Linear.Ref1
import System.OpenSSL.Internal.Resource
import System.FFI
import System.OpenSSL.Error
import System.OpenSSL.Prim

%default total

||| An opaque, scoped OpenSSL library context.
|||
export
data LibraryContext : Type -> Type where
  MkContext : Resource s -> LibraryContext s

||| Unsafe pointer borrowing for binding implementations. The callback
||| must not free, return, retain, or share the pointer.
|||
export
unsafeWithContextPtr : LibraryContext World
                    -> (AnyPtr -> F1 World (Either OpenSSLError a))
                    -> F1 World (Either OpenSSLError a)
unsafeWithContextPtr (MkContext r) = withLive r

||| Release the native OpenSSL library context.
|||
releaseContext : AnyPtr -> F1 World (Either OpenSSLError ())
releaseContext p t =
  let () # t := ffi (prim__contextFree p) t
   in Right () # t

||| Allocate a non-default context for a sequential computation.
||| The context is freed after the callback, even on a typed error.
|||
export
withContext : (LibraryContext World -> F1 World (Either OpenSSLError a))
           -> F1 World (Either OpenSSLError a)
withContext f =
  withResource prim__contextNew releaseContext (\r => f (MkContext r))
