module System.OpenSSL.Provider

import System.OpenSSL.Prim
import System.OpenSSL.Error
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Internal.Resource

%default total

||| Checks whether a provider can be loaded into an isolated context.
||| Does not activate it for subsequent cryptographic operations.
||| Only pass trusted provider names and trusted OpenSSL configuration.
|||
export
probeProvider : String -> IO (Either OpenSSLError ())
probeProvider name =
  if name == "" || elem '\0' (unpack name)
     then pure (Left InvalidArgument)
     else runIO (statusResult (prim__probeResult name))

||| Load a provider for the duration of a sequential computation.
||| The provider is released before returning, including on typed errors.
||| Loading a provider can affect default-provider fallback in this context.
|||
export
withProvider : LibraryContext World -> String
            -> F1 World (Either OpenSSLError a)
            -> F1 World (Either OpenSSLError a)
withProvider ctx name action t =
  if name == "" || elem '\0' (unpack name)
     then Left InvalidArgument # t
     else unsafeWithContextPtr ctx
            (\p => withResource (prim__providerLoad p name)
                                release (\_ => action)) t
  where
    ||| Unload the native provider and decode the captured cleanup status.
    |||
    release : AnyPtr -> F1 World (Either OpenSSLError ())
    release p = statusResult (prim__unloadResult p)
