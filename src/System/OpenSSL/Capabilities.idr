module System.OpenSSL.Capabilities

import Data.Linear.Ref1
import System.OpenSSL.Prim
import System.OpenSSL.Error

%default total

||| Initializes OpenSSL using its default initialization settings.
|||
export
initialize : IO (Either OpenSSLError ())
initialize = runIO (statusResult prim__initResult)

||| Returns the version of the native OpenSSL library in use.
|||
export
version : IO String
version = primIO prim__version

||| Returns the ABI version of the Idris2 C shim.
|||
export
abiVersion : IO Bits32
abiVersion = primIO prim__abiVersion
