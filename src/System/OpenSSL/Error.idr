module System.OpenSSL.Error

import System.OpenSSL.Prim

%default total

||| Failure reported by the native shim.
public export
data OpenSSLError
  = InvalidArgument
  | LengthOverflow
  | UnreportedFailure
  | NativeError Bits64
  | ResourceClosed
  | CleanupFailure OpenSSLError OpenSSLError

export
Show OpenSSLError where
  show InvalidArgument = "Invalid argument"
  show LengthOverflow = "Length overflow"
  show UnreportedFailure = "OpenSSL failed without an error code"
  show ResourceClosed = "OpenSSL resource is closed"
  show (CleanupFailure e c) = show e ++ "; cleanup: " ++ show c
  show (NativeError c) = "OpenSSL error " ++ show c

||| Decodes a status returned by the C shim.
export
fromStatus : Bits64 -> Either OpenSSLError ()
fromStatus 0 = Right ()
fromStatus 1 = Left InvalidArgument
fromStatus 2 = Left UnreportedFailure
fromStatus c = Left (NativeError (c - 3))

||| Resolves the captured reason code without reading the error queue.
export
describe : OpenSSLError -> IO String
describe (NativeError c) = primIO (prim__errorName c)
describe e = pure (show e)
