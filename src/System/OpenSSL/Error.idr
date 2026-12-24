module System.OpenSSL.Error

import System.OpenSSL.Prim
import Data.Linear.Ref1
import System.FFI

%default total

||| Snapshot of an OpenSSL error queue entry. errorData may contain
||| application-specific or sensitive text. It is not printed by default.
|||
public export
record NativeErrorFrame where
  constructor MkNativeErrorFrame
  ||| The captured OpenSSL error code.
  |||
  errorCode : Bits64
  ||| The native source file associated with the error.
  |||
  sourceFile : String
  ||| The native source line associated with the error.
  |||
  sourceLine : Int
  ||| The native function associated with the error.
  |||
  sourceFunction : String
  ||| Additional error data, which may contain sensitive text.
  |||
  errorData : String
  ||| The native flags associated with the error data.
  |||
  errorFlags : Int

||| Failure reported by the native shim.
|||
public export
data OpenSSLError
  = InvalidArgument
  | LengthOverflow
  | UnreportedFailure
  | SecureHeapProtectionUnavailable
  | NativeError Bits64
  | NativeErrorStack (List NativeErrorFrame) Bool
  | SocketFailure Bits32
  | ResourceClosed
  | CleanupFailure OpenSSLError OpenSSLError

||| Render an error without displaying potentially sensitive native error data.
|||
export
Show OpenSSLError where
  show InvalidArgument = "Invalid argument"
  show LengthOverflow = "Length overflow"
  show UnreportedFailure = "OpenSSL failed without an error code"
  show SecureHeapProtectionUnavailable =
    "Secure heap initialized without full memory mapping protection"
  show (SocketFailure n) = "Socket error " ++ show n
  show ResourceClosed = "OpenSSL resource is closed"
  show (CleanupFailure e c) = show e ++ "; cleanup: " ++ show c
  show (NativeErrorStack cs incomplete) =
    "OpenSSL errors " ++ show (map errorCode cs) ++
      (if incomplete then " (incomplete)" else "")
  show (NativeError c) = "OpenSSL error " ++ show c

||| Decodes a status returned by the C shim.
|||
export
fromStatus : Bits64 -> Either OpenSSLError ()
fromStatus 0 = Right ()
fromStatus 1 = Left InvalidArgument
fromStatus 2 = Left UnreportedFailure
fromStatus 3 = Left SecureHeapProtectionUnavailable
fromStatus 18446744073709551614 = Left ResourceClosed
fromStatus c = Left (NativeError (c - 3))

||| Resolves the captured reason code without reading the error queue.
|||
export
describe : OpenSSLError -> IO String
describe (NativeError c) = primIO (prim__errorName c)
describe (NativeErrorStack cs incomplete) = do
  names <- traverse (\c => primIO (prim__errorName c.errorCode)) cs
  pure (show names ++ (if incomplete then " (incomplete)" else ""))
describe (CleanupFailure e c) = do
  a <- describe e
  b <- describe c
  pure (a ++ "; cleanup: " ++ b)
describe e = pure (show e)

||| Read the captured native error frames by structural recursion over their
||| count.
|||
readFrames : Nat -> Bits64 -> AnyPtr -> F1 World (List NativeErrorFrame)
readFrames Z _ _ t = [] # t
readFrames (S k) i p t =
  let c # t := ffi (prim__resultCode p i) t
      f # t := ffi (prim__resultFile p i) t
      l # t := ffi (prim__resultLine p i) t
      fn # t := ffi (prim__resultFunction p i) t
      d # t := ffi (prim__resultData p i) t
      fl # t := ffi (prim__resultFlags p i) t
      cs # t := readFrames k (i + 1) p t
   in (MkNativeErrorFrame c f l fn d fl :: cs) # t

||| Read a captured status without consulting the native thread's queue.
||| The caller still owns the result wrapper.
|||
export
resultStatus : AnyPtr -> F1 World (Either OpenSSLError ())
resultStatus p t =
  let rc # t := ffi (prim__resultStatus p) t
   in if rc == 18446744073709551615
        then let n # t := ffi (prim__resultNumber p) t
              in Left (SocketFailure (cast n)) # t
        else case fromStatus rc of
          Left (NativeError c) =>
            let n # t := ffi (prim__resultCount p) t
                truncated # t := ffi (prim__resultIncomplete p) t
                cs # t := readFrames (cast n) 0 p t
             in case cs of
                  [] => Left (NativeErrorStack
                             [MkNativeErrorFrame c "" 0 "" "" 0] True) # t
                  _ => Left (NativeErrorStack cs (truncated /= 0)) # t
          v => v # t

||| Consume a result wrapper that does not contain an owned resource.
|||
export
statusResult : PrimIO AnyPtr -> F1 World (Either OpenSSLError ())
statusResult act t =
  let p # t := ffi act t
      rc # t := resultStatus p t
      () # t := ffi (prim__resultFree p) t
   in rc # t

||| Consume a result with a scalar value and a captured native status.
|||
export
numberResult : PrimIO AnyPtr -> F1 World (Either OpenSSLError Bits64)
numberResult act t =
  let p # t := ffi act t
      rc # t := resultStatus p t
      v # t := ffi (prim__resultNumber p) t
      () # t := ffi (prim__resultFree p) t
   in map (const v) rc # t
