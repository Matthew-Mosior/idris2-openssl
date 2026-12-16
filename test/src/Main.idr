module Main

import Crypto.OpenSSL
import System

%default covering

check : String -> Bool -> IO ()
check label True = pure ()
check label False = do
  putStrLn ("FAILED: " ++ label)
  exitFailure

isSuccess : Either OpenSSLError () -> Bool
isSuccess (Right ()) = True
isSuccess _ = False

main : IO ()
main = do
  check "initialization" (isSuccess !(initialize))
  check "ABI version" (!(abiVersion) == 2)
  putStrLn !(version)
  check "default provider" (isSuccess !(probeProvider "default"))
  check "invalid provider" (not (isSuccess !(probeProvider "")))
  check "unknown provider"
    (not (isSuccess !(probeProvider "idris-nonexistent-provider")))
  nested <- runIO $ withContext $ \ctx =>
    withProvider ctx "default" $
      withProvider ctx "default" (\t => Right () # t)
  check "nested providers" (isSuccess nested)
  failed <- runIO $ withContext $ \ctx =>
    withProvider ctx "default"
      (\t => the (Either OpenSSLError ()) (Left InvalidArgument) # t)
  check "typed callback failure" (case failed of
    Left InvalidArgument => True
    _ => False)
  unknown <- runIO $ withContext $ \ctx =>
    withProvider ctx "idris-nonexistent-provider" (\t => Right () # t)
  check "unknown scoped provider" (not (isSuccess unknown))
  escaped <- runIO $ withContext $ \ctx, t => Right ctx # t
  case escaped of
    Left _ => check "context allocation" False
    Right ctx => do
      closed <- runIO $ withProvider ctx "default" (\t => Right () # t)
      check "escaped context rejected" (case closed of
        Left ResourceClosed => True
        _ => False)
  putStrLn "OpenSSL Idris2 smoke tests passed"
