module Main

import Crypto.OpenSSL
import Data.C.Array
import Data.C.Deref
import Data.C.SizeOf
import Data.Linear.Ref1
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

||| Exercise scrubbable arrays without transferring their ownership.
arrayChecks : F1 World (List (String, Bool))
arrayChecks t =
  let a # t := the (F1 World (CArrayS World 32 Bits8)) (calloc1 Bits8 32) t
      b # t := the (F1 World (CArrayS World 32 Bits8)) (calloc1 Bits8 32) t
      eq0 # t := constantTimeEqualS a b t
      () # t := Data.C.Array.set a FZ 1 t
      neq # t := constantTimeEqualS a b t
      r # t := randomBytesS PrivateRandom a t
      ri # t := withContext (\ctx => withProvider ctx "default" $
                            randomBytesInS ctx PrivateRandom a) t
      cl # t := cleanseS a t
      eq1 # t := constantTimeEqualS a b t
      copied # t := withSecret 32 ClearedMemory (\secret =>
        withSecret 32 ClearedMemory (\zero, t =>
          let v # t := copySecret a secret t
           in case v of
                Left e => Left e # t
                Right () => secretEqual secret zero t)) t
      () # t := frees1 a t
      () # t := frees1 b t
   in [("scrubbable zero equality", isTrue eq0),
       ("scrubbable inequality", isFalse neq),
       ("scrubbable random", isSuccess r),
       ("scrubbable context random", isSuccess ri),
       ("scrubbable cleanse", isSuccess cl),
       ("scrubbable equality after cleanse", isTrue eq1),
       ("copy scrubbable array into secret", isTrue copied)] # t
  where
    isTrue : Either OpenSSLError Bool -> Bool
    isTrue (Right True) = True
    isTrue _ = False

    isFalse : Either OpenSSLError Bool -> Bool
    isFalse (Right False) = True
    isFalse _ = False

main : IO ()
main = do
  check "initialization" (isSuccess !(initialize))
  check "ABI version" (!(abiVersion) == 3)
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
  err <- probeProvider "idris-nonexistent-provider"
  check "full error code stack" (case err of
    Left (NativeErrorStack (_ :: _ :: _) False) => True
    _ => False)
  cleared <- runIO $ withSecret 32 ClearedMemory $ \a =>
    withSecret 32 ClearedMemory $ \b => secretEqual a b
  check "zeroed secret buffers" (case cleared of
    Right True => True
    _ => False)
  escapedSecret <- runIO $ withSecret 32 ClearedMemory $ \s, t => Right s # t
  case escapedSecret of
    Left _ => check "secret allocation" False
    Right s => do
      closed <- runIO (clearSecret s)
      check "escaped secret rejected" (case closed of
        Left ResourceClosed => True
        _ => False)
  saved <- runIO (ref1 (the (Maybe (SecretBuffer 32)) Nothing))
  typed <- runElinIO $ withSecretE 32 ClearedMemory $ \secret => do
    lift1 (write1 saved (Just secret))
    the (Elin World [OpenSSLError] ()) (throw InvalidArgument)
  check "Elin typed failure" (case typed of
    Left (Here InvalidArgument) => True
    _ => False)
  afterFailure <- runIO (read1 saved)
  case afterFailure of
    Nothing => check "Elin callback executed" False
    Just secret => do
      closed <- runIO (clearSecret secret)
      check "Elin failure invalidated secret" (case closed of
        Left ResourceClosed => True
        _ => False)
  typedNested <- runElinIO $ withContextE $ \ctx =>
    withProviderE ctx "default" $
      withSecretE 32 ClearedMemory $ \secret =>
        openssl (randomSecretIn ctx secret)
  check "Elin nested scopes" (case typedNested of
    Right () => True
    _ => False)
  results <- runIO arrayChecks
  traverse_ (\(label, ok) => check label ok) results
  putStrLn "OpenSSL Idris2 smoke tests passed"
