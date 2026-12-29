module AsyncChecks

import Crypto.OpenSSL
import Fixtures
import Data.C.Array
import Data.Vect
import Data.List
import Data.Linear.Ref1
import Data.Linear.Deferred
import IO.Async
import IO.Async.Socket
import IO.Async.Loop.Posix
import System

%default covering

||| Error channel for the POSIX TLS integration tests.
|||
0 TestAsync : Type -> Type
TestAsync = Async Poll [OpenSSLError, Errno]

||| Test-only effectful binding to cptr's allocator.
||| Keeping allocation in PrimIO prevents common-subexpression sharing.
|||
%foreign "C:cptr_calloc, cptr-idris"
prim__testAlloc : Bits32 -> Bits32 -> PrimIO AnyPtr

||| Allocate a fresh byte array for each execution of the test.
|||
allocTest : (n : Nat) -> TestAsync (PrimCArray World b n Bits8)
allocTest n = do
  p <- liftIO (primIO (prim__testAlloc (cast n) 1))
  if prim__nullAnyPtr p /= 0 then throw UnreportedFailure
    else pure (unsafeWrap p)

||| Configure the test contexts synchronously before any connection starts.
|||
configure : LibraryContext World -> TLSContext TLSClient
         -> TLSContext TLSServer -> TestAsync ()
configure lib client server = do
  root <- the (TestAsync (CArray World (length tlsRootCertificate) Bits8)) (allocTest (length tlsRootCertificate))
  leaf <- the (TestAsync (CArray World (length tlsLeafCertificate) Bits8)) (allocTest (length tlsLeafCertificate))
  key <- the (TestAsync (CArrayS World (length tlsTestPrivateKey) Bits8)) (allocTest (length tlsTestPrivateKey))
  guarantee (do
    lift1 (writeList tlsRootCertificate root)
    lift1 (writeList tlsLeafCertificate leaf)
    lift1 (writeList tlsTestPrivateKey key)
    eliftEither $ withTrustStore lib ExplicitTrust $ \trust, t =>
      let a # t := withCertificate lib DER root (cast (length tlsRootCertificate))
                       (addTrustedCertificate trust) t
       in case a of
            Left e => Left e # t
            Right () => setTLSTrust client trust t
    eliftEither $ withCertificateChain lib $ \chain =>
      withCertificate lib DER leaf (cast (length tlsLeafCertificate)) $ \cert =>
        withSecret (length tlsTestPrivateKey) ClearedMemory $ \secret, t =>
          let a # t := copySecret key secret t
           in case a of
                Left e => Left e # t
                Right () => withPrivateKeyEncoded lib Ed25519 DER secret
                  (cast (length tlsTestPrivateKey))
                  (\pk => setTLSIdentity server cert pk chain) t)
    (lift1 (free1 root) >> lift1 (free1 leaf) >> lift1 (frees1 key))

||| Fail the test through its typed error channel.
|||
ensure : Bool -> TestAsync ()
ensure True = pure ()
ensure False = throw UnreportedFailure

||| Exercise one outstanding read and one write at the same time.
|||
exchange : AsyncTLS role -> Bits8 -> Bits8 -> TestAsync ()
exchange tls sendByte expectByte =
  bracket
    (the (TestAsync (CArrayS World 17 Bits8)) (allocTest 17))
    (\src => bracket
      (the (TestAsync (CArrayS World 19 Bits8)) (allocTest 19))
      (\dst => do
        lift1 (Data.C.Array.set src FZ sendByte)
        (got, sent) <- duplexTLS (readAsyncTLS tls dst 19)
                                 (writeAsyncTLS tls src 17)
        v <- lift1 (Data.C.Array.get dst FZ)
        ensure (got == 17 && sent == 17 && v == expectByte)
        shutdownAsyncTLS tls)
      (lift1 . frees1))
    (lift1 . frees1)

||| Connect two endpoints through an actual loopback TCP listener.
|||
roundTrip : TLSContext TLSClient -> TLSContext TLSServer -> TestAsync ()
roundTrip client server =
  bracket (socketnb AF_INET SOCK_STREAM)
    (\listener => do
      bind listener (IP4 [127, 0, 0, 1] 0)
      listen listener 8
      addr <- getsockname listener
      _ <- duplexTLS
        (bracket (acceptnb listener)
          (\peer => withAsyncServer server peer (\tls => exchange tls 71 42))
          close')
        (bracket (socketnb AF_INET SOCK_STREAM)
          (\sock => do
            connectnb sock addr
            withAsyncClient client sock (PeerDNS "tls.example.test")
              (\tls => exchange tls 42 71))
          close')
      pure ())
    close'

||| A real suspended read is canceled, invalidating the connection.
|||
cancelRead : AsyncTLS TLSClient -> TestAsync ()
cancelRead tls =
  bracket (the (TestAsync (CArrayS World 13 Bits8)) (allocTest 13))
    (\out => bracket (start (the (TestAsync Bits64) (readAsyncTLS tls out 13)))
      (\f => do
        sleep 20.ms
        cancel f
        r <- attempt (the (TestAsync Bits64) (readAsyncTLS tls out 13))
        case r of
          Left (Here ResourceClosed) => pure ()
          _ => throw UnreportedFailure)
      cancel)
    (lift1 . frees1)

||| The peer observes an error rather than a clean EOF after cancellation.
|||
expectTruncation : AsyncTLS TLSServer -> TestAsync ()
expectTruncation tls =
  bracket (the (TestAsync (CArrayS World 21 Bits8)) (allocTest 21))
    (\out => do
      r <- attempt (the (TestAsync Bits64) (readAsyncTLS tls out 21))
      case r of
        Left _ => pure ()
        Right _ => throw UnreportedFailure)
    (lift1 . frees1)

||| Exercise cancellation while both TLS endpoints are live.
|||
cancelRoundTrip : TLSContext TLSClient -> TLSContext TLSServer -> TestAsync ()
cancelRoundTrip client server =
  bracket (socketnb AF_INET SOCK_STREAM)
    (\listener => do
      bind listener (IP4 [127, 0, 0, 1] 0)
      listen listener 8
      addr <- getsockname listener
      _ <- duplexTLS
        (bracket (acceptnb listener)
          (\peer => withAsyncServer server peer expectTruncation)
          close')
        (bracket (socketnb AF_INET SOCK_STREAM)
          (\sock => do
            connectnb sock addr
            withAsyncClient client sock (PeerDNS "tls.example.test") cancelRead)
          close')
      pure ())
    close'

||| Scope exit invalidates escaped handles and waits for pending leases.
||| The caller still joins the detached test fiber and owns its buffer.
|||
closePending : TLSContext TLSClient -> Socket AF_INET -> TestAsync ()
closePending client sock =
  bracket (the (TestAsync (CArrayS World 23 Bits8)) (allocTest 23))
    (\out => do
      (escaped, f) <- withAsyncClient client sock (PeerDNS "tls.example.test") $
        \tls => do
          f <- start (the (TestAsync Bits64) (readAsyncTLS tls out 23))
          sleep 20.ms
          pure (tls, f)
      result <- join f
      case result of
        Error _ => pure ()
        _ => throw UnreportedFailure
      rc <- attempt (the (TestAsync Bits64) (readAsyncTLS escaped out 23))
      case rc of
        Left (Here ResourceClosed) => pure ()
        _ => throw UnreportedFailure)
    (lift1 . frees1)

||| Verify the close admission gate over loopback TCP.
|||
closeRoundTrip : TLSContext TLSClient -> TLSContext TLSServer -> TestAsync ()
closeRoundTrip client server =
  bracket (socketnb AF_INET SOCK_STREAM)
    (\listener => do
      bind listener (IP4 [127, 0, 0, 1] 0)
      listen listener 8
      addr <- getsockname listener
      _ <- duplexTLS
        (bracket (acceptnb listener)
          (\peer => withAsyncServer server peer expectTruncation)
          close')
        (bracket (socketnb AF_INET SOCK_STREAM)
          (\sock => connectnb sock addr >> closePending client sock)
          close')
      pure ())
    close'

||| Retire a suspended application read, then finish the TLS close exchange.
||| Late authenticated data arrives after retirement and must be discarded.
||| The peer does not initiate shutdown until the canceled read has retired.
|||
retireRoundTrip : TLSContext TLSClient -> TLSContext TLSServer -> TestAsync ()
retireRoundTrip client server = do
  retired <- lift1 deferred1
  written <- lift1 deferred1
  bracket (socketnb AF_INET SOCK_STREAM)
    (\listener => do
      bind listener (IP4 [127, 0, 0, 1] 0)
      listen listener 8
      addr <- getsockname listener
      _ <- duplexTLS
        (bracket (acceptnb listener)
          (\peer => withAsyncServer server peer $ \tls => do
            await retired
            bracket (the (TestAsync (CArrayS World 13 Bits8)) (allocTest 13))
              (\buf => do
                lift1 (writeList (Data.List.replicate 13 7) buf)
                sent <- writeAsyncTLS tls buf 13
                ensure (sent == 13)
                lift1 (putDeferred1 written ())
                shutdownAsyncTLS tls)
              (lift1 . frees1))
          close')
        (bracket (socketnb AF_INET SOCK_STREAM)
          (\sock => do
            connectnb sock addr
            withAsyncClient client sock (PeerDNS "tls.example.test") $ \tls =>
              bracket (the (TestAsync (CArrayS World 13 Bits8)) (allocTest 13))
                (\buf => do
                  bracket (start (the (TestAsync Bits64)
                    (readAsyncTLSUntilShutdown tls buf 13)))
                    (\f => sleep 20.ms >> cancel f) cancel
                  rc <- attempt (the (TestAsync Bits64) (readAsyncTLS tls buf 13))
                  case rc of
                    Left (Here InvalidArgument) => pure ()
                    _ => throw UnreportedFailure
                  lift1 (putDeferred1 retired ())
                  await written
                  shutdownAsyncTLS tls)
                (lift1 . frees1))
          close')
      pure ())
    close'

||| Run the concurrent socket smoke tests using the POSIX event loop.
|||
export
asyncChecks : IO ()
asyncChecks = simpleApp $ do
  result <- attempt $ the (TestAsync ()) $
    withContextM $ \lib =>
      withTLSContextM lib (ClientTLS TLS13Only) $ \client =>
        withTLSContextM lib (ServerTLS TLS13Only NoClientAuth) $ \server => do
          configure lib client server
          roundTrip client server
          cancelRoundTrip client server
          closeRoundTrip client server
          retireRoundTrip client server
  case result of
    Right () => pure ()
    Left (Here e) => liftIO (putStrLn ("FAILED: asynchronous TLS: " ++ show e) >> exitFailure)
    Left (There (Here e)) => liftIO (putStrLn ("FAILED: POSIX: " ++ show e) >> exitFailure)
