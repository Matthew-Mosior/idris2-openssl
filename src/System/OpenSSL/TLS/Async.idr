module System.OpenSSL.TLS.Async

import Data.C.Array
import Data.Linear.Ref1
import Data.Linear.Deferred
import IO.Async
import IO.Async.BQueue
import IO.Async.Posix
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Error
import System.OpenSSL.Internal.Resource
import System.OpenSSL.Prim
import System.OpenSSL.TLS

%default total

||| A scope-owned connected TLS socket with one independent read and write
||| request. All protocol I/O is serialized by its native driver.
||| Child fibers must be canceled and joined before leaving the scope.
|||
export
data AsyncTLS : TLSRole -> Type where
  MkAsyncTLS : Resource World -> Ref World (Bool, Nat)
            -> Once World () -> AsyncTLS role

||| Release the driver after stopping and joining its worker.
|||
releaseSocket : AnyPtr -> F1 World (Either OpenSSLError ())
releaseSocket p t =
  let () # t := ffi (prim__socketFree p) t in Right () # t

||| Borrow the live driver for a synchronous native operation.
|||
withSocketPtr : AsyncTLS role
             -> (AnyPtr -> F1 World (Either OpenSSLError a))
             -> F1 World (Either OpenSSLError a)
withSocketPtr (MkAsyncTLS r _ _) = withLive r

||| Admit a native operation only while the scope is open.
||| The atomic count includes suspended completion descriptor waits.
|||
enter : AsyncTLS role -> F1 World Bool
enter (MkAsyncTLS _ gate _) = casupdate1 gate $ \(active, n) =>
  if active then ((True, S n), True) else ((False, n), False)

||| Drop an operation lease and wake scope cleanup after the last lease.
|||
leave : AsyncTLS role -> F1' World
leave (MkAsyncTLS _ gate idle) t =
  let done # t := casupdate1 gate (\(active, n) =>
        let k = pred n in ((active, k), not active && k == 0)) t
   in if done then putOnce1 idle () t else () # t

||| Run an operation with a lease that keeps the driver and its completion
||| descriptors live until all native calls and poll registrations finish.
|||
withLease : Has OpenSSLError es => AsyncTLS role
         -> Async e es a -> Async e es a
withLease c act = bracket
  (do ok <- lift1 (enter c)
      if ok then pure () else throw ResourceClosed)
  (const act)
  (const (lift1 (leave c)))

||| Request native termination while already holding a lease, or from the
||| exclusive closing scope before it releases the native handle.
|||
abortRaw : AsyncTLS role -> Async e es ()
abortRaw c = lift1 $ \t =>
  let _ # t := withSocketPtr c (\p, t =>
        let () # t := ffi (prim__socketAbort p) t in Right () # t) t
   in () # t

||| Abort the whole stream. Pending operations will wake and fail.
||| Cancellation of an in-flight write cannot establish a delivery count.
|||
export
abortTLS : AsyncTLS role -> Async e es ()
abortTLS c = uncancelable $ \_ => do
  ok <- lift1 (enter c)
  if ok then guarantee (abortRaw c) (lift1 (leave c)) else pure ()

||| Close admissions, abort the driver, and await all active operations
||| before joining the worker and freeing its descriptors.
|||
closeSocket : AsyncTLS role -> Async e [] ()
closeSocket c@(MkAsyncTLS r gate idle) = do
  empty <- lift1 (casupdate1 gate (\(_, n) => ((False, n), n == 0)))
  abortRaw c
  if empty then pure () else awaitOnce idle
  lift1 (\t => let _ # t := releaseResource r releaseSocket t in () # t)

||| Retire a read after its canceled poll registration has been removed.
||| The native driver rejects further application I/O after retirement.
|||
retireReadRaw : AsyncTLS role -> Async e es ()
retireReadRaw c = lift1 $ \t =>
  let _ # t := withSocketPtr c (\p, t =>
        let () # t := ffi (prim__socketRetireRead p) t in Right () # t) t
   in () # t

||| Submit one request. Mask submission and result collection, but allow
||| cancellation during the readiness wait. Errors and ordinary cancellation
||| abort the connection. A terminal read may instead retire application I/O.
|||
request : PollH e => Has Errno es => Has OpenSSLError es
       => AsyncTLS role -> Bool -> Int -> (AnyPtr -> AnyPtr) -> Bits64
       -> Async e es Bits64
request c retire kind ptr len = withLease c $ uncancelable $ \restore => do
  fd <- eliftEither $ withSocketPtr c $ \p =>
    numberResult (prim__socketSubmit p kind (ptr p) len)
  guaranteeCase
    (do ready <- restore (poll (MkFd (cast fd)) POLLIN)
        if hasEvent ready POLLIN
          then eliftEither $ withSocketPtr c $ \p =>
            numberResult (prim__socketTake p kind (ptr p) len)
          else throw UnreportedFailure)
    (\case
      Succeeded _ => pure ()
      Canceled => if retire then retireReadRaw c else abortRaw c
      Error _ => abortRaw c)

||| Scope a connected socket driver and complete authentication before
||| invoking the callback. The socket is duplicated, then exclusively used
||| for TLS. The caller still owns and must close the original descriptor.
|||
withSocket : PollH e => Has Errno es => Has OpenSSLError es
          => TLSContext role -> Int -> String -> Fd
          -> (AsyncTLS role -> Async e es a) -> Async e es a
withSocket ctx kind name fd use =
  if fd.fd > 2147483647 || any (== '\0') (unpack name)
    then throw InvalidArgument
    else bracket
      (eliftEither $ unsafeWithTLSContextPtr ctx $ \p, t =>
        let r # t := acquireResource
                      (prim__socketNew p kind name (cast fd.fd)) t
         in case r of
              Left err => Left err # t
              Right res =>
                let gate # t := ref1 (True, the Nat 0) t
                    idle # t := once1 t
                 in Right (MkAsyncTLS res gate idle) # t)
      (\c => do
        _ <- request c False 0 id 0
        use c)
      closeSocket

||| Establish verified client TLS over an already connected stream socket.
||| Use a trusted DNS or IP reference identity, not one taken from the peer.
|||
export
withAsyncClient : PollH e => Has Errno es => Has OpenSSLError es
               => FileDesc sockTy => TLSContext TLSClient -> sockTy -> PeerIdentity
               -> (AsyncTLS TLSClient -> Async e es a) -> Async e es a
withAsyncClient ctx fd (PeerDNS name) = withSocket ctx 1 name (cast fd)
withAsyncClient ctx fd (PeerIP addr) = withSocket ctx 2 addr (cast fd)

||| Accept TLS over an already accepted stream socket.
|||
export
withAsyncServer : PollH e => Has Errno es => Has OpenSSLError es
               => FileDesc sockTy => TLSContext TLSServer -> sockTy
               -> (AsyncTLS TLSServer -> Async e es a) -> Async e es a
withAsyncServer ctx fd = withSocket ctx 0 "" (cast fd)

||| Read up to 16 KiB into a caller-owned scrubbable destination.
||| Zero means an authenticated peer close alert, never raw transport EOF.
||| Only one read may be outstanding, concurrently with one write.
|||
export
readAsyncTLS : {n : Nat} -> PollH e => Has Errno es => Has OpenSSLError es
            => AsyncTLS role -> CArrayS World n Bits8 -> Bits64
            -> Async e es Bits64
readAsyncTLS c out cap =
  if n > 4294967295 || cap == 0 || cap > cast n || cap > 16384
    then throw InvalidArgument
    else request c False 1 (const (unsafeUnwrap out)) cap

||| Read for a protocol driver whose reader is canceled only at scope exit.
||| Cancellation permanently retires application I/O instead of immediately
||| aborting TLS, so the owner may attempt shutdownAsyncTLS after joining
||| all I/O fibers. Unread data can be discarded, and unsafe SSL retry states
||| abort the socket. Never use this to cancel a read and then resume I/O.
|||
export
readAsyncTLSUntilShutdown : {n : Nat} -> PollH e => Has Errno es
                        => Has OpenSSLError es
                        => AsyncTLS role -> CArrayS World n Bits8 -> Bits64
                        -> Async e es Bits64
readAsyncTLSUntilShutdown c out cap =
  if n > 4294967295 || cap == 0 || cap > cast n || cap > 16384
    then throw InvalidArgument
    else request c True 1 (const (unsafeUnwrap out)) cap

||| Accept up to 16 KiB of plaintext into TLS, using owned retry storage.
||| Completion means TLS accepted the bytes, not peer delivery.
||| Only one write may be outstanding, concurrently with one read.
|||
export
writeAsyncTLS : {n : Nat} -> PollH e => Has Errno es => Has OpenSSLError es
             => AsyncTLS role -> PrimCArray World b n Bits8 -> Bits64
             -> Async e es Bits64
writeAsyncTLS c src len =
  if n > 4294967295 || len == 0 || len > cast n || len > 16384
    then throw InvalidArgument
    else request c False 2 (const (unsafeUnwrap src)) len

||| Complete the two-way TLS close alert exchange and flush its output.
||| Both application I/O fibers must have completed before this operation.
||| After terminal read retirement, authenticated in-flight plaintext is
||| discarded while waiting for the peer close alert. Bound the shutdown.
||| Ordinary shutdown without terminal read retirement is unchanged.
|||
export
shutdownAsyncTLS : PollH e => Has Errno es => Has OpenSSLError es
                => AsyncTLS role -> Async e es ()
shutdownAsyncTLS c = ignore (request c False 3 id 0)

||| Retrieve negotiated protocol version, cipher suite or ALPN bytes.
|||
export
asyncTLSInfo : {n : Nat} -> Has OpenSSLError es => AsyncTLS role -> TLSInfo
            -> CArray World n Bits8 -> Async e es Bits64
asyncTLSInfo c field out =
  if n > 4294967295 then throw LengthOverflow
  else withLease c $ eliftEither $ withSocketPtr c $ \p =>
    numberResult (prim__socketInfo p (flag field) (unsafeUnwrap out) (cast n))
  where
    ||| Translate the TLS information field to its native flag.
    |||
    flag : TLSInfo -> Int
    flag ProtocolVersion = 0
    flag CipherSuite = 1
    flag NegotiatedALPN = 2

||| Recover a child result, propagating errors and unexpected cancellation.
|||
childResult : Has OpenSSLError es => Outcome es a -> Async e es a
childResult (Succeeded x) = pure x
childResult (Error err) = fail err
childResult Canceled = throw ResourceClosed

||| Run reader and writer computations concurrently with structured cleanup.
||| If either fails or the parent cancels, both children are canceled and
||| joined before this combinator returns. Use inside the socket scope.
|||
export
duplexTLS : Has OpenSSLError es
         => Async e es a -> Async e es b -> Async e es (a, b)
duplexTLS reader writer = do
  done <- bqueueOf (Either (Outcome es a) (Outcome es b)) 2
  bracket
    (start (guaranteeCase reader (enqueue done . Left)))
    (\_ => bracket
      (start (guaranteeCase writer (enqueue done . Right)))
      (\_ => do
        first <- dequeue done
        case first of
          Left x => do
            a <- childResult x
            Right y <- dequeue done | Left _ => throw UnreportedFailure
            b <- childResult y
            pure (a, b)
          Right y => do
            b <- childResult y
            Left x <- dequeue done | Right _ => throw UnreportedFailure
            a <- childResult x
            pure (a, b))
      cancel)
    cancel
