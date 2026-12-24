module System.OpenSSL.TLS

import Control.Monad.MCancel
import Data.Linear.ELift1
import Crypto.OpenSSL.Encoding
import Crypto.OpenSSL.PKey
import Crypto.OpenSSL.X509
import Data.C.Array
import Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Error
import System.OpenSSL.Internal.Resource
import System.OpenSSL.Prim

%default total

||| Connections are statically distinguished by their local role.
|||
public export
data TLSRole = TLSClient | TLSServer

||| TLS 1.3, TLS 1.2/1.3, or explicit TLS 1.2 compatibility.
|||
public export
data TLSVersionPolicy = TLS13Only | TLS12And13 | TLS12Only

||| A server may optionally require a verified client certificate.
|||
public export
data ClientAuth = NoClientAuth | RequireClientAuth

||| Select a TLS version policy and, for servers, a client authentication
||| policy.
|||
public export
data TLSConfig : TLSRole -> Type where
  ClientTLS : TLSVersionPolicy -> TLSConfig TLSClient
  ServerTLS : TLSVersionPolicy -> ClientAuth -> TLSConfig TLSServer

||| Encode the TLS version policy for the native shim.
|||
versionFlag : TLSVersionPolicy -> Int
versionFlag TLS13Only = 0
versionFlag TLS12And13 = 1
versionFlag TLS12Only = 2

||| Encode the TLS role, authentication policy and version policy.
|||
configFlags : TLSConfig role -> (Int, Int)
configFlags (ClientTLS v) = (0, versionFlag v)
configFlags (ServerTLS v NoClientAuth) = (1, versionFlag v)
configFlags (ServerTLS v RequireClientAuth) = (2, versionFlag v)

||| Client reference identity. DNS names must be ASCII A-labels.
||| DNS identity also configures SNI. IP addresses do not send SNI.
|||
public export
data PeerIdentity = PeerDNS String | PeerIP String

||| Translate a reference identity into its native flag and string.
|||
identityArgs : PeerIdentity -> (Int, String)
identityArgs (PeerDNS name) = (1, name)
identityArgs (PeerIP addr) = (2, addr)

||| Scoped SSL_CTX. Configuration becomes immutable on first connection.
|||
export
data TLSContext : TLSRole -> Type where
  MkTLSContext : LibraryContext World -> Resource World -> TLSContext role

||| Scoped SSL with bounded memory BIO transport. Sequential use only.
|||
export
data TLSConnection : TLSRole -> Type where
  MkTLSConnection : TLSContext role -> Resource World -> TLSConnection role

||| Release the native TLS context and its configuration.
|||
releaseContext : AnyPtr -> F1 World (Either OpenSSLError ())
releaseContext p t =
  let () # t := ffi (prim__tlsContextFree p) t in Right () # t

||| Release the native TLS connection and its transport resources.
|||
releaseConnection : AnyPtr -> F1 World (Either OpenSSLError ())
releaseConnection p t =
  let () # t := ffi (prim__tlsConnectionFree p) t in Right () # t

||| Borrow a TLS context pointer while the owning library context is live.
||| Never retain, free or share the pointer outside the resource scope.
|||
export
unsafeWithTLSContextPtr : TLSContext role
                 -> (AnyPtr -> F1 World (Either OpenSSLError a))
                 -> F1 World (Either OpenSSLError a)
unsafeWithTLSContextPtr (MkTLSContext ctx r) use =
  unsafeWithContextPtr ctx $ \_ => withLive r use

||| Borrow a TLS connection pointer while its parent contexts are live.
|||
withTLSConnectionPtr : TLSConnection role
                    -> (AnyPtr -> F1 World (Either OpenSSLError a))
                    -> F1 World (Either OpenSSLError a)
withTLSConnectionPtr (MkTLSConnection ctx r) use =
  unsafeWithTLSContextPtr ctx $ \_ => withLive r use

||| Allocate a context with strict verification, modern protocol versions,
||| no early data, compression, renegotiation or session resumption.
|||
export
withTLSContext : LibraryContext World -> TLSConfig role
              -> (TLSContext role -> F1 World (Either OpenSSLError a))
              -> F1 World (Either OpenSSLError a)
withTLSContext ctx config use = unsafeWithContextPtr ctx $ \p =>
  let (r, v) = configFlags config in
  withResource (prim__tlsContextNew p r v) releaseContext
    (\res => use (MkTLSContext ctx res))

||| Scope a TLS context in a cancellation-aware computation.
||| The enclosing library context and all child scopes must remain live.
|||
export
withTLSContextM : MCancel f => ELift1 World f => Has OpenSSLError es
               => LibraryContext World -> TLSConfig role
               -> (TLSContext role -> f es a)
               -> f es a
withTLSContextM ctx config use =
  bracket
    (eliftEither (unsafeWithContextPtr ctx $ \p =>
       let (r, v) = configFlags config in
         \t => let res # t := acquireResource
                                 (prim__tlsContextNew p r v) t
                 in map (MkTLSContext ctx) res # t))
    use (\(MkTLSContext _ r) => lift1 (\t =>
      let _ # t := releaseResource r releaseContext t in () # t))

||| Attach a trust store from the same library context. This freezes
||| the store permanently and retains it independently of its scope.
||| Required for clients and mutual-TLS servers.
|||
export
setTLSTrust : TLSContext role -> TrustStore
           -> F1 World (Either OpenSSLError ())
setTLSTrust ctx store = unsafeWithTLSContextPtr ctx $ \p =>
  unsafeWithTrustStorePtr store $ \q => statusResult (prim__tlsTrust p q)

||| Configure the local certificate, matching private key and chain.
||| The chain contains intermediates, not the leaf or trust anchors.
||| Install once, before the first connection. Required for servers,
||| optional for clients using mutual TLS.
|||
export
setTLSIdentity : TLSContext role -> Certificate -> PrivateKey alg
              -> CertificateChain -> F1 World (Either OpenSSLError ())
setTLSIdentity ctx cert key chain = unsafeWithTLSContextPtr ctx $ \p =>
  unsafeWithCertificatePtr cert $ \q =>
    unsafeWithPrivateKeyPtr key $ \k =>
      unsafeWithCertificateChainPtr chain $ \ch =>
        statusResult (prim__tlsIdentity p q k ch)

||| Set a nonempty ALPN wire vector (length byte followed by protocol
||| bytes). The server selects its most preferred common protocol.
||| A configured connection requires successful ALPN negotiation.
|||
export
setTLSALPN : {n : Nat} -> TLSContext role -> CArray World n Bits8
          -> Bits64 -> F1 World (Either OpenSSLError ())
setTLSALPN ctx protocols len t =
  if len == 0 || n > 4294967295 || len > cast n then Left InvalidArgument # t
  else unsafeWithTLSContextPtr ctx (\p => statusResult
    (prim__tlsALPN p (unsafeUnwrap protocols) len)) t

||| Scope a client connection. Trust and a nonempty DNS/IP identity
||| are mandatory. No transport I/O occurs until the caller drives it.
|||
export
withClientConnection : TLSContext TLSClient -> PeerIdentity
                    -> (TLSConnection TLSClient ->
                        F1 World (Either OpenSSLError a))
                    -> F1 World (Either OpenSSLError a)
withClientConnection ctx identity use t =
  let (kind, name) = identityArgs identity in
  if any (== '\0') (unpack name) then Left InvalidArgument # t
  else unsafeWithTLSContextPtr ctx (\p =>
    withResource (prim__tlsConnectionNew p kind name) releaseConnection
      (\r => use (MkTLSConnection ctx r))) t

||| Scope a server connection. Its SSL_CTX must have a local identity.
|||
export
withServerConnection : TLSContext TLSServer
                    -> (TLSConnection TLSServer ->
                        F1 World (Either OpenSSLError a))
                    -> F1 World (Either OpenSSLError a)
withServerConnection ctx use = unsafeWithTLSContextPtr ctx $ \p =>
  withResource (prim__tlsConnectionNew p 0 "") releaseConnection
    (\r => use (MkTLSConnection ctx r))

||| Nonblocking result. WANT means pump ciphertext and retry the same
||| operation. PeerClosed means a received close_notify, not TCP EOF.
||| CloseSent is the first half of the shutdown exchange.
|||
public export
data TLSProgress a = Complete a | WantRead | WantWrite
                   | PeerClosed | CloseSent

||| Decode native TLS progress sentinels or convert the completed value.
|||
decodeProgress : (Bits64 -> a) -> Bits64 -> TLSProgress a
decodeProgress f n =
  if n == 18446744073709551615 then WantRead
  else if n == 18446744073709551614 then WantWrite
  else if n == 18446744073709551613 then PeerClosed
  else if n == 18446744073709551612 then CloseSent
  else Complete (f n)

||| Consume a native TLS result and decode the captured status and progress.
|||
progressResult : (Bits64 -> a) -> PrimIO AnyPtr
              -> F1 World (Either OpenSSLError (TLSProgress a))
progressResult f act t =
  let r # t := numberResult act t
   in map (decodeProgress f) r # t

||| Drive one TLS handshake step. No plaintext is permitted until
||| completion under the configured authentication policy.
|||
export
handshakeTLS : TLSConnection role
            -> F1 World (Either OpenSSLError (TLSProgress ()))
handshakeTLS c = withTLSConnectionPtr c $ \p =>
  progressResult (const ()) (prim__tlsHandshake p)

||| Write a nonempty prefix of up to 16384 plaintext bytes.
||| The shim owns a scrubbed staging copy. If WANT is returned, call
||| resumeTLSWrite, not writeTLS again.
|||
export
writeTLS : {n : Nat} -> TLSConnection role -> PrimCArray World b n Bits8
        -> Bits64 -> F1 World (Either OpenSSLError (TLSProgress Bits64))
writeTLS c src len t =
  if n > 4294967295 || len == 0 || len > cast n || len > 16384
    then Left InvalidArgument # t
  else withTLSConnectionPtr c (\p => progressResult id
    (prim__tlsWrite p (unsafeUnwrap src) len)) t

||| Resume a pending plaintext write with its original staged bytes.
|||
export
resumeTLSWrite : TLSConnection role
              -> F1 World (Either OpenSSLError (TLSProgress Bits64))
resumeTLSWrite c = withTLSConnectionPtr c $ \p =>
  progressResult id (prim__tlsResumeWrite p)

||| Read up to the specified nonzero capacity (at most 16384).
||| On WANT retry with the same capacity. The output array may change.
||| The destination is unchanged on WANT or failure.
|||
export
readTLS : {n : Nat} -> TLSConnection role -> CArrayS World n Bits8
       -> Bits64 -> F1 World (Either OpenSSLError (TLSProgress Bits64))
readTLS c dst cap t =
  if n > 4294967295 || cap == 0 || cap > cast n || cap > 16384
    then Left InvalidArgument # t
  else withTLSConnectionPtr c (\p => progressResult id
    (prim__tlsRead p (unsafeUnwrap dst) cap)) t

||| Available bytes in the bounded input transport buffer.
|||
export
tlsFeedCapacity : TLSConnection role -> F1 World (Either OpenSSLError Bits64)
tlsFeedCapacity c = withTLSConnectionPtr c $ \p =>
  numberResult (prim__tlsFeedCapacity p)

||| Feed a ciphertext slice. A partial or zero count means retain the
||| unconsumed suffix and retry once the TLS operation makes progress.
|||
export
feedCiphertext : {n : Nat} -> TLSConnection role -> CArray World n Bits8
              -> (offset, len : Bits64)
              -> F1 World (Either OpenSSLError Bits64)
feedCiphertext c src off len t =
  if n > 4294967295 || off > cast n || len > cast n - off
    then Left InvalidArgument # t
  else withTLSConnectionPtr c (\p => numberResult
    (prim__tlsFeedAt p (unsafeUnwrap src) (cast n) off len)) t

||| Drain ciphertext into the specified prefix capacity. Zero means
||| nothing currently queued, not that the connection has closed.
|||
export
drainCiphertext : {n : Nat} -> TLSConnection role -> CArray World n Bits8
               -> Bits64 -> F1 World (Either OpenSSLError Bits64)
drainCiphertext c dst cap t =
  if n > 4294967295 || cap > cast n then Left InvalidArgument # t
  else withTLSConnectionPtr c (\p => numberResult
    (prim__tlsDrain p (unsafeUnwrap dst) cap)) t

||| Signal real transport EOF after all received ciphertext was fed.
||| Does not imply a TLS close_notify. Truncation remains an error.
|||
export
tlsInputEOF : TLSConnection role -> F1 World (Either OpenSSLError ())
tlsInputEOF c = withTLSConnectionPtr c $ \p =>
  statusResult (prim__tlsInputEOF p)

||| Drive two-way close_notify. Drain pending ciphertext even after
||| completion. Scope exit frees resources but does not send an alert.
|||
export
shutdownTLS : TLSConnection role
           -> F1 World (Either OpenSSLError (TLSProgress ()))
shutdownTLS c = withTLSConnectionPtr c $ \p =>
  progressResult (const ()) (prim__tlsShutdown p)

||| Negotiated protocol information returned as an occupied byte prefix.
|||
public export
data TLSInfo = ProtocolVersion | CipherSuite | NegotiatedALPN

||| Encode the requested TLS negotiation information field.
|||
infoFlag : TLSInfo -> Int
infoFlag ProtocolVersion = 0
infoFlag CipherSuite = 1
infoFlag NegotiatedALPN = 2

||| Write the negotiated information into an array and return its occupied
||| length.
|||
export
tlsInfo : {n : Nat} -> TLSConnection role -> TLSInfo -> CArray World n Bits8
       -> F1 World (Either OpenSSLError Bits64)
tlsInfo c fld dst t =
  if n > 4294967295 then Left LengthOverflow # t
  else withTLSConnectionPtr c (\p => numberResult
    (prim__tlsInfo p (infoFlag fld) (unsafeUnwrap dst) (cast n))) t

||| Export the established peer's leaf certificate as DER or PEM.
||| A server without client authentication has no required peer cert.
|||
export
tlsPeerCertificate : {n : Nat} -> TLSConnection role -> EncodingFormat
                  -> CArray World n Bits8
                  -> F1 World (Either OpenSSLError Bits64)
tlsPeerCertificate c fmt out t =
  if n > 4294967295 then Left LengthOverflow # t
  else withTLSConnectionPtr c (\p => numberResult
    (prim__tlsPeerCert p (encodingFlag fmt) (unsafeUnwrap out) (cast n))) t

||| Verification diagnostic after handshake completion or fatal failure.
||| Zero alone does not imply a successful handshake.
|||
export
tlsVerifyCode : TLSConnection role -> F1 World (Either OpenSSLError Bits64)
tlsVerifyCode c = withTLSConnectionPtr c $ \p =>
  numberResult (prim__tlsVerifyCode p)
