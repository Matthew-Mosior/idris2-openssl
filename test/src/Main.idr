module Main

import Crypto.OpenSSL
import Fixtures
import Data.C.Array
import Data.C.Deref
import Data.C.SizeOf
import Data.Linear.Ref1
import System
import AsyncChecks

%default covering

||| Report the label and terminate the test executable when a check fails.
|||
check : String -> Bool -> IO ()
check label True = pure ()
check label False = do
  putStrLn ("FAILED: " ++ label)
  exitFailure

||| Recognize a successful OpenSSL operation returning unit.
|||
isSuccess : Either OpenSSLError () -> Bool
isSuccess (Right ()) = True
isSuccess _ = False

||| Exercise scrubbable arrays without transferring their ownership.
|||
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
    ||| Recognize a successful comparison that returned True.
    |||
    isTrue : Either OpenSSLError Bool -> Bool
    isTrue (Right True) = True
    isTrue _ = False

    ||| Recognize a successful comparison that returned False.
    |||
    isFalse : Either OpenSSLError Bool -> Bool
    isFalse (Right False) = True
    isFalse _ = False

||| Check that finalizing an escaped digest handle reports ResourceClosed.
|||
checkClosedDigest :
     Either OpenSSLError (DigestContext 32)
  -> CArray World 32 Bits8
  -> F1 World Bool
checkClosedDigest (Left _) _ t = False # t
checkClosedDigest (Right d) out t =
  let res # t := finalDigest d out t
   in case res of
        Left ResourceClosed => True # t
        _                   => False # t

||| Exercise the high-level digest API and escaped-handle rejection.
|||
phase2DigestChecks : F1 World (List (String, Bool))
phase2DigestChecks t =
  let msg # t := the (F1 World (CArrayS World 3 Bits8)) (calloc1 Bits8 3) t
      out # t := the (F1 World (CArray World 32 Bits8)) (calloc1 Bits8 32) t
      () # t := Data.C.Array.set msg FZ 97 t
      () # t := Data.C.Array.set msg (FS FZ) 98 t
      () # t := Data.C.Array.set msg (FS (FS FZ)) 99 t
      rc # t := withContext (\ctx => digest ctx SHA256 msg out) t
      first # t := Data.C.Array.get out FZ t
      escaped # t := withContext (\ctx =>
        withDigest ctx SHA256 (\d, t => Right d # t)) t
      closed # t := checkClosedDigest escaped out t
      () # t := frees1 msg t
      () # t := free1 out t
   in [("SHA256 digest", isSuccess rc && first == 0xba),
       ("escaped digest rejected", closed)] # t

||| Compare a computed tag with a matching and a tampered tag.
|||
phase2MACChecks : F1 World (List (String, Bool))
phase2MACChecks t =
  let msg # t := the (F1 World (CArrayS World 3 Bits8)) (calloc1 Bits8 3) t
      tag # t := the (F1 World (CArray World 32 Bits8)) (calloc1 Bits8 32) t
      result # t := withContext (\ctx => withSecret 32 ClearedMemory $ \key, t =>
        let rc # t := mac ctx HMAC_SHA256 key msg tag t in
          case rc of
            Left e => Left e # t
            Right () =>
              let yes # t := verifyMAC ctx HMAC_SHA256 key msg tag t
                  first # t := Data.C.Array.get tag FZ t
                  () # t := Data.C.Array.set tag FZ (first + 1) t
                  no # t := verifyMAC ctx HMAC_SHA256 key msg tag t
               in case (yes, no) of
                    (Right True, Right False) => Right True # t
                    _ => Right False # t) t
      () # t := frees1 msg t
      () # t := free1 tag t
   in [("HMAC constant-time verification", case result of
          Right True => True
          _ => False)] # t

||| Exercise AEAD authentication before writing caller-owned plaintext.
|||
phase2CipherChecks : F1 World (List (String, Bool))
phase2CipherChecks t =
  let nonce # t := the (F1 World (CArray World 12 Bits8)) (calloc1 Bits8 12) t
      aad # t := the (F1 World (CArray World 3 Bits8)) (calloc1 Bits8 3) t
      plain # t := the (F1 World (CArrayS World 16 Bits8)) (calloc1 Bits8 16) t
      cipher # t := the (F1 World (CArray World 16 Bits8)) (calloc1 Bits8 16) t
      tag # t := the (F1 World (CArray World 16 Bits8)) (calloc1 Bits8 16) t
      out # t := the (F1 World (CArrayS World 16 Bits8)) (calloc1 Bits8 16) t
      result # t := withContext (\ctx => withSecret 32 ClearedMemory $ \key, t =>
        let enc # t := encryptAEAD ctx AES256GCM key nonce aad plain cipher tag t in
          case enc of
            Left e => Left e # t
            Right () =>
              let dec # t := decryptAEAD ctx AES256GCM key nonce aad cipher tag out t
                  equal # t := constantTimeEqualS plain out t
                  first # t := Data.C.Array.get tag FZ t
                  () # t := Data.C.Array.set tag FZ (first + 1) t
                  () # t := Data.C.Array.set out FZ 0xa5 t
                  bad # t := decryptAEAD ctx AES256GCM key nonce aad cipher tag out t
                  unchanged # t := Data.C.Array.get out FZ t
               in case (dec, equal, bad) of
                    (Right (), Right True, Left _) => Right (unchanged == 0xa5) # t
                    _ => Right False # t) t
      () # t := free1 nonce t
      () # t := free1 aad t
      () # t := frees1 plain t
      () # t := free1 cipher t
      () # t := free1 tag t
      () # t := frees1 out t
   in [("AEAD round trip and tamper rejection", case result of
          Right True => True
          _ => False)] # t

||| Derive twice into separate managed buffers and compare the results.
|||
phase2KDFChecks : F1 World (List (String, Bool))
phase2KDFChecks t =
  let salt # t := the (F1 World (CArray World 16 Bits8)) (calloc1 Bits8 16) t
      info # t := the (F1 World (CArray World 3 Bits8)) (calloc1 Bits8 3) t
      res # t := withContext (\ctx => withSecret 32 ClearedMemory $ \key =>
        withSecret 32 ClearedMemory $ \a => withSecret 32 ClearedMemory $ \b, t =>
          let ra # t := hkdf ctx KDF_SHA256 key salt info a t
              rb # t := hkdf ctx KDF_SHA256 key salt info b t
           in case (ra, rb) of
                (Right (), Right ()) => secretEqual a b t
                (Left e, _) => Left e # t
                (_, Left e) => Left e # t) t
      () # t := free1 salt t
      () # t := free1 info t
   in [("HKDF managed output", case res of
          Right True => True
          _ => False)] # t

||| Recognize an OpenSSL operation that successfully returned True.
|||
isTrueResult : Either OpenSSLError Bool -> Bool
isTrueResult (Right True) = True
isTrueResult _ = False

||| Check that borrowing an escaped private key reports ResourceClosed.
|||
checkClosedKey : Either OpenSSLError (PrivateKey Ed25519) -> F1 World Bool
checkClosedKey (Left _) t = False # t
checkClosedKey (Right key) t =
  let result # t := withPublicKey key (\_, t => Right () # t) t
   in case result of
        Left ResourceClosed => True # t
        _ => False # t

||| Verify key invalidation independently of enclosing context closure.
|||
phase3ClosedChecks : F1 World (Either OpenSSLError Bool)
phase3ClosedChecks = withContext $ \ctx, t =>
  let escaped # t := withPrivateKey ctx Ed25519 (\key, t => Right key # t) t
      closed # t := checkClosedKey escaped t
   in Right closed # t

||| Exercise RSA-OAEP with managed plaintext and exact-length output.
|||
phase3OAEPChecks : F1 World Bool
phase3OAEPChecks t =
  let ct # t := the (F1 World (CArray World 256 Bits8)) (calloc1 Bits8 256) t
      result # t := withContext (\ctx =>
        withPrivateKey ctx RSA2048 $ \key =>
          withPublicKey key $ \pub =>
            withSecret 32 ClearedMemory $ \x =>
              withSecret 32 ClearedMemory $ \y, t =>
                let random # t := randomSecret x t
                    enc # t := encryptOAEP OAEP2048 pub x ct t
                    dec # t := decryptOAEP OAEP2048 key ct y t
                 in case (random, enc, dec) of
                      (Right (), Right (), Right ()) => secretEqual x y t
                      (Left e, _, _) => Left e # t
                      (_, Left e, _) => Left e # t
                      (_, _, Left e) => Left e # t) t
      () # t := free1 ct t
   in isTrueResult result # t

||| Exercise variable-length signature and public-key DER APIs.
|||
phase3SignChecks : F1 World (List (String, Bool))
phase3SignChecks t =
  let msg # t := the (F1 World (CArray World 3 Bits8)) (calloc1 Bits8 3) t
      sig # t := the (F1 World (CArray World 64 Bits8)) (calloc1 Bits8 64) t
      der # t := the (F1 World (CArray World 128 Bits8)) (calloc1 Bits8 128) t
      result # t := withContext (\ctx =>
        withPrivateKey ctx Ed25519 $ \key =>
          withPublicKey key $ \pub, t =>
            let sr # t := sign EdDSA25519 key msg sig t
                dr # t := exportPublicKey pub der t
             in case (sr, dr) of
                  (Right sl, Right dl) =>
                    withImportedPublicKey ctx Ed25519 der dl (\peer, t =>
                      let yes # t := verify EdDSA25519 peer msg sig sl t
                          () # t := Data.C.Array.set msg FZ 1 t
                          no # t := verify EdDSA25519 peer msg sig sl t
                       in case (yes, no) of
                            (Right True, Right False) => Right (sl == 64) # t
                            _ => Right False # t) t
                  (Left e, _) => Left e # t
                  (_, Left e) => Left e # t) t
      escaped # t := withContext (\ctx =>
        withPrivateKey ctx Ed25519 (\key, t => Right key # t)) t
      closed # t := checkClosedKey escaped t
      () # t := free1 msg t
      () # t := free1 sig t
      () # t := free1 der t
   in [("Ed25519 signing and DER import", isTrueResult result),
       ("escaped private key rejected", closed)] # t

||| Both peers must derive the same managed secret.
|||
phase3AgreementChecks : F1 World (Either OpenSSLError Bool)
phase3AgreementChecks = withContext $ \ctx =>
  withPrivateKey ctx X25519 $ \a =>
    withPrivateKey ctx X25519 $ \b =>
      withPublicKey a $ \ap =>
        withPublicKey b $ \bp =>
          withSecret 32 ClearedMemory $ \x =>
            withSecret 32 ClearedMemory $ \y, t =>
              let ra # t := deriveSharedSecret XDH25519 a bp x t
                  rb # t := deriveSharedSecret XDH25519 b ap y t
               in case (ra, rb) of
                    (Right (), Right ()) => secretEqual x y t
                    (Left e, _) => Left e # t
                    (_, Left e) => Left e # t

||| Exercise post-quantum encapsulation and implicit rejection.
|||
phase3KEMChecks : F1 World Bool
phase3KEMChecks t =
  let ct # t := the (F1 World (CArray World 1088 Bits8)) (calloc1 Bits8 1088) t
      result # t := withContext (\ctx =>
        withPrivateKey ctx MLKEM768 $ \key =>
          withPublicKey key $ \pub =>
            withSecret 32 ClearedMemory $ \x =>
              withSecret 32 ClearedMemory $ \y, t =>
                let a # t := encapsulate MLKEM_768 pub ct x t
                    b # t := decapsulate MLKEM_768 key ct y t
                 in case (a, b) of
                      (Right (), Right ()) =>
                        let eq # t := secretEqual x y t
                            v # t := Data.C.Array.get ct FZ t
                            () # t := Data.C.Array.set ct FZ (v + 1) t
                            bad # t := decapsulate MLKEM_768 key ct y t
                            neq # t := secretEqual x y t
                         in case (eq, bad, neq) of
                              (Right True, Right (), Right False) => Right True # t
                              _ => Right False # t
                      (Left e, _) => Left e # t
                      (_, Left e) => Left e # t) t
      () # t := free1 ct t
   in isTrueResult result # t

||| Sign with an imported clear or encrypted PKCS#8 private key.
|||
phase4EncodingChecks : F1 World Bool
phase4EncodingChecks t =
  let msg # t := the (F1 World (CArray World 3 Bits8)) (calloc1 Bits8 3) t
      sig # t := the (F1 World (CArray World 64 Bits8)) (calloc1 Bits8 64) t
      enc # t := the (F1 World (CArray World 1024 Bits8)) (calloc1 Bits8 1024) t
      result # t := withContext (\ctx =>
        withPrivateKey ctx Ed25519 $ \key =>
          withPublicKey key $ \pub =>
            withSecret 1024 ClearedMemory $ \clear =>
              withSecret 16 ClearedMemory $ \pass, t =>
                let c # t := exportPrivateKeyEncoded PEM key clear t
                    r # t := randomSecret pass t
                    e # t := exportEncryptedPrivateKey DER key pass 100000 enc t
                 in case (c, r, e) of
                      (Right cl, Right (), Right el) =>
                        withPrivateKeyEncoded ctx Ed25519 PEM clear cl (\k =>
                          withEncryptedPrivateKey ctx Ed25519 DER enc el pass
                            (\q, t =>
                              let a # t := sign EdDSA25519 k msg sig t
                                  b # t := sign EdDSA25519 q msg sig t
                               in case (a, b) of
                                    (Right _, Right n) =>
                                      verify EdDSA25519 pub msg sig n t
                                    _ => Right False # t)) t
                      _ => Right False # t) t
      () # t := free1 msg t
      () # t := free1 sig t
      () # t := free1 enc t
   in isTrueResult result # t

||| Recognize a successful certificate verification result.
|||
verified : Either OpenSSLError ValidationResult -> Bool
verified (Right Verified) = True
verified _ = False

||| Recognize a certificate verification rejection, not an operational error.
|||
rejected : Either OpenSSLError ValidationResult -> Bool
rejected (Right (Rejected _ _)) = True
rejected _ = False

||| Verify key liveness without allocating a second copy of the fixture.
|||
checkClosedCertificate : {n : Nat} -> LibraryContext World
                      -> CArray World n Bits8 -> Bits64
                      -> CArray World 32 Bits8
                      -> F1 World Bool
checkClosedCertificate ctx src len fp t =
  let escaped # t := withCertificate ctx DER src len
                        (\cert, t => Right cert # t) t
   in case escaped of
        Left _ => False # t
        Right cert =>
          let closed # t := certificateFingerprint cert fp t
           in case closed of
                Left ResourceClosed => True # t
                _ => False # t

||| Validate a TLS server certificate with explicit trust and SAN identity.
|||
phase4CertificateChecks : F1 World Bool
phase4CertificateChecks t =
  let root # t := the (F1 World (CArray World (length rootCertificate) Bits8))
                       (calloc1 Bits8 (length rootCertificate)) t
      leaf # t := the (F1 World (CArray World (length leafCertificate) Bits8))
                       (calloc1 Bits8 (length leafCertificate)) t
      () # t := writeList rootCertificate root t
      () # t := writeList leafCertificate leaf t
      pem # t := the (F1 World (CArray World 2048 Bits8)) (calloc1 Bits8 2048) t
      fp # t := the (F1 World (CArray World 32 Bits8)) (calloc1 Bits8 32) t
      result # t := withContext (\ctx =>
        withTrustStore ctx ExplicitTrust $ \store =>
          withCertificateChain ctx $ \chain =>
            withCertificate ctx DER leaf (cast (length leafCertificate)) $
              \cert, t =>
                let closed # t := checkClosedCertificate ctx leaf
                                    (cast (length leafCertificate)) fp t
                    untrusted # t := verifyCertificate store chain cert
                                       (ServerDNS "example.test") t
                    added # t := withCertificate ctx DER root
                      (cast (length rootCertificate)) (addTrustedCertificate store) t
                    good # t := verifyCertificate store chain cert
                                  (ServerDNS "example.test") t
                    ip # t := verifyCertificate store chain cert
                                (ServerIP "127.0.0.1") t
                    bad # t := verifyCertificate store chain cert
                                 (ServerDNS "wrong.test") t
                    f # t := certificateFingerprint cert fp t
                    pemLen # t := exportCertificate PEM cert pem t
                 in case (added, f, pemLen) of
                      (Right (), Right (), Right n) =>
                        withCertificate ctx PEM pem n (\copy, t =>
                          let v # t := verifyCertificate store chain copy
                                         (ServerDNS "example.test") t
                           in Right (closed && rejected untrusted && verified good &&
                                     verified ip && rejected bad && verified v) # t) t
                      _ => Right False # t) t
      () # t := free1 root t
      () # t := free1 leaf t
      () # t := free1 pem t
      () # t := free1 fp t
   in isTrueResult result # t

||| Pump a bounded amount of ciphertext without losing partial feeds.
|||
pumpTLS : Nat -> TLSConnection from -> TLSConnection to
       -> CArray World 4096 Bits8 -> Elin World [OpenSSLError] ()
pumpTLS Z _ _ _ = throw UnreportedFailure
pumpTLS (S k) src dst buf = do
  cap <- openssl (tlsFeedCapacity dst)
  n <- openssl (drainCiphertext src buf (min cap 4096))
  if n == 0 then pure () else do
    consumed <- openssl (feedCiphertext dst buf 0 n)
    if consumed == n then pumpTLS k src dst buf else throw UnreportedFailure

||| Recognize a completed TLS handshake.
|||
handshakeDone : TLSProgress () -> Bool
handshakeDone (Complete ()) = True
handshakeDone _ = False

||| Advance both TLS handshakes and pump ciphertext until completion or fuel
||| exhaustion.
|||
driveTLS : Nat -> Bool -> Bool -> TLSConnection TLSClient
        -> TLSConnection TLSServer -> CArray World 4096 Bits8
        -> Elin World [OpenSSLError] ()
driveTLS Z _ _ _ _ _ = throw UnreportedFailure
driveTLS (S k) True True _ _ _ = pure ()
driveTLS (S k) cd sd c s buf = do
  fromClient <- if cd then pure True else
    map handshakeDone (openssl (handshakeTLS c))
  pumpTLS 100 c s buf
  fromServer <- if sd then pure True else
    map handshakeDone (openssl (handshakeTLS s))
  pumpTLS 100 s c buf
  driveTLS k fromClient fromServer c s buf

||| Check whether a completed TLS operation returned the expected byte count.
|||
completedCount : Bits64 -> TLSProgress Bits64 -> Bool
completedCount n (Complete m) = n == m
completedCount _ _ = False

||| Recognize an authenticated peer shutdown.
|||
peerClosed : TLSProgress a -> Bool
peerClosed PeerClosed = True
peerClosed _ = False

||| Test client/server TLS over the public memory transport API.
|||
phase5TLSChecks : IO Bool
phase5TLSChecks = do
  root <- runIO (the (F1 World (CArray World (length tlsRootCertificate) Bits8))
                    (calloc1 Bits8 (length tlsRootCertificate)))
  leaf <- runIO (the (F1 World (CArray World (length tlsLeafCertificate) Bits8))
                    (calloc1 Bits8 (length tlsLeafCertificate)))
  key <- runIO (the (F1 World (CArrayS World (length tlsTestPrivateKey) Bits8))
                   (calloc1 Bits8 (length tlsTestPrivateKey)))
  buf <- runIO (the (F1 World (CArray World 4096 Bits8)) (calloc1 Bits8 4096))
  msg <- runIO (the (F1 World (CArrayS World 17 Bits8)) (calloc1 Bits8 17))
  out <- runIO (the (F1 World (CArrayS World 19 Bits8)) (calloc1 Bits8 19))
  runIO (writeList tlsRootCertificate root)
  runIO (writeList tlsLeafCertificate leaf)
  runIO (writeList tlsTestPrivateKey key)
  runIO (Data.C.Array.set msg FZ 42)
  result <- runElinIO $ withContextE $ \lib =>
    withTLSContextE lib (ClientTLS TLS13Only) $ \client =>
      withTLSContextE lib (ServerTLS TLS13Only NoClientAuth) $ \server => do
        withTrustStoreE lib ExplicitTrust $ \trust => do
          withCertificateE lib DER root (cast (length tlsRootCertificate)) $
            \ca => openssl (addTrustedCertificate trust ca)
          openssl (setTLSTrust client trust)
        withCertificateChainE lib $ \chain =>
          withCertificateE lib DER leaf (cast (length tlsLeafCertificate)) $
            \cert => withSecretE (length tlsTestPrivateKey) ClearedMemory $
              \secret => do
                openssl (copySecret key secret)
                withPrivateKeyEncodedE lib Ed25519 DER secret
                  (cast (length tlsTestPrivateKey)) $ \pk =>
                    openssl (setTLSIdentity server cert pk chain)
        -- Trust, certificate, key and chain scopes have now closed.
        exchanged <- withClientConnectionE client (PeerDNS "tls.example.test") $ \c =>
          withServerConnectionE server $ \s => do
            driveTLS 100 False False c s buf
            wrote <- openssl (writeTLS c msg 17)
            pumpTLS 100 c s buf
            got <- openssl (readTLS s out 19)
            byte <- lift1 (Data.C.Array.get out FZ)
            _ <- openssl (shutdownTLS c)
            pumpTLS 100 c s buf
            closed <- openssl (readTLS s out 19)
            serverClosed <- openssl (shutdownTLS s)
            pumpTLS 100 s c buf
            clientClosed <- openssl (shutdownTLS c)
            pure (completedCount 17 wrote && completedCount 17 got &&
                  byte == 42 && peerClosed closed &&
                  handshakeDone serverClosed && handshakeDone clientClosed)
        escaped <- withClientConnectionE client (PeerDNS "tls.example.test") pure
        closed <- lift1 (handshakeTLS escaped)
        pure (exchanged && case closed of
                             Left ResourceClosed => True
                             _ => False)
  runIO (free1 root)
  runIO (free1 leaf)
  runIO (frees1 key)
  runIO (free1 buf)
  runIO (frees1 msg)
  runIO (frees1 out)
  pure (case result of
          Right True => True
          _ => False)

||| Run the Idris2 OpenSSL smoke tests and report any failed checks.
|||
main : IO ()
main = do
  check "initialization" (isSuccess !(initialize))
  check "ABI version" (!(abiVersion) == 8)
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
  ds <- runIO phase2DigestChecks
  ms <- runIO phase2MACChecks
  cs <- runIO phase2CipherChecks
  ks <- runIO phase2KDFChecks
  traverse_ (\(label, ok) => check label ok) (ds ++ ms ++ cs ++ ks)
  ps <- runIO phase3SignChecks
  traverse_ (\(label, ok) => check label ok) ps
  check "X25519 shared secret" (isTrueResult !(runIO phase3AgreementChecks))
  check "ML-KEM encapsulation" !(runIO phase3KEMChecks)
  check "RSA-OAEP managed secret" !(runIO phase3OAEPChecks)
  check "closed key in live context" (isTrueResult !(runIO phase3ClosedChecks))
  savedKey <- runIO (ref1 (the (Maybe (PrivateKey Ed25519)) Nothing))
  keyFailure <- runElinIO $ withContextE $ \ctx =>
    withPrivateKeyE ctx Ed25519 $ \key => do
      lift1 (write1 savedKey (Just key))
      the (Elin World [OpenSSLError] ()) (throw InvalidArgument)
  check "Elin key scope failure" (case keyFailure of
    Left (Here InvalidArgument) => True
    _ => False)
  afterKeyFailure <- runIO (read1 savedKey)
  case afterKeyFailure of
    Nothing => check "Elin key callback executed" False
    Just key => do
      closed <- runIO (checkClosedKey (Right key))
      check "Elin failure invalidated key" closed
  check "PKCS8 clear and encrypted round trip" !(runIO phase4EncodingChecks)
  check "X509 explicit trust and identity" !(runIO phase4CertificateChecks)
  check "TLS verified handshake, transport and shutdown" !(phase5TLSChecks)
  asyncChecks
  putStrLn "OpenSSL Idris2 smoke tests passed"
