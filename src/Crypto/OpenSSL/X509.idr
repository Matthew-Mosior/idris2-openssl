module Crypto.OpenSSL.X509

import Crypto.OpenSSL.Encoding
import Crypto.OpenSSL.PKey
import Data.Bits
import Data.C.Array
import Data.Linear.Ref1
import System.FFI
import System.OpenSSL.Context
import System.OpenSSL.Error
import System.OpenSSL.Internal.Resource
import System.OpenSSL.Prim

%default total

||| Parsed certificate, not necessarily trusted or valid.
|||
export
data Certificate : Type where
  MkCertificate : LibraryContext World -> Resource World -> Certificate

||| Explicit trust anchors or OpenSSL's configured default paths.
|||
export
data TrustStore : Type where
  MkTrustStore : LibraryContext World -> Resource World -> TrustStore

||| Untrusted intermediate certificates. Never grants trust.
|||
export
data CertificateChain : Type where
  MkChain : LibraryContext World -> Resource World -> CertificateChain

||| Release the native certificate handle and its X.509 reference.
|||
releaseCert : AnyPtr -> F1 World (Either OpenSSLError ())
releaseCert p t = let () # t := ffi (prim__certFree p) t in Right () # t

||| Release the native trust store handle and its store reference.
|||
releaseTrust : AnyPtr -> F1 World (Either OpenSSLError ())
releaseTrust p t = let () # t := ffi (prim__trustFree p) t in Right () # t

||| Release the native chain handle and its certificate references.
|||
releaseChain : AnyPtr -> F1 World (Either OpenSSLError ())
releaseChain p t = let () # t := ffi (prim__chainFree p) t in Right () # t

||| Internal native borrow. Never retain, free or share the pointer.
|||
export
unsafeWithCertificatePtr : Certificate
           -> (AnyPtr -> F1 World (Either OpenSSLError a))
           -> F1 World (Either OpenSSLError a)
unsafeWithCertificatePtr (MkCertificate ctx r) use =
  unsafeWithContextPtr ctx $ \_ => withLive r use

||| Internal native borrow. Never retain, free or share the pointer.
|||
export
unsafeWithTrustStorePtr : TrustStore
            -> (AnyPtr -> F1 World (Either OpenSSLError a))
            -> F1 World (Either OpenSSLError a)
unsafeWithTrustStorePtr (MkTrustStore ctx r) use =
  unsafeWithContextPtr ctx $ \_ => withLive r use

||| Internal native borrow. Never retain, free or share the pointer.
|||
export
unsafeWithCertificateChainPtr : CertificateChain
            -> (AnyPtr -> F1 World (Either OpenSSLError a))
            -> F1 World (Either OpenSSLError a)
unsafeWithCertificateChainPtr (MkChain ctx r) use =
  unsafeWithContextPtr ctx $ \_ => withLive r use

||| Parse one complete certificate from a caller-provided prefix.
||| Parsing a certificate does not establish trust.
|||
export
withCertificate : {n : Nat} -> LibraryContext World -> EncodingFormat
               -> CArray World n Bits8 -> Bits64
               -> (Certificate -> F1 World (Either OpenSSLError a))
               -> F1 World (Either OpenSSLError a)
withCertificate ctx fmt src len use t =
  if n > 4294967295 then Left LengthOverflow # t
  else if len == 0 || len > cast n then Left InvalidArgument # t
  else unsafeWithContextPtr ctx (\p =>
    withResource
      (prim__certImport p (encodingFlag fmt) (unsafeUnwrap src) len)
      releaseCert (\r => use (MkCertificate ctx r))) t

||| Encode a certificate and return its occupied prefix length.
|||
export
exportCertificate : {n : Nat} -> EncodingFormat -> Certificate
                 -> CArray World n Bits8
                 -> F1 World (Either OpenSSLError Bits64)
exportCertificate fmt cert out t =
  if n > 4294967295 then Left LengthOverflow # t
  else unsafeWithCertificatePtr cert (\p => numberResult
    (prim__certExport p (encodingFlag fmt) (unsafeUnwrap out) (cast n))) t

||| Extract a public key as SubjectPublicKeyInfo (not a trust decision).
|||
export
exportCertificatePublicKey : {n : Nat} -> EncodingFormat -> Certificate
                          -> CArray World n Bits8
                          -> F1 World (Either OpenSSLError Bits64)
exportCertificatePublicKey fmt cert out t =
  if n > 4294967295 then Left LengthOverflow # t
  else unsafeWithCertificatePtr cert (\p => numberResult
    (prim__certPublic p (encodingFlag fmt) (unsafeUnwrap out) (cast n))) t

||| Display fields: RFC 2253 names, ISO-8601 dates, hexadecimal serial.
|||
public export
data CertificateField = Subject | Issuer | NotBefore | NotAfter | Serial

||| Encode the requested certificate display field for the native shim.
|||
fieldFlag : CertificateField -> Int
fieldFlag Subject = 0
fieldFlag Issuer = 1
fieldFlag NotBefore = 2
fieldFlag NotAfter = 3
fieldFlag Serial = 4

||| Read a display field into a byte array, returning its exact length.
||| The output is not NUL-terminated and is not an identity assertion.
|||
export
certificateField : {n : Nat} -> CertificateField -> Certificate
                -> CArray World n Bits8
                -> F1 World (Either OpenSSLError Bits64)
certificateField fld cert out t =
  if n > 4294967295 then Left LengthOverflow # t
  else unsafeWithCertificatePtr cert (\p => numberResult
    (prim__certField p (fieldFlag fld) (unsafeUnwrap out) (cast n))) t

||| Compute the SHA-256 fingerprint of the encoded certificate.
|||
export
certificateFingerprint : Certificate -> CArray World 32 Bits8
                      -> F1 World (Either OpenSSLError ())
certificateFingerprint cert out = unsafeWithCertificatePtr cert $ \p =>
  statusResult (prim__certFingerprint p (unsafeUnwrap out))

||| Compare public key material, without making a trust decision.
|||
export
certificateMatchesKey : Certificate -> PrivateKey alg
                     -> F1 World (Either OpenSSLError Bool)
certificateMatchesKey cert key = unsafeWithCertificatePtr cert $ \p =>
  unsafeWithPrivateKeyPtr key $ \q, t =>
    let r # t := numberResult (prim__certMatches p q) t
     in map (== 1) r # t

||| Choose explicit anchors or OpenSSL's configured default paths.
|||
public export
data TrustSource = ExplicitTrust | DefaultTrustPaths

||| Encode the selection of explicit anchors or default trust paths.
|||
trustFlag : TrustSource -> Int
trustFlag ExplicitTrust = 0
trustFlag DefaultTrustPaths = 1

||| Scope a mutable trust store in a library context.
|||
export
withTrustStore : LibraryContext World -> TrustSource
              -> (TrustStore -> F1 World (Either OpenSSLError a))
              -> F1 World (Either OpenSSLError a)
withTrustStore ctx source use = unsafeWithContextPtr ctx $ \p =>
  withResource (prim__trustNew p (trustFlag source)) releaseTrust
    (\r => use (MkTrustStore ctx r))

||| Explicitly trust a certificate. Only use trusted configuration.
||| The store retains its own reference after the input scope returns.
|||
export
addTrustedCertificate : TrustStore -> Certificate
                     -> F1 World (Either OpenSSLError ())
addTrustedCertificate store cert = unsafeWithTrustStorePtr store $ \p =>
  unsafeWithCertificatePtr cert $ \q => statusResult (prim__trustAdd p q)

||| Allocate an initially empty intermediate chain.
|||
export
withCertificateChain : LibraryContext World
                    -> (CertificateChain -> F1 World (Either OpenSSLError a))
                    -> F1 World (Either OpenSSLError a)
withCertificateChain ctx use = unsafeWithContextPtr ctx $ \p =>
  withResource (prim__chainNew p) releaseChain (\r => use (MkChain ctx r))

||| Retain an intermediate certificate. Does not grant trust.
|||
export
addIntermediate : CertificateChain -> Certificate
               -> F1 World (Either OpenSSLError ())
addIntermediate chain cert = unsafeWithCertificateChainPtr chain $ \p =>
  unsafeWithCertificatePtr cert $ \q => statusResult (prim__chainAdd p q)

||| Path-only validation, TLS DNS/IP identity or TLS client purpose.
||| DNS references must be ASCII A-labels, with no NUL or wildcard.
|||
public export
data ValidationPurpose = PathOnly | ServerDNS String | ServerIP String
                       | ClientCertificate

||| Translate the verification purpose into its native flag and reference
||| identity.
|||
purposeArgs : ValidationPurpose -> (Int, String)
purposeArgs PathOnly = (0, "")
purposeArgs (ServerDNS name) = (1, name)
purposeArgs (ServerIP ip) = (2, ip)
purposeArgs ClientCertificate = (3, "")

||| A path verification rejection is distinct from an operational error.
|||
public export
data ValidationResult = Verified | Rejected Bits32 Bits32

||| Decode a successful path check or a packed rejection code and depth.
|||
decodeValidation : Bits64 -> ValidationResult
decodeValidation 0 = Verified
decodeValidation n = Rejected (cast n) (cast (shiftR n 32))

||| Validate using current time, strict X.509 rules, OpenSSL security
||| level 2 and a maximum intermediate depth of 8. TLS DNS checks use
||| SAN only. No certificate revocation checks are performed.
|||
export
verifyCertificate : TrustStore -> CertificateChain -> Certificate
                 -> ValidationPurpose
                 -> F1 World (Either OpenSSLError ValidationResult)
verifyCertificate store chain cert purpose t =
  let (kind, identity) = purposeArgs purpose in
  if any (== '\0') (unpack identity) then Left InvalidArgument # t
  else unsafeWithTrustStorePtr store (\p =>
    unsafeWithCertificateChainPtr chain (\q =>
      unsafeWithCertificatePtr cert (\c, t =>
        let r # t := numberResult (prim__certVerify p q c kind identity) t
         in map decodeValidation r # t))) t

||| Human-readable OpenSSL verification rejection reason.
|||
export
verificationReason : Bits32 -> IO String
verificationReason = primIO . prim__verifyReason

||| Load a trusted local CA bundle. The path must be application
||| configuration, not untrusted peer input. If loading fails, discard
||| the store because OpenSSL may have loaded a subset of the file.
|||
export
loadTrustFile : TrustStore -> String -> F1 World (Either OpenSSLError ())
loadTrustFile store file t =
  if file == "" || any (== '\0') (unpack file) then Left InvalidArgument # t
  else unsafeWithTrustStorePtr store (\p => statusResult (prim__trustFile p file)) t
