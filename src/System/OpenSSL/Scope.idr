module System.OpenSSL.Scope

import public Control.Monad.Elin
import Crypto.OpenSSL.Digest
import Crypto.OpenSSL.MAC
import Crypto.OpenSSL.PKey
import Crypto.OpenSSL.Encoding
import Crypto.OpenSSL.X509
import Crypto.OpenSSL.Secret
import Data.C.Array
import System.OpenSSL.Context
import System.OpenSSL.TLS
import System.OpenSSL.Provider
import System.OpenSSL.Error

%default total

||| Lift an F1 operation into the typed OpenSSL error channel.
|||
export
openssl : F1 World (Either OpenSSLError a) -> Elin World [OpenSSLError] a
openssl = eliftEither

||| Convert an Elin computation to a normal or typed-error F1 return.
||| This lets the existing resource scopes preserve cleanup failures.
|||
asF1 : Elin World [OpenSSLError] a -> F1 World (Either OpenSSLError a)
asF1 act t = toEither (act.run t)

||| Scoped library context with Elin typed exception handling.
||| Not a handler for arbitrary Chez runtime exceptions or cancellation.
|||
export
withContextE : (LibraryContext World -> Elin World [OpenSSLError] a)
            -> Elin World [OpenSSLError] a
withContextE use = openssl (withContext (asF1 . use))

||| Scoped provider with typed exception handling and paired errors.
|||
export
withProviderE : LibraryContext World -> String
             -> Elin World [OpenSSLError] a -> Elin World [OpenSSLError] a
withProviderE ctx name act = openssl (withProvider ctx name (asF1 act))

||| Scoped secret storage with cleanup on Elin typed exceptions.
|||
export
withSecretE : (n : Nat) -> SecretStorage
           -> (SecretBuffer n -> Elin World [OpenSSLError] a)
           -> Elin World [OpenSSLError] a
withSecretE = withSecretM

||| Scope a digest context with typed exception handling.
|||
export
withDigestE : {n : Nat} -> LibraryContext World -> DigestAlgorithm n
           -> (DigestContext n -> Elin World [OpenSSLError] a)
           -> Elin World [OpenSSLError] a
withDigestE ctx alg use = openssl (withDigest ctx alg (asF1 . use))

||| Scope a MAC context with typed exception handling.
|||
export
withMACE : {k, n : Nat} -> LibraryContext World -> MACAlgorithm n
        -> SecretBuffer k -> (MACContext n -> Elin World [OpenSSLError] a)
        -> Elin World [OpenSSLError] a
withMACE ctx alg key use = openssl (withMAC ctx alg key (asF1 . use))

||| Scope a generated private key with typed exception handling.
|||
export
withPrivateKeyE : LibraryContext World -> (alg : KeyAlgorithm)
               -> (PrivateKey alg -> Elin World [OpenSSLError] a)
               -> Elin World [OpenSSLError] a
withPrivateKeyE ctx alg use = openssl (withPrivateKey ctx alg (asF1 . use))

||| Scope an independent public-only key with typed exception handling.
|||
export
withPublicKeyE : PrivateKey alg
              -> (PublicKey alg -> Elin World [OpenSSLError] a)
              -> Elin World [OpenSSLError] a
withPublicKeyE key use = openssl (withPublicKey key (asF1 . use))

||| Scope an imported public key with typed exception handling.
|||
export
withImportedPublicKeyE : {n : Nat} -> LibraryContext World
                      -> (alg : KeyAlgorithm) -> CArray World n Bits8
                      -> Bits64
                      -> (PublicKey alg -> Elin World [OpenSSLError] a)
                      -> Elin World [OpenSSLError] a
withImportedPublicKeyE ctx alg der len use =
  openssl (withImportedPublicKey ctx alg der len (asF1 . use))

||| Scope an encoded public key with typed exception handling.
|||
export
withPublicKeyEncodedE : {n : Nat} -> LibraryContext World
                     -> (alg : KeyAlgorithm) -> EncodingFormat
                     -> CArray World n Bits8 -> Bits64
                     -> (PublicKey alg -> Elin World [OpenSSLError] a)
                     -> Elin World [OpenSSLError] a
withPublicKeyEncodedE ctx alg fmt src len use =
  openssl (withPublicKeyEncoded ctx alg fmt src len (asF1 . use))

||| Scope a clear PKCS#8 private key with typed exception handling.
|||
export
withPrivateKeyEncodedE : {n : Nat} -> LibraryContext World
                      -> (alg : KeyAlgorithm) -> EncodingFormat
                      -> SecretBuffer n -> Bits64
                      -> (PrivateKey alg -> Elin World [OpenSSLError] a)
                      -> Elin World [OpenSSLError] a
withPrivateKeyEncodedE ctx alg fmt src len use =
  openssl (withPrivateKeyEncoded ctx alg fmt src len (asF1 . use))

||| Scope an encrypted PKCS#8 private key with typed exception handling.
|||
export
withEncryptedPrivateKeyE : {n, k : Nat} -> LibraryContext World
                        -> (alg : KeyAlgorithm) -> EncodingFormat
                        -> CArray World n Bits8 -> Bits64 -> SecretBuffer k
                        -> (PrivateKey alg -> Elin World [OpenSSLError] a)
                        -> Elin World [OpenSSLError] a
withEncryptedPrivateKeyE ctx alg fmt src len pass use =
  openssl (withEncryptedPrivateKey ctx alg fmt src len pass (asF1 . use))

||| Scope a parsed certificate with typed exception handling.
|||
export
withCertificateE : {n : Nat} -> LibraryContext World -> EncodingFormat
                -> CArray World n Bits8 -> Bits64
                -> (Certificate -> Elin World [OpenSSLError] a)
                -> Elin World [OpenSSLError] a
withCertificateE ctx fmt src len use =
  openssl (withCertificate ctx fmt src len (asF1 . use))

||| Scope a trust store with typed exception handling.
|||
export
withTrustStoreE : LibraryContext World -> TrustSource
               -> (TrustStore -> Elin World [OpenSSLError] a)
               -> Elin World [OpenSSLError] a
withTrustStoreE ctx source use =
  openssl (withTrustStore ctx source (asF1 . use))

||| Scope an intermediate certificate chain with typed exception handling.
|||
export
withCertificateChainE : LibraryContext World
                     -> (CertificateChain -> Elin World [OpenSSLError] a)
                     -> Elin World [OpenSSLError] a
withCertificateChainE ctx use =
  openssl (withCertificateChain ctx (asF1 . use))

||| Scope a TLS context with typed exception handling.
|||
export
withTLSContextE : LibraryContext World -> TLSConfig role
               -> (TLSContext role -> Elin World [OpenSSLError] a)
               -> Elin World [OpenSSLError] a
withTLSContextE ctx config use =
  openssl (withTLSContext ctx config (asF1 . use))

||| Scope a client TLS connection with typed error handling.
|||
export
withClientConnectionE : TLSContext TLSClient -> PeerIdentity
                     -> (TLSConnection TLSClient -> Elin World [OpenSSLError] a)
                     -> Elin World [OpenSSLError] a
withClientConnectionE ctx identity use =
  openssl (withClientConnection ctx identity (asF1 . use))

||| Scope a server TLS connection with typed error handling.
|||
export
withServerConnectionE : TLSContext TLSServer
                     -> (TLSConnection TLSServer -> Elin World [OpenSSLError] a)
                     -> Elin World [OpenSSLError] a
withServerConnectionE ctx use =
  openssl (withServerConnection ctx (asF1 . use))
