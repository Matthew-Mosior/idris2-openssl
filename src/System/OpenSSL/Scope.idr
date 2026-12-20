module System.OpenSSL.Scope

import public Control.Monad.Elin
import Crypto.OpenSSL.Digest
import Crypto.OpenSSL.MAC
import Crypto.OpenSSL.Secret
import System.OpenSSL.Context
import System.OpenSSL.Provider
import System.OpenSSL.Error

%default total

||| Lift an F1 operation into the typed OpenSSL error channel.
export
openssl : F1 World (Either OpenSSLError a) -> Elin World [OpenSSLError] a
openssl = eliftEither

||| Convert an Elin computation to a normal or typed-error F1 return.
||| This lets the existing resource scopes preserve cleanup failures.
asF1 : Elin World [OpenSSLError] a -> F1 World (Either OpenSSLError a)
asF1 act t = toEither (act.run t)

||| Scoped library context with Elin typed exception handling.
||| Not a handler for arbitrary Chez runtime exceptions or cancellation.
export
withContextE : (LibraryContext World -> Elin World [OpenSSLError] a)
            -> Elin World [OpenSSLError] a
withContextE use = openssl (withContext (asF1 . use))

||| Scoped provider with typed exception handling and paired errors.
export
withProviderE : LibraryContext World -> String
             -> Elin World [OpenSSLError] a -> Elin World [OpenSSLError] a
withProviderE ctx name act = openssl (withProvider ctx name (asF1 act))

||| Scoped secret storage with cleanup on Elin typed exceptions.
export
withSecretE : (n : Nat) -> SecretStorage
           -> (SecretBuffer n -> Elin World [OpenSSLError] a)
           -> Elin World [OpenSSLError] a
withSecretE = withSecretM

||| Scope a digest context with typed exception handling.
export
withDigestE : {n : Nat} -> LibraryContext World -> DigestAlgorithm n
           -> (DigestContext n -> Elin World [OpenSSLError] a)
           -> Elin World [OpenSSLError] a
withDigestE ctx alg use = openssl (withDigest ctx alg (asF1 . use))

||| Scope a MAC context with typed exception handling.
export
withMACE : {k, n : Nat} -> LibraryContext World -> MACAlgorithm n
        -> SecretBuffer k -> (MACContext n -> Elin World [OpenSSLError] a)
        -> Elin World [OpenSSLError] a
withMACE ctx alg key use = openssl (withMAC ctx alg key (asF1 . use))
