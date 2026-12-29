# Idris2 bindings to OpenSSL

This library provides Idris2 bindings to OpenSSL 3.5 and later. It exposes
cryptographic operations through typed foreign arrays, manages native
resources using linear state tokens and mutable references, and isolates
native implementation details behind a small C shim.

## Building

Requirements:

- Idris2 (Chez Scheme backend) and pack
- OpenSSL 3.5 or later, including development headers
- A C11 compiler, GNU make, pkg-config, and POSIX threads/sockets

On macOS, OpenSSL can be installed using Homebrew:

```sh
brew install openssl@3.5 pkgconf
```

The Makefile automatically discovers Homebrew installations of OpenSSL.
An alternative installation can be specified using `OPENSSL_PREFIX` or
`PKG_CONFIG_PATH`.

```sh
pack build
```

The native library is built-in `support/`. The installation hook copies it
into the installed Idris2 package. The test package also copies it into its
Chez executable application directory.

## Features

- OpenSSL initialization, runtime version and shim ABI reporting.
- Public and private random byte generation into indexed C arrays.
- Explicit buffer scrubbing and constant-time equal-length comparison.
- Persistent, isolated OpenSSL library contexts.
- Scoped provider loading, unloading and availability probes.
- Context-aware public and private random byte generation.
- Resource management using linear state tokens and mutable references
  from [ref1](https://github.com/stefan-hoeck/idris2-ref1).
- Shared resource-liveness tracking and sequential use-after-free
  protection.
- Deterministic native cleanup on normal returns and typed failures.
- Reverse-order destruction of nested resources.
- Preservation of operation and cleanup errors.
- Complete native error-queue snapshots within the originating C call.
- Managed, length-indexed secret buffers with deterministic cleanup.
- Explicit secure heap allocation without ordinary-memory fallback.
- Typed exceptions and scoped cleanup using
  [elin](https://github.com/stefan-hoeck/idris2-elin).
- Incremental SHA-2, SHA-3, SHAKE and message authentication.
- AES-GCM and ChaCha20-Poly1305 authenticated encryption.
- HKDF, PBKDF2, scrypt and Argon2id key derivation.
- Scoped RSA, elliptic curve, EdDSA, XDH and post-quantum keys.
- RSA-PSS, ECDSA, EdDSA and ML-DSA signatures.
- RSA-OAEP secret encryption, ECDH/XDH and ML-KEM.
- Public key import/export using DER and PEM SubjectPublicKeyInfo.
- Clear and password-encrypted PKCS#8 private key import/export.
- Scoped X.509 certificates, trust stores and untrusted chains.
- Strict certificate path, TLS purpose and DNS/IP identity validation.
- Certificate metadata, public key extraction and SHA-256 fingerprints.
- Scoped TLS client and server contexts and connections with TLS 1.3
  and explicit TLS 1.2 compatibility.
- Mandatory client-side peer verification, optional mutual TLS and ALPN.
- Bounded, transport-independent TLS handshakes, encrypted data transfer
  and authenticated connection shutdown.
- Asynchronous TLS over connected stream sockets with independent reader
  and writer fibers, bounded buffers and cancellation-aware scopes.

## Architecture

```mermaid
flowchart TD
    A[Crypto.OpenSSL] --> B[Random / Memory / Secret]
    A --> C[Capabilities / Context / Provider / Error]
    B --> D[System.OpenSSL.Prim]
    B --> E[Context]
    C --> D
    C --> F[Internal.Resource]
    B --> F
    A --> M[Digest / MAC / Cipher / KDF / PKey]
    A --> N[Encoding / X509]
    A --> T[TLS]
    T --> N
    T --> F
    T --> D
    N --> F
    N --> D
    M --> F
    M --> D
    A --> K[Scope]
    K --> F
    K --> L[elin]
    E --> F
    F --> G[ref1]
    F --> D
    D --> H[openssl-idris C shim]
    H --> I[libcrypto]
    H --> J[libssl]
```

### C shim

The C shim (`support/openssl-idris.c`) provides a thin interoperability
layer between Idris2 and OpenSSL's native C API. Cryptographic operations
are delegated directly to OpenSSL, while the shim normalizes native
calling conventions, validates arguments and captures errors before
returning across the foreign function interface.

The shim is responsible for:

- OpenSSL initialization, runtime version and shim ABI reporting.
- Validation of pointers, buffer lengths and native arguments.
- Public and private random byte generation using default or explicitly
  managed library contexts.
- Secure heap and cleared native buffer allocation and release.
- Secure memory scrubbing and constant-time buffer comparison.
- Native library context allocation and destruction.
- Provider acquisition, release and availability probing.
- Capture of thread-local OpenSSL error stacks and their metadata.
- EVP digest, MAC, authenticated cipher and KDF operations.
- EVP_PKEY generation, public key validation, signature operations,
  RSA-OAEP encryption, key agreement and encapsulation.
- Single-object PEM/DER parsing, PKCS#8 encoding and key validation.
- X.509 parsing, trust store and chain management, path and name checks.
- TLS context configuration, bounded BIO transport, handshake, record
  I/O, retry-safe plaintext staging and shutdown.
- Transfer of native allocation results across the FFI boundary.

```mermaid
flowchart TD
    A[High-level Idris2 API] --> B[Resource management]
    A --> C[System.OpenSSL.Prim]
    B --> C
    C --> D[openssl-idris C shim]
    subgraph Native["Native interoperability"]
        D --> E[Argument validation]
        D --> F[Error capture]
        D --> G[Allocation results]
    end
    E --> H[libcrypto / libssl]
    F --> H
    G --> H
```

Native allocation functions return opaque result structures containing
an error status, a resource pointer and captured error frames. Idris2
extracts these values through dedicated accessor functions and releases
the temporary result structure independently of the underlying resource.

```mermaid
sequenceDiagram
    participant I as Idris2
    participant C as C shim
    participant O as OpenSSL

    I->>C: Allocate resource
    C->>O: Native allocation
    O-->>C: Resource pointer
    C->>C: Capture allocation status
    C-->>I: Allocation result
    I->>C: Extract status and pointer
    I->>C: Free result structure
    Note over I: Manage resource using ref1
    I->>C: Release resource
    C->>O: Native destruction
```

OpenSSL maintains a thread-local error queue. The shim captures errors
within the originating native call, avoiding dependencies on thread
affinity between separate FFI calls when retrieving error codes.

The shim does not implement cryptographic algorithms, resource-liveness
tracking or application protocol state machines. OpenSSL provides the
cryptographic implementations, while Idris2 provides typed abstractions,
linear state-token sequencing and scoped resource management.

### Resource management

Native resources are represented by opaque handles backed by mutable
references from `ref1`. Each reference stores either a live native
pointer or an indication that the resource has been released.

Operations on managed resources are sequenced using `F1 World`. Before
releasing a resource, its reference is invalidated so that subsequent
operations through any alias return `ResourceClosed` rather than access
freed native memory.

```mermaid
flowchart TD
    A[Acquire native resource] --> B{Success?}
    B -->|No| C[Return allocation error]
    B -->|Yes| D["Create reference: Just ptr"]
    D --> E[Execute scoped computation]
    E --> F[Normal return or typed failure]
    F --> G["Invalidate reference: Nothing"]
    G --> H[Release native resource]
    H --> I[Combine operation and cleanup results]
```

Library contexts and providers are managed through nested resource scopes.
Providers acquired within a context are released before the enclosing
context is destroyed.

```mermaid
flowchart TD
    subgraph Context["withContext"]
        A[Allocate library context]
        subgraph Default["withProvider default"]
            B[Load default provider]
            subgraph Legacy["withProvider legacy"]
                C[Load legacy provider]
                D[Execute cryptographic operations]
                E[Unload legacy provider]
                C --> D --> E
            end
            F[Unload default provider]
            B --> C
            E --> F
        end
        G[Free library context]
        A --> B
        F --> G
    end
```

Resource cleanup is performed on normal returns, including typed failures.
If both an operation and its cleanup fail, both errors are preserved
through `CleanupFailure`.

The current resource management model is sequential. Linear state tokens
sequence operations but do not make resource handles themselves linear.
Escaped handles are therefore permitted, but operations on released
handles are rejected by the safe API.

## API

| Module | Operations |
| --- | --- |
| `Crypto.OpenSSL.Random` | `randomBytes`, `randomBytesIn`, `RandomSource` |
| | `randomBytesS`, `randomBytesInS` |
| `Crypto.OpenSSL.Memory` | `cleanse`, `constantTimeEqual` |
| | `cleanseS`, `constantTimeEqualS` |
| `Crypto.OpenSSL.Secret` | `SecretBuffer`, `SecretStorage`, `withSecret` |
| | `initializeSecureHeap`, `withSecretM` |
| | `randomSecret`, `randomSecretIn`, `clearSecret`, `copySecret` |
| | `secretEqual`, `copySecretToArray` |
| `System.OpenSSL.Capabilities` | `initialize`, `version`, `abiVersion` |
| `System.OpenSSL.Context` | `LibraryContext`, `withContext`, `withContextM` |
| `System.OpenSSL.Provider` | `probeProvider`, `withProvider` |
| `System.OpenSSL.Error` | `OpenSSLError`, `NativeErrorFrame`, `describe` |
| `Crypto.OpenSSL.Digest` | `DigestAlgorithm`, `DigestContext` |
| | `withDigest`, `updateDigest`, `finalDigest`, `digest` |
| | `updateDigestSecret`, `finalDigestSecret` |
| `Crypto.OpenSSL.MAC` | `MACAlgorithm`, `MACContext`, `withMAC` |
| | `withMACCustomized`, `updateMAC`, `finalMAC`, `mac` |
| | `updateMACSecret`, `finalMACSecret`, `verifyMAC`, `verifyFinalMAC` |
| `Crypto.OpenSSL.Cipher` | `AEAD`, `encryptAEAD`, `decryptAEAD` |
| `Crypto.OpenSSL.KDF` | `KDFDigest`, `KDFAlgorithm`, `deriveKey` |
| | `hkdf`, `pbkdf2`, `scrypt`, `argon2id` |
| `Crypto.OpenSSL.PKey` | `KeyAlgorithm`, `PrivateKey`, `PublicKey` |
| | `withPrivateKey`, `withPublicKey`, `withImportedPublicKey` |
| | `exportPublicKey`, `SignatureAlgorithm`, `signatureCapacity` |
| | `sign`, `verify`, `Agreement`, `deriveSharedSecret` |
| | `KEM`, `encapsulate`, `decapsulate` |
| | `OAEP`, `encryptOAEP`, `decryptOAEP` |
| | `withPublicKeyEncoded`, `exportPublicKeyEncoded` |
| | `withPrivateKeyEncoded`, `exportPrivateKeyEncoded` |
| | `withEncryptedPrivateKey`, `exportEncryptedPrivateKey` |
| `Crypto.OpenSSL.Encoding` | `EncodingFormat` (`DER`, `PEM`) |
| `Crypto.OpenSSL.X509` | `Certificate`, `TrustStore`, `CertificateChain` |
| | `withCertificate`, `exportCertificate`, `certificateField` |
| | `CertificateField`, `certificateFingerprint` |
| | `exportCertificatePublicKey`, `certificateMatchesKey` |
| | `TrustSource`, `withTrustStore`, `addTrustedCertificate` |
| | `loadTrustFile`, `withCertificateChain`, `addIntermediate` |
| | `ValidationPurpose`, `ValidationResult`, `verifyCertificate` |
| | `verificationReason` |
| `System.OpenSSL.TLS` | `TLSConfig`, `TLSContext`, `TLSConnection` |
| | `withTLSContext`, `withTLSContextM`, `setTLSTrust`, `setTLSIdentity` |
| | `setTLSALPN` |
| | `withClientConnection`, `withServerConnection`, `PeerIdentity` |
| | `handshakeTLS`, `readTLS`, `writeTLS`, `resumeTLSWrite` |
| | `TLSProgress`, `tlsFeedCapacity`, `tlsInputEOF`, `shutdownTLS` |
| | `feedCiphertext`, `drainCiphertext`, `tlsInfo` |
| | `tlsPeerCertificate`, `tlsVerifyCode` |
| `System.OpenSSL.TLS.Async` | `AsyncTLS`, `withAsyncClient`, `withAsyncServer` |
| | `readAsyncTLS`, `writeAsyncTLS`, `duplexTLS`, `abortTLS` |
| | `shutdownAsyncTLS`, `asyncTLSInfo` |
| `System.OpenSSL.Scope` | `openssl`, `withContextE`, `withProviderE` |
| | `withSecretE` |
| | `withDigestE`, `withMACE` |
| | `withPrivateKeyE`, `withPublicKeyE`, `withImportedPublicKeyE` |
| | `withPublicKeyEncodedE`, `withPrivateKeyEncodedE` |
| | `withEncryptedPrivateKeyE`, `withCertificateE` |
| | `withTrustStoreE`, `withCertificateChainE` |
| | `withTLSContextE`, `withClientConnectionE`, `withServerConnectionE` |
| `System.OpenSSL.Prim` | Raw, unsafe C FFI |

### Random byte generation

Random bytes can be generated using the default OpenSSL library context:

```idris
import Data.C.Array
import Crypto.OpenSSL

fill : {n : Nat} -> CArrayS World n Bits8
    -> F1 World (Either OpenSSLError ())
fill = randomBytesS PrivateRandom
```

Alternatively, random bytes can be generated using an explicitly managed
library context:

```idris
fillIn :
     {n : Nat}
  -> LibraryContext World
  -> CArrayS World n Bits8
  -> F1 World (Either OpenSSLError ())
fillIn ctx = randomBytesInS ctx PrivateRandom
```

The caller owns the array and must ensure that its allocation is live and
that concurrent operations do not access it unsafely. Private random
bytes do not imply secure heap allocation. Scrubbing does not erase copies
or guarantee that a caller will scrub a buffer on cancellation.

### Caller-owned scrubbable arrays

Use `CArray` for public data and `CArrayS` for caller-owned sensitive data.
Both are length-indexed arrays from `cptr`. A `CArrayS` must be released
using `frees1`, which scrubs its contents before freeing the allocation.
The OpenSSL operations do not take ownership of either array type.

`randomBytesS` and `randomBytesInS` fill scrubbable arrays directly.
`cleanseS` overwrites a live scrubbable array without freeing it, and
`constantTimeEqualS` compares two scrubbable arrays of equal length.
The original `CArray` operations remain available for public data.

These bindings require a `cptr` version whose `unsafeUnwrap` accepts
`PrimCArray s b n a`, rather than only `CArray s n a`.

Allocate arrays within the representable `cptr` byte-length limit
(32 bits for the byte arrays used here). Scrubbing does not protect
copies, guarantee cleanup after cancellation, or provide secure heap
storage. Use managed `SecretBuffer` values for scoped OpenSSL-owned
allocations, particularly keys and shared secrets.

### Managed secret buffers

`SecretBuffer n` represents a live, length-indexed allocation managed by
`ref1`. Secret buffers are initially zeroed, do not expose a `Show`
instance and are invalidated before their storage is scrubbed and freed.

Two storage policies are available:

| Policy | Allocation | Release |
| --- | --- | --- |
| `ClearedMemory` | `OPENSSL_zalloc` | `OPENSSL_clear_free` |
| `SecureHeap` | `OPENSSL_secure_zalloc` | `OPENSSL_secure_clear_free` |

```idris
secret : IO (Either OpenSSLError ())
secret = runIO $ withSecret 32 ClearedMemory randomSecret
```

The secure heap is process-global and must be initialized once at startup.
Initialization and teardown must be serialized by the application. The
library does not automatically tear down a heap shared with other users.

```idris
secureSecret : IO (Either OpenSSLError ())
secureSecret = do
  initialized <- initializeSecureHeap 65536 32
  case initialized of
    Left err => pure (Left err)
    Right () => runIO $ withSecret 32 SecureHeap randomSecret
```

`SecureHeap` rejects uninitialized heaps and allocation failures rather
than falling back to ordinary memory. `SecureHeapProtectionUnavailable`
means initialization succeeded without full memory mapping protection.
The heap may remain initialized even when this error is returned.
Applications must explicitly decide whether this is acceptable.

```mermaid
flowchart TD
    A[withSecret] --> B{Storage policy}
    B -->|ClearedMemory| C[OPENSSL_zalloc]
    B -->|SecureHeap| D[OPENSSL_secure_zalloc]
    C --> E[ref1 managed buffer]
    D --> E
    E --> F[Scoped computation]
    F --> G[Invalidate reference]
    G --> H{Storage origin}
    H -->|Ordinary| I[OPENSSL_clear_free]
    H -->|Secure heap| J[OPENSSL_secure_clear_free]
```

`randomSecret` and `randomSecretIn` fill managed buffers directly using
OpenSSL's private random generator. `secretEqual` compares buffers of
identical length in constant time with respect to their contents.
`clearSecret` overwrites a buffer without releasing it. `copySecret`
copies a caller-owned `CArrayS` into an existing secret buffer, the
original array remains live and must be released separately using `frees1`.

Empty secret allocations are rejected. Secure storage does not protect
copies in ordinary memory, registers, error diagnostics or foreign code.
`unsafeWithSecretPtr` is intended only for binding implementations, a
borrowed pointer must never be retained, shared, returned or freed.

### Library contexts and providers

`withContext` allocates an isolated OpenSSL library context for the
duration of a computation. `withProvider` loads a provider into that
context and releases its acquired provider reference when the computation
returns.

```idris
example :
     {n : Nat}
  -> CArrayS World n Bits8
  -> IO (Either OpenSSLError ())
example dst = runIO $ withContext $ \ctx =>
  withProvider ctx "default" $
    randomBytesInS ctx PrivateRandom dst
```

Multiple providers can be loaded into the same library context through
nested scopes:

```idris
providers : IO (Either OpenSSLError ())
providers = runIO $ withContext $ \ctx =>
  withProvider ctx "default" $
    withProvider ctx "legacy" $ \t =>
      Right () # t
```

Provider probing creates and frees a private OpenSSL library context, it
does not change the provider selection of other operations. Provider names
and OpenSSL configuration must be trusted.

Explicit provider loading can affect the automatic selection of the
default provider. Scoped provider unloading does not necessarily restore
the previous configuration of a library context.

### Typed exceptions and scoped cleanup

`System.OpenSSL.Scope` adapts the existing scopes to `Elin World` with a
single `OpenSSLError` exception channel. The `openssl` helper lifts an
`F1 World (Either OpenSSLError a)` operation into that channel.

```idris
secretInContext : Elin World [OpenSSLError] ()
secretInContext = withContextE $ \ctx =>
  withProviderE ctx "default" $
    withSecretE 32 ClearedMemory $ \secret =>
      openssl (randomSecretIn ctx secret)
```

Both successful returns and `throw`-based typed exceptions release the
acquired resources. Operation and provider cleanup failures remain
available through `CleanupFailure`.

`withSecretM` uses the `MCancel` bracket abstraction for runtimes
supporting cooperative cancellation.
Acquisition and cleanup are masked and the callback is cancelable. This
requires a lawful cancellation implementation, such as that in `async`,
and assumes no concurrent or detached access to the buffer. The `Elin`
instance itself does not implement cancellation. The async integration
has not yet been exercised by the test suite.

### Error handling

OpenSSL errors are represented by the following data type:

```idris
data OpenSSLError
  = InvalidArgument
  | LengthOverflow
  | UnreportedFailure
  | SecureHeapProtectionUnavailable
  | NativeError Bits64
  | NativeErrorStack (List NativeErrorFrame) Bool
  | ResourceClosed
  | CleanupFailure OpenSSLError OpenSSLError
```

Native allocation results contain both the allocated pointer and the
captured error status. Temporary allocation-result wrappers are freed
independently of the resources they describe.

The shim owns the OpenSSL thread-local error queue for the duration of its
operations. Result-returning operations drain every available error entry
within the originating C call. Each `NativeErrorFrame` contains the
numeric code, source file, line, function, diagnostic text and flags.

The Boolean in `NativeErrorStack` indicates that capture was incomplete,
for example due to diagnostic allocation failure. OpenSSL may already
have discarded earlier entries from its bounded queue. Failure to
allocate the result wrapper is reported as `UnreportedFailure`.

`describe` resolves reason strings and recursively describes cleanup
failures. Diagnostic text is not included in default error rendering:
`errorData` may contain sensitive information and should not be logged
indiscriminately. Once copied into Idris2 strings it cannot be reliably
scrubbed. The C snapshot is released after extraction.

The native shim ABI is now 8. Legacy raw scalar-returning entry points
still report only the first error code, high-level operations use the
new result-returning variants.

### EVP cryptographic operations

The EVP modules fetch algorithms from an explicitly managed library
context. They reuse the existing resource scopes and native error
snapshots. The selected provider must implement the requested algorithm.

```mermaid
flowchart TD
    A[Crypto.OpenSSL] --> B[Digest / MAC]
    A --> C[Cipher / KDF / PKey]
    B --> D[Internal.Resource / ref1]
    B --> E[System.OpenSSL.Prim]
    C --> E
    D --> E
    C --> F[SecretBuffer / CArrayS]
    E --> G[openssl-idris C shim]
    G --> H[EVP_MD / EVP_MD_CTX]
    G --> I[EVP_MAC / EVP_MAC_CTX]
    G --> J[EVP_CIPHER / EVP_CIPHER_CTX]
    G --> K[EVP_KDF / EVP_KDF_CTX]
    G --> P[EVP_PKEY / EVP_PKEY_CTX]
```

#### Message digests

`DigestAlgorithm n` indexes fixed-output SHA-2 and SHA-3 algorithms by
output length. SHAKE128 and SHAKE256 take an explicit output length.
`withDigest` acquires a digest context and its fetched algorithm, and
releases both before returning. `updateDigest` accepts either `CArray`
or `CArrayS`, while `updateDigestSecret` accepts a managed secret.
`finalDigest` writes to an array of the selected length and
`finalDigestSecret` writes to a managed secret. Finalization is single-use.
Use `digest` for one-shot hashing, or `withDigestE` for typed exceptions.

```idris
import Crypto.OpenSSL
import Data.C.Array

sha256 : {n : Nat} -> CArray World n Bits8 -> CArray World 32 Bits8
      -> F1 World (Either OpenSSLError ())
sha256 input output = withContext $ \ctx =>
  withProvider ctx "default" $ digest ctx SHA256 input output
```

#### Message authentication

`MACAlgorithm n` supports HMAC-SHA256/384/512, AES-CMAC with 128-, 192-
and 256-bit keys, and KMAC128/256 with a caller-selected tag length.
Keys are managed `SecretBuffer` values. KMAC supports binary customization
through `withMACCustomized`, `withMAC` uses an empty customization string.
The incremental API consists of `updateMAC`, `updateMACSecret`,
`finalMAC` and `finalMACSecret`. `mac` provides a one-shot interface.
`verifyFinalMAC` and `verifyMAC` compare the expected tag using
`CRYPTO_memcmp` and clear the temporary computed tag on scope exit.
A mismatch returns `Right False`, errors return `Left`.
`withMACE` provides the corresponding typed-exception scope.

#### Symmetric encryption

`AEAD k` supports AES-GCM (128-, 192- and 256-bit keys) and
ChaCha20-Poly1305. Its type index fixes the key length, and the public
API requires 12-byte nonces and 16-byte authentication tags.
Plaintext uses `CArrayS`, ciphertext and tags use `CArray`, and keys use
`SecretBuffer`. Input and output arrays must be live and must not
alias other buffers, including the nonce, AAD and tag.

```mermaid
flowchart TD
    A[Ciphertext / tag / AAD] --> B[EVP_CipherUpdate]
    B --> C[Private scratch buffer]
    C --> D{EVP_CipherFinal_ex succeeds?}
    D -->|Yes| E[Copy authenticated plaintext to output]
    D -->|No| F[Return error without modifying output]
    E --> G[Scrub and free scratch]
    F --> G
```

`encryptAEAD` and `decryptAEAD` operate on complete messages. Failed
operations do not modify the destination. The decryption shim never
copies plaintext to caller-owned storage before authentication succeeds.
Temporary plaintext is held in ordinary native memory and cleared on
all exits. Applications must ensure nonce uniqueness for each key,
limit message sizes, and use plaintext only after a successful result.
The native EVP update API uses signed `int` lengths, so inputs and AAD
are limited to 2,147,483,647 bytes per call. Unauthenticated cipher modes
and incremental AEAD are not currently exposed.

#### Key derivation

`deriveKey` supports HKDF, PBKDF2, scrypt and Argon2id. Passwords and
input key material are managed secrets, salts and HKDF context information
are caller-owned arrays. The destination is also a managed secret.
The convenience functions `hkdf`, `pbkdf2`, `scrypt` and `argon2id`
provide algorithm-specific parameters. PBKDF2 enables OpenSSL's lower-bound
checks. HKDF uses extract-and-expand. Scrypt accepts an explicit maximum
memory in bytes. Argon2id accepts iterations, memory in KiB and lanes,
and runs with one execution thread.

Derivation is performed into temporary storage, using the secure heap if
the destination is a secure allocation. The derived bytes are committed
only on success, and temporary storage is scrubbed and freed. This does
not guarantee that all provider-internal working memory uses the secure
heap. Applications must choose suitable password KDF costs and cap any
untrusted resource parameters. These computations are synchronous and
may block the calling native thread.

All EVP scopes are sequential and inherit the existing cleanup and
native-thread restrictions. Digest and MAC finalization is tracked at
runtime in the native context, the type indices enforce buffer lengths,
not compile-time consumption of a context. Arbitrary runtime exceptions
and asynchronous cancellation are not guaranteed to release resources.

### Asymmetric cryptography

The `Crypto.OpenSSL.PKey` module wraps provider-managed `EVP_PKEY`
objects. The private and public types are opaque and indexed by
`KeyAlgorithm`. The capability types restrict signing, encryption,
agreement and encapsulation to compatible keys, while their length
indices enforce fixed ciphertext and shared-secret sizes.

| Key algorithm | Operations |
| --- | --- |
| RSA-2048/3072/4096 | RSA-PSS, RSA-OAEP |
| P-256/P-384/P-521 | ECDSA, ECDH |
| Ed25519/Ed448 | Pure EdDSA |
| X25519/X448 | XDH |
| ML-DSA-44/65/87 | Pure ML-DSA |
| ML-KEM-512/768/1024 | Encapsulation and decapsulation |

#### Key management

`withPrivateKey` generates a key pair inside an explicit library
context. `withPublicKey` constructs a separate public-only native key
from it. Both use the same liveness and typed-failure cleanup model as
the digest and MAC scopes. The corresponding Elin scopes also release
keys on typed exceptions.

```mermaid
flowchart TD
    A[LibraryContext] --> B[withPrivateKey]
    B --> C[EVP_PKEY key pair]
    B --> D[withPublicKey]
    D --> E[Public-only EVP_PKEY]
    E --> F[Verify / encrypt / encapsulate]
    C --> G[Sign / decrypt / derive / decapsulate]
    D --> H[Free public key]
    H --> I[Free private key]
    I --> J[Free library context]
```

`exportPublicKey` writes DER SubjectPublicKeyInfo and returns the actual
byte count. `withImportedPublicKey` takes a buffer and its populated
prefix length, checks that the entire prefix decodes, verifies the
requested algorithm and parameter set, and invokes OpenSSL's public key
validation. This allows public keys received from a peer to be imported
into the local library context. Import does not authenticate the peer.
An 8192-byte destination is sufficient for the supported standard
public key encodings, including ML-DSA and ML-KEM.

PEM public keys and PKCS#8 private keys use the encoding API described
below. Private keys reside in provider-managed memory and are released
with `EVP_PKEY_free`, which does not guarantee that all provider-internal
key material uses the secure heap.

#### Signatures

`sign` takes a signing capability, a matching private key and a
complete message (`CArray` or `CArrayS`). It writes into a public
array and returns the occupied byte count. `signatureCapacity` provides
sufficient destination space. ECDSA signatures are variable-length DER
values, so pass the returned count to `verify`. Unused destination
bytes are not part of the signature.

The RSA-PSS policy uses SHA-256, SHA-384 and SHA-512 for RSA-2048,
RSA-3072 and RSA-4096 respectively, with a salt equal to the digest
length and matching MGF1. ECDSA uses the corresponding SHA-2 digest
for each curve. EdDSA and ML-DSA sign the complete message directly
without an application-supplied digest. Verification returns
`Right False` for a signature mismatch reported by OpenSSL, and
`Left` for malformed parameters or native operational errors.

```idris
import Crypto.OpenSSL
import Data.C.Array

signed : {m : Nat} -> CArray World m Bits8
      -> CArray World 64 Bits8 -> F1 World (Either OpenSSLError Bool)
signed msg sig = withContext $ \ctx =>
  withPrivateKey ctx Ed25519 $ \key =>
    withPublicKey key $ \pub, t =>
      let res # t := sign EdDSA25519 key msg sig t
       in case res of
            Left e => Left e # t
            Right n => verify EdDSA25519 pub msg sig n t
```

#### RSA-OAEP

The `OAEP` capability indexes the ciphertext by the RSA modulus size
(256, 384 or 512 bytes). SHA-256 and MGF1-SHA-256 are fixed, with an
empty label. The plaintext must be a nonempty managed secret no larger
than the modulus size minus 66 bytes. `decryptOAEP` requires the
expected exact plaintext length. Failed decryption does not change the
destination. Do not expose detailed decryption errors to untrusted
peers or use this API as a remote decryption oracle.

#### Key agreement

`Agreement alg n` encodes the exact shared secret size: 32, 48 and
66 bytes for the three ECDH curves, or 32 and 56 bytes for X25519 and
X448. `deriveSharedSecret` accepts a private key and a matching public
key in the same explicit context, and writes to `SecretBuffer n`.

This is raw, unauthenticated agreement. A protocol must authenticate
the peer keys, bind the protocol transcript and use a suitable KDF
(e.g. HKDF) before using the result as a session key.

#### Post-quantum key encapsulation

`KEM alg n` fixes ML-KEM ciphertext lengths at 768, 1088 and 1568
bytes for ML-KEM-512, ML-KEM-768 and ML-KEM-1024 respectively.
`encapsulate` uses the recipient's public key to produce a ciphertext
and a 32-byte managed secret. `decapsulate` derives the corresponding
secret with the recipient's private key.

```mermaid
sequenceDiagram
    participant S as Sender
    participant R as Recipient
    R->>S: Public key
    Note over S: Encapsulate -> ciphertext + secret
    S->>R: Ciphertext
    Note over R: Decapsulate -> secret
```

ML-KEM uses implicit rejection for invalid same-length ciphertexts:
a successful decapsulation can return a different secret rather than
an error. Applications need protocol-level key confirmation and peer
authentication. ML-KEM and ML-DSA availability depends on the active
OpenSSL provider. Hybrid KEMs and SLH-DSA are not exposed.

Agreement, RSA-OAEP decryption and ML-KEM use cleared native scratch
memory and commit outputs only on success. When the destination is a
secure allocation, secret scratch storage also uses the secure heap
without ordinary-memory fallback. Provider-internal storage is not
controlled by this policy. Operations are synchronous and managed
scopes remain sequential, with the same cancellation limitations as
other EVP operations.

### Key encoding

`Crypto.OpenSSL.Encoding` defines `EncodingFormat` with the constructors
`DER` and `PEM`. The Phase 3 DER public-key API remains available.
`withPublicKeyEncoded` and `exportPublicKeyEncoded` extend it to PEM.
The only supported public-key format is SubjectPublicKeyInfo.

`withPrivateKeyEncoded` and `exportPrivateKeyEncoded` import and export
clear PKCS#8 keys using managed `SecretBuffer` values. Unencrypted key
bytes are never returned as Idris strings or ordinary C arrays. On
successful export, unused bytes in the secret destination are cleared.
`copySecretToArray` provides an explicit way to transfer a secret into
a caller-owned scrubbable array for further I/O. Release that array with
`frees1` and avoid retaining unmanaged copies.

`withEncryptedPrivateKey` and `exportEncryptedPrivateKey` support
password-encrypted PKCS#8. The password is an indexed managed binary
secret (including embedded zero bytes), it is never passed as a
NUL-terminated string or requested interactively.

The encryption policy is PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC.
Export generates a random 16-byte salt and requires between 100,000 and
10,000,000 iterations. Import accepts the same algorithm combination,
with 8-64 byte salts and 1-10,000,000 iterations, to bound the native
work factor before decryption. Choose a strong password and calibrate
the export cost to your application, imports may still be expensive.
PKCS#8 CBC encryption does not provide authenticated encryption.

```mermaid
flowchart TD
    A[PrivateKey alg] --> B[PKCS8 private key info]
    B --> C{Encrypted?}
    C -->|No| D[DER or PEM in SecretBuffer]
    C -->|Yes| E[PBKDF2 and AES-256-CBC]
    F[SecretBuffer password] --> E
    E --> G[Encrypted DER or PEM in CArray]
    D --> H[Scrub native temporary encoding]
    G --> H
```

All encoded operations consume or produce an exact occupied prefix.
New encoded-input APIs limit each object to 16 MiB.
DER inputs must be completely consumed. PEM accepts one correctly
labelled object and surrounding ASCII whitespace, but rejects
unexpected headers, concatenated objects and trailing non-whitespace.
Legacy PKCS#1, SEC1 and traditional encrypted PEM are not exposed.
Imports validate the requested algorithm, RSA modulus size or curve,
and private keys undergo OpenSSL private and pairwise checks.

The shim clears its private-key staging allocations and owned PKCS#8
private octets before release. Clear exports into secure destinations
use secure-heap DER staging and secure memory BIOs for PEM output.
This does not guarantee secure allocation or scrubbing of every
OpenSSL-internal or provider-internal temporary allocation. Encoded
keys remain sensitive even when password-encrypted.

### X.509 certificates and trust

`Crypto.OpenSSL.X509` exposes managed `Certificate`, `TrustStore` and
`CertificateChain` handles. These remain tied to an explicitly managed
library context. Certificate import parses one DER or PEM certificate,
it does not verify trust, validity or peer identity.

The certificate API supports:

- DER and PEM import/export.
- RFC 2253 subject and issuer names.
- ISO-8601 validity dates and hexadecimal serial numbers.
- SHA-256 fingerprints and SubjectPublicKeyInfo extraction.
- Matching a certificate with a managed private key.

Certificate display fields are returned as byte prefixes in caller-owned
arrays, not NUL-terminated strings. A certificate subject or a matching
private key is not proof of trust. Public key extraction may be followed
by `withPublicKeyEncoded` for a typed public-key handle.

#### Trust stores and intermediate chains

`withTrustStore ctx ExplicitTrust` creates an empty store, add only
explicitly authorized anchors using `addTrustedCertificate`. Alternatively,
`DefaultTrustPaths` loads OpenSSL's configured CA locations. It does not
promise integration with an operating system keychain or that default
locations contain any anchors. `loadTrustFile` loads a trusted local CA
bundle, discard the store if loading fails since it can be partially
populated. Paths and trust anchors must come from trusted configuration.

`withCertificateChain` constructs an untrusted intermediate certificate
collection, limited to 64 entries. `addIntermediate` never grants trust.
The store and chain retain their own references to added certificates,
the original certificate handles may close before validation. All
objects must belong to the same library context. Attaching a store to a
TLS context freezes it: subsequent additions and file loads are rejected.

```mermaid
flowchart TD
    A[Trusted CA configuration] --> B[X509_STORE]
    C[Peer intermediate certificates] --> D[Untrusted chain]
    E[Peer leaf certificate] --> F[X509_STORE_CTX]
    B --> F
    D --> F
    G[Purpose and reference identity] --> F
    F --> H{X509_verify_cert}
    H -->|Valid| I[Verified]
    H -->|Rejected| J[Error code and depth]
    H -->|Operational failure| K[OpenSSLError]
```

#### Certificate validation

```idris
public export
data ValidationPurpose = PathOnly | ServerDNS String | ServerIP String
                       | ClientCertificate

public export
data ValidationResult = Verified | Rejected Bits32 Bits32
```

`verifyCertificate` validates the path under current system time,
strict X.509 rules, authentication security level 2 and a maximum
intermediate depth of eight. `ServerDNS` and `ServerIP` also check TLS
server purpose and the supplied reference identity. DNS matching uses
subject alternative names only (no common-name fallback), without
partial-label wildcards. Supply ASCII DNS A-labels or canonical IP
addresses, rather than names taken from the peer certificate.
`ClientCertificate` checks TLS client purpose but not an application
identity. `PathOnly` performs path validation without a TLS purpose
or reference identity, it is not server authentication.

```idris
import Crypto.OpenSSL
import Data.C.Array

checkServer : {n, m : Nat} -> CArray World n Bits8 -> Bits64
           -> CArray World m Bits8 -> Bits64
           -> F1 World (Either OpenSSLError ValidationResult)
checkServer root rootLen leaf leafLen = withContext $ \ctx =>
  withTrustStore ctx ExplicitTrust $ \store =>
    withCertificateChain ctx $ \chain =>
      withCertificate ctx DER root rootLen $ \ca, t =>
        let rc # t := addTrustedCertificate store ca t
         in case rc of
              Left e => Left e # t
              Right () =>
                withCertificate ctx DER leaf leafLen
                  (\cert => verifyCertificate store chain cert
                    (ServerDNS "example.test")) t
```

A rejected path returns `Right (Rejected code depth)`, distinct from
a native operational `Left OpenSSLError`. `verificationReason` resolves
the OpenSSL rejection code. Applications must accept only
`Right Verified`, and must not interpret successful parsing as trust.
This API does not perform revocation checks (CRL or OCSP), AIA fetching,
certificate transparency, network I/O or TLS handshakes.

All new scopes inherit the existing sequential resource rules. The
corresponding Elin scopes release resources on typed failures. Private
key encoding and X.509 operations are synchronous.

### TLS transport

`System.OpenSSL.TLS` exposes scoped, role-indexed wrappers around
`SSL_CTX` and `SSL`. The transport uses bounded memory BIO pairs instead
of owning sockets. The same API can be driven over a blocking socket,
an event loop, or an in-memory connection.

```idris
data TLSRole = TLSClient | TLSServer
data TLSVersionPolicy = TLS13Only | TLS12And13 | TLS12Only
data ClientAuth = NoClientAuth | RequireClientAuth

data TLSConfig : TLSRole -> Type where
  ClientTLS : TLSVersionPolicy -> TLSConfig TLSClient
  ServerTLS : TLSVersionPolicy -> ClientAuth -> TLSConfig TLSServer
```

#### Configuration and authentication

- Prefer `TLS13Only` for new deployments. TLS 1.2 is opt-in and uses
  ECDHE with AEAD cipher suites.
- Clients require a trust store and a reference identity
  (`PeerDNS` or `PeerIP`). DNS names also configure SNI, IP addresses
  do not. Use trusted ASCII DNS A-labels or canonical IP addresses.
- Servers require a certificate, matching private key and intermediate
  chain. `RequireClientAuth` also requires a trust store and verifies
  client certificates. Application authorization remains separate.
- Trust stores, certificates, keys and chains must originate from the
  same library context. OpenSSL retains its own references to the
  configured identity and trust material.
- TLS context configuration is frozen on the first connection. Attached
  trust stores are permanently frozen, even after their TLS scope ends.
  Configure the identity once, discard a context if a native configuration
  operation partially fails.
- Optional ALPN uses a vector of nonempty length-prefixed protocol IDs
  (for example, bytes `[2, 104, 50, 8, 104, 116, 116, 112, 47, 49, 46, 49]`
  represent h2 and http/1.1). The server prefers its own list order.
  If ALPN is configured, a negotiated protocol is required.

The verification policy uses strict X.509 validation, security level 2,
a maximum chain depth of eight, SAN-only DNS matching and no partial
wildcards. TLS compression, renegotiation, session resumption and early
data are disabled. No application plaintext is accepted before handshake
completion.

#### Driving the transport

```idris
import System.OpenSSL
import Crypto.OpenSSL.X509
import Data.Linear.Ref1

startClient : LibraryContext World -> TrustStore -> String
           -> (TLSConnection TLSClient ->
               F1 World (Either OpenSSLError a))
           -> F1 World (Either OpenSSLError a)
startClient ctx trust host use = withTLSContext ctx (ClientTLS TLS13Only) $
  \tls, t =>
    let rc # t := setTLSTrust tls trust t
     in case rc of
          Left e => Left e # t
          Right () => withClientConnection tls (PeerDNS host) use t
```

The callback drives the handshake and all subsequent transport I/O.

```mermaid
flowchart LR
    A[Application] -->|writeTLS| B[SSL]
    B -->|readTLS| A
    B --> C[Bounded BIO pair]
    C --> B
    C -->|drainCiphertext| D[Caller transport]
    D -->|feedCiphertext| C
    D <--> E[Peer]
```

Call `handshakeTLS` until it returns `Complete ()`, pumping ciphertext
between calls. The same pattern applies to record I/O and shutdown.

| Result | Meaning |
| --- | --- |
| `Complete a` | Operation completed, use the returned value. |
| `WantRead` | Supply ciphertext and retry the pending operation. |
| `WantWrite` | Drain ciphertext and retry the pending operation. |
| `PeerClosed` | A peer close_notify was authenticated. |
| `CloseSent` | The local close_notify was sent, finish shutdown. |
| `Left e` | Operation failed, discard the connection on fatal errors. |

Always drain pending ciphertext after each TLS operation, including
handshake completion and shutdown. Preserve unsent transport bytes.
`tlsFeedCapacity` reports available space, `feedCiphertext` returns the
number of bytes consumed, and its offset allows feeding an unconsumed
suffix. A zero count is not EOF. Signal actual transport EOF with
`tlsInputEOF` only after all buffered incoming ciphertext has been fed.
Unexpected EOF without close_notify is an error, not clean shutdown.

Plaintext is transferred in nonempty chunks of at most 16 KiB.
`writeTLS` stages its input in cleared native memory, so a WANT result
must be retried using `resumeTLSWrite`, with no new input. `readTLS`
requires a scrubbable `CArrayS` destination and returns the occupied
prefix length. On WANT, retry with the same capacity, the destination
is unchanged on WANT or error. Only one TLS operation may be pending
per connection in this low-level memory BIO API. A pending read cannot be
interleaved with a write. The socket adapter below provides independent
read and write requests while keeping OpenSSL operations serialized.

Use `tlsInfo` for the negotiated version, cipher suite and ALPN protocol,
and `tlsPeerCertificate` to export the established peer's leaf certificate
in DER or PEM. `tlsVerifyCode` is diagnostic: zero alone does not establish
that a handshake or authentication succeeded.

Drive `shutdownTLS` to completion and deliver the remaining
ciphertext before closing the transport. Leaving a resource scope
frees the connection but does not perform a network shutdown. The
corresponding Elin scopes provide cleanup on typed failures.

The caller owns the memory BIO transport, its timeouts and scheduling.
HTTP client/server and system keychain adapters are not provided.
Revocation checking, certificate transparency and
AIA fetching are not implemented. Native staging memory is scrubbed,
but is not allocated in the OpenSSL secure heap, OpenSSL's internal
buffers and other application copies are outside the scrubbing guarantee.

### Asynchronous socket transport

`System.OpenSSL.TLS.Async` integrates connected POSIX stream sockets
with `idris2-async` through the `PollH` interface in `async-posix`.
Use the existing `socketnb`, `connectnb` and `acceptnb` operations from
`IO.Async.Socket` to obtain sockets. The TLS adapter deliberately does
not implement DNS resolution, connecting or listening itself.

```mermaid
flowchart LR
    R[Reader fiber] --> RX[Read request]
    W[Writer fiber] --> TX[Write request]
    RX <--> D[Native TLS driver]
    TX <--> D
    D <--> B[Bounded BIO pair]
    B <--> S[Connected socket]
    D --> N[Completion pipes]
    N --> E[Async PollH event loop]
    E --> R
    E --> W
```

The adapter owns one native POSIX worker per connection. It uses
nonblocking socket operations, a blocking readiness poll on its own
worker (not the Idris2 scheduler), and separate completion descriptors
for read and write requests. Only the driver performs TLS protocol I/O.
There is no busy-wait timer loop. A short mutex protects the submission
and completion state, including metadata queries. TLS cryptographic steps
may briefly delay a caller acquiring that mutex.

The adapter duplicates the connected descriptor and exclusively uses the
socket for TLS until scope exit. The original descriptor remains owned
by the caller and must be closed by the caller. Do not read, write or
change the socket through the original descriptor during this scope.
The adapter does not change its blocking flag. On platforms with
SO_NOSIGPIPE it enables that socket option to suppress process-wide
SIGPIPE. On scope exit the connection is shut down at the transport
level and its duplicate and notification descriptors are closed.

Use `withContextM` and `withTLSContextM` to acquire parent contexts
in an `Async` computation. Configure identity, trust and ALPN before
starting any child connection. These scopes also work with other
compatible `MCancel` and `ELift1` implementations. Their children must
finish before their parent scope returns.

`withAsyncClient` and `withAsyncServer` complete a verified handshake
according to the existing TLS policy before invoking their callback.
They require typed OpenSSL and POSIX errors in the Async error list.

```idris
import Crypto.OpenSSL
import Data.C.Array
import IO.Async.Socket

exchange : PollH e => Has OpenSSLError es => Has Errno es
        => TLSContext TLSClient -> Socket d -> PeerIdentity
        -> CArrayS World 16 Bits8 -> CArrayS World 32 Bits8
        -> Async e es (Bits64, Bits64)
exchange ctx sock peer src dst =
  withAsyncClient ctx sock peer $ \tls => do
    counts <- duplexTLS (readAsyncTLS tls dst 32)
                        (writeAsyncTLS tls src 16)
    shutdownAsyncTLS tls
    pure counts
```

The example assumes the socket is already connected, its context has
trust configured, and the peer cooperates with the shutdown exchange.
A read may return fewer bytes than requested, so real application
protocols must process the occupied prefix and loop as needed.

#### Scheduling and resource ownership

- One pending read and one pending write may coexist. A second operation
  in the same direction is rejected rather than queued.
- Requests use separate owned, scrubbed native buffers of 16 KiB.
  Writes copy their input at submission and retain identical retry data.
  Reads copy successful plaintext only at collection, into a CArrayS.
  The caller must keep its buffers live until the operation returns and
  must not access them concurrently.
- A read waiting for incoming data does not prevent a write. A write
  waiting for output is retried before other SSL I/O, as required by
  OpenSSL. Before beginning a new write the driver reserves space for its
  record in the bounded outgoing BIO. Ciphertext send suffixes survive
  partial writes and socket backpressure.
- Write completion means OpenSSL accepted the plaintext, not that the
  peer received it. A successful read of zero bytes is an authenticated
  close alert. Raw socket EOF without one is an error.
- `duplexTLS` joins both child fibers, and cancels and joins outstanding
  children on failure or cancellation. Use structured fibers, never
  detach work referencing a socket or its parent contexts.
- On canceling an in-flight socket request the entire connection is
  aborted, since write delivery cannot be determined safely. Both pending
  operations wake. Scope cleanup stops and joins the worker before
  releasing SSL and descriptors. The socket scope atomically stops admitting
  new operations and waits for outstanding I/O leases to release before
  closing their descriptors. Parent contexts still require structured
  child scopes and must remain live until those scopes terminate.
- `shutdownAsyncTLS` requires the application reader and writer to have
  finished, then completes the two-way close alert exchange and flushes
  pending output. Scope exit alone aborts transport rather than promising
  an authenticated shutdown. The caller supplies appropriate deadlines.
- `asyncTLSInfo` returns negotiated version, cipher or ALPN. Socket
  errors report `SocketFailure errno`, while event-loop errors retain the
  existing POSIX `Errno` type and TLS errors retain their native stack.

The low-level memory BIO API remains unchanged. This first socket
implementation uses a worker and three pipes per connection, rather than
a single poller driving all SSL objects on the Idris2 runtime. This costs
an operating system thread and seven additional descriptors per live
connection. It is not a high-connection-count, zero-copy transport.
A future event-loop-owned driver can use the same high-level API.
Use cancellation-aware deadlines and structured scopes for all I/O.

### Terminal asynchronous TLS read retirement

Protocol drivers that cancel their permanent input fiber only when leaving
the driver scope can use `readAsyncTLSUntilShutdown`. Cancellation retires
application I/O and discards any uncollected input, enabling a subsequent
`shutdownAsyncTLS` after all I/O fibers have joined. If an SSL read requires
a write retry, the socket is aborted instead. Ordinary `readAsyncTLS`
retains its original abort-on-cancellation behavior. Never use terminal
read retirement to interrupt a read and then resume application I/O.
After terminal retirement, shutdown reads and scrubs remaining authenticated
application records until the peer close alert arrives. Use a caller-owned
shutdown deadline. Truncation and other TLS errors remain failures.

### Limitations

Ordinary managed resources are intended for sequential computations.
Concurrent resource borrowing and release are not supported. The
asynchronous socket adapter explicitly supports concurrent read and write
requests, while its scoped lifetimes must still be respected.

Scoped resource management guarantees cleanup when computations return
normally, including typed failures and Elin typed exceptions. `Elin`
does not catch arbitrary Chez runtime exceptions. The generic secret
scope delegates cooperative cancellation to `MCancel`, its integration
with asynchronous runtimes is not yet validated for arbitrary secrets.
The new library and TLS context scopes support cancellation through
MCancel, but ordinary provider and low-level TLS connection scopes
remain synchronous.

The raw FFI and internal pointer-borrowing operations can bypass the
resource management guarantees provided by the high-level API.

## Testing

```sh
make -C support test-c
pack test openssl
```
