# Idris2 bindings to OpenSSL

This library provides Idris2 bindings to OpenSSL 3.5 and later. It exposes
cryptographic operations through typed foreign arrays, manages native
resources using linear state tokens and mutable references, and isolates
native implementation details behind a small C shim.

## Building

Requirements:

- Idris2 (Chez Scheme backend) and pack
- OpenSSL 3.5 or later, including development headers
- A C11 compiler, GNU make, and pkg-config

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

The native library is built in `support/`. The installation hook copies it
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
- Public-only key import/export using DER SubjectPublicKeyInfo.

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
tracking or high-level protocol state machines. OpenSSL provides the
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
| | `secretEqual` |
| `System.OpenSSL.Capabilities` | `initialize`, `version`, `abiVersion` |
| `System.OpenSSL.Context` | `LibraryContext`, `withContext` |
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
| `System.OpenSSL.Scope` | `openssl`, `withContextE`, `withProviderE` |
| | `withSecretE` |
| | `withDigestE`, `withMACE` |
| | `withPrivateKeyE`, `withPublicKeyE`, `withImportedPublicKeyE` |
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

The native shim ABI is now 5. Legacy raw scalar-returning entry points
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

Private key serialization, PEM, certificate handling and trust
validation are not exposed yet. Private keys reside in provider-managed
memory, they are released with `EVP_PKEY_free`, but that does not
guarantee that all provider-internal key material uses the secure heap.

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

### Limitations

Managed resources are currently intended for sequential computations
executed on the same native thread. Concurrent resource borrowing and
release are not supported.

Scoped resource management guarantees cleanup when computations return
normally, including typed failures and Elin typed exceptions. `Elin`
does not catch arbitrary Chez runtime exceptions. The generic secret
scope delegates cooperative cancellation to `MCancel`, its integration
with asynchronous runtimes is not yet validated. Context and provider
scopes do not currently support asynchronous cancellation.

The raw FFI and internal pointer-borrowing operations can bypass the
resource management guarantees provided by the high-level API.

## Testing

```sh
make -C support test-c
pack test openssl
```

Native tests cover initialization, random output, equality, scrubbing,
empty buffers, invalid pointers, provider failures, persistent library
contexts, nested provider lifecycles, context-aware random generation and
native allocation-result handling, complete error frames, zeroed secret
allocations, secure heap exhaustion and random failure scrubbing.

Idris2 tests cover initialization, capabilities, provider probes, scoped
library contexts, nested providers, typed callback failures and rejection
of escaped resource handles. Additional tests cover secret buffer
equality, closed secret handles, native error stacks, nested Elin
scopes and invalidation following a typed exception. Tests also cover
scrubbable array random generation, cleansing, equality and copying into
managed secret buffers.

Additional native tests include known-answer vectors for SHA-2, SHA-3,
SHAKE, HMAC, CMAC, KMAC, AES-GCM, ChaCha20-Poly1305, HKDF, PBKDF2,
scrypt and Argon2id, plus invalid lengths, finalized contexts,
tampered tags, ciphertext, nonces and AAD, secure KDF output,
and unchanged output on failed authentication or derivation.

Idris2 integration tests exercise the digest API, escaped digest
handles, MAC verification, authenticated encryption and managed
HKDF output.  These tests also cover all supported key parameter sets, public-key
DER round trips and rejection, an RFC 8032 Ed25519 verification vector,
signatures and wrong-key verification,
RSA-OAEP, ECDH/XDH, ML-KEM implicit rejection, failed-output preservation
and secure-heap scratch cleanup. Idris2 tests exercise Ed25519, escaped
key rejection, typed key-scope failure, RSA-OAEP, X25519 and ML-KEM.
