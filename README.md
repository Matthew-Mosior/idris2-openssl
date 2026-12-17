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
| `System.OpenSSL.Scope` | `openssl`, `withContextE`, `withProviderE` |
| | `withSecretE` |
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

The native shim ABI is now 3. Legacy raw scalar-returning entry points
still report only the first error code, high-level operations use the
new result-returning variants.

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
