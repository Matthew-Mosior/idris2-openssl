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
- Error code capture within the originating C call.

## Architecture

```mermaid
flowchart TD
    A[Crypto.OpenSSL] --> B[Random / Memory]
    A --> C[Capabilities / Context / Provider / Error]
    B --> D[System.OpenSSL.Prim]
    B --> E[Context]
    C --> D
    C --> F[Internal.Resource]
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
- Secure memory scrubbing and constant-time buffer comparison.
- Native library context allocation and destruction.
- Provider acquisition, release and availability probing.
- Capture and normalization of thread-local OpenSSL errors.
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
both an error status and a resource pointer. Idris2 extracts these values
through dedicated accessor functions and releases the temporary result
structure independently of the underlying resource.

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
| `Crypto.OpenSSL.Memory` | `cleanse`, `constantTimeEqual` |
| `System.OpenSSL.Capabilities` | `initialize`, `version`, `abiVersion` |
| `System.OpenSSL.Context` | `LibraryContext`, `withContext` |
| `System.OpenSSL.Provider` | `probeProvider`, `withProvider` |
| `System.OpenSSL.Error` | `OpenSSLError`, `describe` |
| `System.OpenSSL.Prim` | Raw, unsafe C FFI |

### Random byte generation

Random bytes can be generated using the default OpenSSL library context:

```idris
import Data.C.Array
import Crypto.OpenSSL

fill : {n : Nat} -> CArray s n Bits8 -> F1 s (Either OpenSSLError ())
fill = randomBytes PrivateRandom
```

Alternatively, random bytes can be generated using an explicitly managed
library context:

```idris
fillIn :
     {n : Nat}
  -> LibraryContext World
  -> CArray World n Bits8
  -> F1 World (Either OpenSSLError ())
fillIn ctx = randomBytesIn ctx PrivateRandom
```

The caller owns the array and must ensure that its allocation is live and
that concurrent operations do not access it unsafely. Private random
bytes do not imply secure heap allocation. Scrubbing does not erase copies
or guarantee that a caller will scrub a buffer on cancellation.

### Library contexts and providers

`withContext` allocates an isolated OpenSSL library context for the
duration of a computation. `withProvider` loads a provider into that
context and releases its acquired provider reference when the computation
returns.

```idris
example :
     {n : Nat}
  -> CArray World n Bits8
  -> IO (Either OpenSSLError ())
example dst = runIO $ withContext $ \ctx =>
  withProvider ctx "default" $
    randomBytesIn ctx PrivateRandom dst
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

### Error handling

OpenSSL errors are represented by the following data type:

```idris
data OpenSSLError
  = InvalidArgument
  | LengthOverflow
  | UnreportedFailure
  | NativeError Bits64
  | ResourceClosed
  | CleanupFailure OpenSSLError OpenSSLError
```

Native allocation results contain both the allocated pointer and the
captured error status. Temporary allocation-result wrappers are freed
independently of the resources they describe.

The shim owns the OpenSSL thread-local error queue for the duration of its
operations and captures only the first error code. Full error-stack
capture is deferred.

### Limitations

Managed resources are currently intended for sequential computations
executed on the same native thread. Concurrent resource borrowing and
release are not supported.

Scoped resource management guarantees cleanup when computations return
normally, including typed failures. Cleanup following runtime exceptions
or asynchronous cancellation is not currently guaranteed.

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
native allocation-result handling.

Idris2 tests cover initialization, capabilities, provider probes, scoped
library contexts, nested providers, typed callback failures and rejection
of escaped resource handles.
