module Crypto.OpenSSL.Memory

import Data.C.Array
import System.OpenSSL.Prim
import System.OpenSSL.Error

%default total

||| Scrub a raw buffer after checking that its length is representable.
|||
cleansePtr : Nat -> AnyPtr -> F1 s (Either OpenSSLError ())
cleansePtr n dst t =
  if n > 4294967295
     then Left LengthOverflow # t
     else let rc # t := ffi (prim__cleanse dst (cast n)) t
           in fromStatus rc # t

||| Compare raw buffers of equal length using the native constant-time
||| comparison.
|||
equalPtr : Nat -> AnyPtr -> AnyPtr -> F1 s (Either OpenSSLError Bool)
equalPtr n lhs rhs t =
  if n > 4294967295
     then Left LengthOverflow # t
     else let rc # t := ffi (prim__equal lhs rhs (cast n)) t
           in case rc of
                0 => Right False # t
                1 => Right True # t
                _ => Left InvalidArgument # t

||| Scrubs an existing array without freeing its storage.
|||
export
cleanse : {n : Nat} -> CArray s n Bits8
       -> F1 s (Either OpenSSLError ())
cleanse dst = cleansePtr n (unsafeUnwrap dst)

||| Compares two arrays of the same length using CRYPTO_memcmp.
||| Runtime depends on length, not the contents of the arrays.
|||
export
constantTimeEqual : {n : Nat} -> CArray s n Bits8 -> CArray s n Bits8
                 -> F1 s (Either OpenSSLError Bool)
constantTimeEqual lhs rhs = equalPtr n (unsafeUnwrap lhs) (unsafeUnwrap rhs)

||| Scrub a scrubbable array without freeing it.
|||
export
cleanseS : {n : Nat} -> CArrayS s n Bits8
        -> F1 s (Either OpenSSLError ())
cleanseS dst = cleansePtr n (unsafeUnwrap dst)

||| Compare equal-length scrubbable arrays using CRYPTO_memcmp.
|||
export
constantTimeEqualS : {n : Nat} -> CArrayS s n Bits8 -> CArrayS s n Bits8
                  -> F1 s (Either OpenSSLError Bool)
constantTimeEqualS lhs rhs = equalPtr n (unsafeUnwrap lhs) (unsafeUnwrap rhs)
