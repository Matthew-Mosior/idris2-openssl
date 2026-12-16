module Crypto.OpenSSL.Memory

import Data.C.Array
import System.OpenSSL.Prim
import System.OpenSSL.Error

%default total

||| Scrubs an existing array without freeing its storage.
export
cleanse : {n : Nat} -> CArray s n Bits8
       -> F1 s (Either OpenSSLError ())
cleanse dst t =
  if n > 4294967295
     then Left LengthOverflow # t
     else let rc # t := ffi (prim__cleanse (unsafeUnwrap dst) (cast n)) t
           in fromStatus rc # t

||| Compares two arrays of the same length using CRYPTO_memcmp.
||| Runtime depends on length, not the contents of the arrays.
export
constantTimeEqual : {n : Nat} -> CArray s n Bits8 -> CArray s n Bits8
                 -> F1 s (Either OpenSSLError Bool)
constantTimeEqual lhs rhs t =
  if n > 4294967295
     then Left LengthOverflow # t
     else let rc # t := ffi (prim__equal (unsafeUnwrap lhs)
                                          (unsafeUnwrap rhs) (cast n)) t
           in case rc of
                0 => Right False # t
                1 => Right True # t
                _ => Left InvalidArgument # t
