module Crypto.OpenSSL.Random

import Data.C.Array
import System.OpenSSL.Prim
import System.OpenSSL.Error
import System.OpenSSL.Context

%default total

||| Selects OpenSSL's public or private random generator.
public export
data RandomSource = PublicRandom | PrivateRandom

flag : RandomSource -> Int
flag PublicRandom = 0
flag PrivateRandom = 1

||| Fills an existing byte array. On native failure the array is scrubbed.
||| PrivateRandom uses OpenSSL's private random generator, not secure heap.
export
randomBytes : {n : Nat} -> RandomSource -> CArray s n Bits8
           -> F1 s (Either OpenSSLError ())
randomBytes source dst t =
  if n > 4294967295
     then Left LengthOverflow # t
     else let rc # t := ffi (prim__random (unsafeUnwrap dst)
                                           (cast n) (flag source)) t
           in fromStatus rc # t

||| Fill an array using the random generator of a live library context.
||| A closed context is rejected rather than using the default context.
export
randomBytesIn : {n : Nat} -> LibraryContext World -> RandomSource
             -> CArray World n Bits8 -> F1 World (Either OpenSSLError ())
randomBytesIn ctx source dst t =
  if n > 4294967295
     then Left LengthOverflow # t
     else unsafeWithContextPtr ctx
            (\p, t => let rc # t := ffi (prim__randomIn p (unsafeUnwrap dst)
                                                       (cast n) (flag source)) t
                       in fromStatus rc # t) t
