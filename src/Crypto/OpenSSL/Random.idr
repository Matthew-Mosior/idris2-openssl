module Crypto.OpenSSL.Random

import Data.C.Array
import System.OpenSSL.Prim
import System.OpenSSL.Error
import System.OpenSSL.Context

%default total

||| Selects OpenSSL's public or private random generator.
|||
public export
data RandomSource = PublicRandom | PrivateRandom

||| Encode the selected random generator for the native shim.
|||
flag : RandomSource -> Int
flag PublicRandom = 0
flag PrivateRandom = 1

||| Fill a raw buffer using the selected default-context random generator.
|||
randomPtr : Nat -> RandomSource -> AnyPtr
         -> F1 World (Either OpenSSLError ())
randomPtr n source dst t =
  if n > 4294967295
     then Left LengthOverflow # t
     else statusResult (prim__randomDefaultResult dst (cast n) (flag source)) t

||| Fill a raw buffer using the random generator of a live library context.
|||
randomPtrIn : Nat -> LibraryContext World -> RandomSource -> AnyPtr
           -> F1 World (Either OpenSSLError ())
randomPtrIn n ctx source dst t =
  if n > 4294967295
     then Left LengthOverflow # t
     else unsafeWithContextPtr ctx
            (\p => statusResult (prim__randomResult p dst
                                                     (cast n) (flag source) 1)) t

||| Fills an existing byte array. On native failure the array is scrubbed.
||| PrivateRandom uses OpenSSL's private random generator, not secure heap.
|||
export
randomBytes : {n : Nat} -> RandomSource -> CArray World n Bits8
           -> F1 World (Either OpenSSLError ())
randomBytes source dst = randomPtr n source (unsafeUnwrap dst)

||| Fill an array using the random generator of a live library context.
||| A closed context is rejected rather than using the default context.
|||
export
randomBytesIn : {n : Nat} -> LibraryContext World -> RandomSource
             -> CArray World n Bits8 -> F1 World (Either OpenSSLError ())
randomBytesIn ctx source dst = randomPtrIn n ctx source (unsafeUnwrap dst)

||| Fill a caller-owned scrubbable array. Release it using frees1.
||| PrivateRandom selects a generator, not secure heap storage.
|||
export
randomBytesS : {n : Nat} -> RandomSource -> CArrayS World n Bits8
            -> F1 World (Either OpenSSLError ())
randomBytesS source dst = randomPtr n source (unsafeUnwrap dst)

||| Fill a scrubbable array using a live library context.
||| The caller retains ownership and must release it using frees1.
|||
export
randomBytesInS : {n : Nat} -> LibraryContext World -> RandomSource
              -> CArrayS World n Bits8 -> F1 World (Either OpenSSLError ())
randomBytesInS ctx source dst = randomPtrIn n ctx source (unsafeUnwrap dst)
