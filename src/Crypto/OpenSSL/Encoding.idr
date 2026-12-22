module Crypto.OpenSSL.Encoding

%default total

||| Binary DER or textual PEM. Exactly one encoded object is read.
public export
data EncodingFormat = DER | PEM

export
encodingFlag : EncodingFormat -> Int
encodingFlag DER = 0
encodingFlag PEM = 1
