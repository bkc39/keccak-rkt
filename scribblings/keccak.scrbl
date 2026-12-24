#lang scribble/manual

@(require scribble/example
          (for-label file/sha1
                     keccak
                     racket/base
                     racket/contract/base))

@(define keccak-eval (make-base-eval '(require keccak)))

@title{keccak}
@author{bkc}

@defmodule[keccak]

The @hyperlink["https://keccak.team/keccak.html"]{Keccak} hash functions,
written in Racket: Ethereum's @racket[keccak256], the SHA-3 and SHAKE
functions of
@hyperlink["https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf"]{FIPS 202},
and the sponge they are made from.

@bold{License.} This package is distributed under @bold{Apache-2.0} or
@bold{MIT}, at your option.

@bold{Acknowledgements.} Keccak is the work of Guido Bertoni, Joan Daemen,
Michaël Peeters and Gilles Van Assche. The expected values in the tests were
checked against Python's @tt{hashlib} and
@hyperlink["https://www.pycryptodome.org"]{PyCryptodome}.

@bold{AI Disclosure.} This package and its documentation were created with the
use of AI tools.

@section[#:tag "ethereum"]{Ethereum}

@defproc[(keccak256 [message (or/c string? bytes?)]) bytes?]{

Returns the 32 bytes of Keccak-256, the hash that Ethereum uses, for example
in a
@hyperlink["https://docs.soliditylang.org/en/latest/abi-spec.html#function-selector"]{Solidity
function selector}. A string is hashed as its UTF-8 encoding.

Keccak-256 is not SHA3-256. The standard changed the padding of the message,
so @racket[FIPS202-SHA3-256], like the @tt{sha3-256} digest of the
@hyperlink["https://docs.racket-lang.org/crypto/index.html"]{crypto} library,
returns other bytes.

@examples[#:eval keccak-eval
  (bytes->hex-string (keccak256 #""))
  (bytes->hex-string (subbytes (keccak256 "transfer(address,uint256)") 0 4))
  (bytes->hex-string (FIPS202-SHA3-256 #""))]}

@section[#:tag "fips-202"]{SHA-3 and SHAKE}

@deftogether[(@defproc[(FIPS202-SHA3-224 [message bytes?]) bytes?]
              @defproc[(FIPS202-SHA3-256 [message bytes?]) bytes?]
              @defproc[(FIPS202-SHA3-384 [message bytes?]) bytes?]
              @defproc[(FIPS202-SHA3-512 [message bytes?]) bytes?])]{

The SHA-3 hash functions. They return 28, 32, 48 and 64 bytes.

@examples[#:eval keccak-eval
  (bytes->hex-string (FIPS202-SHA3-224 #"abc"))
  (bytes-length (FIPS202-SHA3-512 #"abc"))]}

@deftogether[(@defproc[(FIPS202-SHAKE128 [message bytes?]
                                         [output-length exact-nonnegative-integer?])
                       bytes?]
              @defproc[(FIPS202-SHAKE256 [message bytes?]
                                         [output-length exact-nonnegative-integer?])
                       bytes?])]{

The extendable-output functions. They return @racket[output-length] bytes,
and a shorter output is the start of a longer one.

@examples[#:eval keccak-eval
  (bytes->hex-string (FIPS202-SHAKE128 #"abc" 8))
  (bytes->hex-string (FIPS202-SHAKE128 #"abc" 16))
  (bytes->hex-string (FIPS202-SHAKE256 #"abc" 16))]}

@section[#:tag "sponge"]{The sponge}

@deftogether[(@defproc[(Keccak [rate (and/c (integer-in 8 1600)
                                            (λ (n) (zero? (remainder n 8))))]
                               [capacity (and/c exact-integer? (=/c (- 1600 rate)))]
                               [message bytes?]
                               [suffix byte?]
                               [output-length exact-nonnegative-integer?])
                       bytes?]
              @defproc[(keccak [rate (and/c (integer-in 8 1600)
                                            (λ (n) (zero? (remainder n 8))))]
                               [capacity (and/c exact-integer? (=/c (- 1600 rate)))]
                               [message (or/c string? bytes?)]
                               [suffix byte?]
                               [output-length exact-nonnegative-integer?])
                       bytes?])]{

The sponge over the permutation Keccak-@italic{f}[1600], which every function
above is a case of. It returns @racket[output-length] bytes. @racket[keccak]
hashes a string as its UTF-8 encoding.

@racket[rate] and @racket[capacity] are in bits. @racket[suffix] holds the
bits that follow the message, lowest bit first, and then the 1 bit that opens
the padding: @racketvalfont{#x01} for Keccak, @racketvalfont{#x06} for SHA-3
and @racketvalfont{#x1F} for SHAKE.

@examples[#:eval keccak-eval
  (equal? (Keccak 1088 512 #"abc" #x01 32) (keccak256 #"abc"))
  (equal? (Keccak 1152 448 #"abc" #x06 28) (FIPS202-SHA3-224 #"abc"))
  (equal? (Keccak 1344 256 #"abc" #x1F 16) (FIPS202-SHAKE128 #"abc" 16))
  (equal? (keccak 1088 512 "abc" #x01 32) (keccak256 #"abc"))
  (eval:error (Keccak 1088 256 #"abc" #x01 32))]}

@section[#:tag "hexadecimal"]{Hexadecimal}

@racket[bytes->hex-string] and @racket[hex-string->bytes] are exported from
@racketmodname[file/sha1] as they are.

@(close-eval keccak-eval)
