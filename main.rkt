#lang racket/base

(require racket/contract/base
         (only-in file/sha1 bytes->hex-string hex-string->bytes)
         "private/sponge.rkt")

(provide bytes->hex-string
         hex-string->bytes
         (contract-out
          [keccak256 (-> (or/c string? bytes?) bytes?)]
          [keccak (sponge/c (or/c string? bytes?))]
          [Keccak (sponge/c bytes?)]
          [FIPS202-SHAKE128 (-> bytes? exact-nonnegative-integer? bytes?)]
          [FIPS202-SHAKE256 (-> bytes? exact-nonnegative-integer? bytes?)]
          [FIPS202-SHA3-224 (-> bytes? bytes?)]
          [FIPS202-SHA3-256 (-> bytes? bytes?)]
          [FIPS202-SHA3-384 (-> bytes? bytes?)]
          [FIPS202-SHA3-512 (-> bytes? bytes?)]))

(define (multiple-of-8? n)
  (zero? (remainder n 8)))

(define (sponge/c message/c)
  (->i ([rate (and/c (integer-in 8 1600) multiple-of-8?)]
        [capacity (rate) (and/c exact-integer? (=/c (- 1600 rate)))]
        [message message/c]
        [suffix byte?]
        [output-length exact-nonnegative-integer?])
       [digest bytes?]))

(define keccak-suffix #x01)
(define sha3-suffix #x06)
(define shake-suffix #x1F)

(define (security->rate-in-bytes security)
  (- 200 (quotient security 4)))

(define (message->bytes message)
  (if (string? message)
      (string->bytes/utf-8 message)
      message))

(define (Keccak rate capacity message suffix output-length)
  (sponge (quotient rate 8) suffix message output-length))

(define (keccak rate capacity message suffix output-length)
  (Keccak rate capacity (message->bytes message) suffix output-length))

(define (keccak256 message)
  (sponge (security->rate-in-bytes 256) keccak-suffix (message->bytes message) 32))

(define (shake security message output-length)
  (sponge (security->rate-in-bytes security) shake-suffix message output-length))

(define (FIPS202-SHAKE128 message output-length)
  (shake 128 message output-length))

(define (FIPS202-SHAKE256 message output-length)
  (shake 256 message output-length))

(define (sha3 digest-bits message)
  (sponge (security->rate-in-bytes digest-bits) sha3-suffix message (quotient digest-bits 8)))

(define (FIPS202-SHA3-224 message)
  (sha3 224 message))

(define (FIPS202-SHA3-256 message)
  (sha3 256 message))

(define (FIPS202-SHA3-384 message)
  (sha3 384 message))

(define (FIPS202-SHA3-512 message)
  (sha3 512 message))
