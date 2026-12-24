#lang racket/base

(provide sponge)

(require "permutation.rkt")

(define (absorb! state input start end)
  (for ([j (in-naturals)]
        [byte (in-bytes input start end)])
    (state-xor-byte! state j byte)))

(define (squeeze! state output start end)
  (for ([j (in-naturals)]
        [position (in-range start end)])
    (bytes-set! output position (state-byte state j))))

(define (sponge rate-in-bytes suffix input output-length)
  (define state (zero-state))
  (define input-length (bytes-length input))
  (define tail-length (remainder input-length rate-in-bytes))
  (define tail-start (- input-length tail-length))
  (for ([start (in-range 0 tail-start rate-in-bytes)])
    (absorb! state input start (+ start rate-in-bytes))
    (keccak-f1600! state))
  (absorb! state input tail-start input-length)
  (state-xor-byte! state tail-length suffix)
  ;; A suffix of 8 bits leaves no room in the last byte of a block for the
  ;; closing bit of the padding, which then goes into a block of its own.
  (when (and (>= suffix #x80) (= tail-length (sub1 rate-in-bytes)))
    (keccak-f1600! state))
  (state-xor-byte! state (sub1 rate-in-bytes) #x80)
  (define output (make-bytes output-length))
  (for ([start (in-range 0 output-length rate-in-bytes)])
    (keccak-f1600! state)
    (squeeze! state output start (min output-length (+ start rate-in-bytes))))
  output)
