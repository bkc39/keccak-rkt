#lang racket/base

(provide zero-state
         state-xor-byte!
         state-byte
         keccak-f1600!)

(require racket/stxparam
         racket/unsafe/ops
         syntax/parse/define
         (for-syntax racket/base
                     racket/syntax))

;; A fixnum is too narrow for a lane of 64 bits, so lane x + 5y is two halves
;; of 32 bits: the low one at index 2(x + 5y), the high one after it.
;; Only this module writes a half, and each stays an exact integer from 0 to
;; 2^32 - 1.  The unchecked round depends on that.

(struct state (halves))

(define (zero-state)
  (state (make-vector 50 0)))

(define (half-of j)
  (arithmetic-shift j -2))

(define (bit-offset j)
  (arithmetic-shift (bitwise-and j 3) 3))

(define (arithmetic-shift-right n bits)
  (arithmetic-shift n (- bits)))

(define (state-xor-byte! state j byte)
  (define halves (state-halves state))
  (define index (half-of j))
  (define shifted (arithmetic-shift (bitwise-and byte #xFF) (bit-offset j)))
  (vector-set! halves index (bitwise-xor (vector-ref halves index) shifted)))

(define (state-byte state j)
  (define half (vector-ref (state-halves state) (half-of j)))
  (bitwise-and #xFF (arithmetic-shift-right half (bit-offset j))))

(define-syntax-parameter word-xor #f)
(define-syntax-parameter word-and #f)
(define-syntax-parameter word-ior #f)
(define-syntax-parameter word-shift-left #f)
(define-syntax-parameter word-shift-right #f)

(begin-for-syntax
  (define parts '(low high))

  (define (other part)
    (if (eq? part 'low) 'high 'low))

  (define (half-id prefix lane part)
    (format-id #'here "~a~a-~a" prefix lane part))

  (define (half-index lane part)
    (+ (* 2 lane) (if (eq? part 'low) 0 1)))

  (define rotations
    '(0 1 62 28 27
      36 44 6 55 20
      3 10 43 25 39
      41 45 15 21 8
      18 2 61 56 14))

  (define (destination lane)
    (define-values (y x) (quotient/remainder lane 5))
    (+ y (* 5 (modulo (+ (* 2 x) (* 3 y)) 5))))

  (define (rotated prefix lane part n)
    (define-values (swaps bits) (quotient/remainder n 32))
    (define-values (near far)
      (if (zero? swaps)
          (values part (other part))
          (values (other part) part)))
    (cond
      [(zero? bits) (half-id prefix lane near)]
      [else
       #`(word-ior
          (word-shift-left (word-and #,(half-id prefix lane near)
                                     #,(sub1 (expt 2 (- 32 bits))))
                           #,bits)
          (word-shift-right #,(half-id prefix lane far) #,(- 32 bits)))]))

  (define (state-bindings halves)
    (for*/list ([lane (in-range 25)] [part (in-list parts)])
      #`[#,(half-id 'a lane part) (vector-ref #,halves #,(half-index lane part))]))

  (define (theta-bindings)
    (append
     (for*/list ([x (in-range 5)] [part (in-list parts)])
       #`[#,(half-id 'c x part)
          (word-xor #,@(for/list ([y (in-range 5)])
                         (half-id 'a (+ x (* 5 y)) part)))])
     (for*/list ([x (in-range 5)] [part (in-list parts)])
       #`[#,(half-id 'd x part)
          (word-xor #,(half-id 'c (modulo (+ x 4) 5) part)
                    #,(rotated 'c (modulo (+ x 1) 5) part 1))])
     (for*/list ([lane (in-range 25)] [part (in-list parts)])
       #`[#,(half-id 't lane part)
          (word-xor #,(half-id 'a lane part)
                    #,(half-id 'd (remainder lane 5) part))])))

  (define (rho-pi-bindings)
    (for*/list ([(n lane) (in-indexed rotations)] [part (in-list parts)])
      #`[#,(half-id 'b (destination lane) part) #,(rotated 't lane part n)]))

  (define (chi-iota-forms halves constant-low constant-high)
    (for*/list ([lane (in-range 25)] [part (in-list parts)])
      (define-values (y x) (quotient/remainder lane 5))
      (define (in-row dx)
        (half-id 'b (+ (* 5 y) (modulo (+ x dx) 5)) part))
      (define constant
        (if (eq? part 'low) constant-low constant-high))
      #`(vector-set! #,halves #,(half-index lane part)
                     (word-xor #,(in-row 0)
                               (word-and (word-xor #,(in-row 1) #xFFFFFFFF) #,(in-row 2))
                               #,@(if (zero? lane) (list constant) '()))))))

(define-syntax-parse-rule (round-steps halves:id constant-low:id constant-high:id)
  #:with (binding ...) (append (state-bindings #'halves)
                               (theta-bindings)
                               (rho-pi-bindings))
  #:with (form ...) (chi-iota-forms #'halves #'constant-low #'constant-high)
  (let* (binding ...)
    form ...))

(define-syntax-parse-rule (define-round name:id
                            #:xor xor:id
                            #:and and:id
                            #:ior ior:id
                            #:shift-left shift-left:id
                            #:shift-right shift-right:id)
  (define (name halves constant-low constant-high)
    (syntax-parameterize ([word-xor (make-rename-transformer #'xor)]
                          [word-and (make-rename-transformer #'and)]
                          [word-ior (make-rename-transformer #'ior)]
                          [word-shift-left (make-rename-transformer #'shift-left)]
                          [word-shift-right (make-rename-transformer #'shift-right)])
      (round-steps halves constant-low constant-high))))

(define-round round!/checked
  #:xor bitwise-xor
  #:and bitwise-and
  #:ior bitwise-ior
  #:shift-left arithmetic-shift
  #:shift-right arithmetic-shift-right)

(define-round round!/unchecked
  #:xor unsafe-fxxor
  #:and unsafe-fxand
  #:ior unsafe-fxior
  #:shift-left unsafe-fxlshift
  #:shift-right unsafe-fxrshift)

(define round!
  (if (fixnum? #xFFFFFFFF)
      round!/unchecked
      round!/checked))

(define round-constants
  '(#x0000000000000001 #x0000000000008082 #x800000000000808A #x8000000080008000
    #x000000000000808B #x0000000080000001 #x8000000080008081 #x8000000000008009
    #x000000000000008A #x0000000000000088 #x0000000080008009 #x000000008000000A
    #x000000008000808B #x800000000000008B #x8000000000008089 #x8000000000008003
    #x8000000000008002 #x8000000000000080 #x000000000000800A #x800000008000000A
    #x8000000080008081 #x8000000000008080 #x0000000080000001 #x8000000080008008))

(define round-constants-low
  (map (λ (constant) (bitwise-and constant #xFFFFFFFF)) round-constants))

(define round-constants-high
  (map (λ (constant) (arithmetic-shift-right constant 32)) round-constants))

(define (keccak-f1600! state)
  (define halves (state-halves state))
  (for ([low (in-list round-constants-low)]
        [high (in-list round-constants-high)])
    (round! halves low high)))

(module+ test
  (require racket/vector
           rackunit)

  (test-case "a byte goes in and comes out at its own place"
    (for ([j (in-range 200)])
      (define state (zero-state))
      (state-xor-byte! state j #xA5)
      (check-equal? (for/list ([k (in-range 200)] #:unless (zero? (state-byte state k))) k)
                    (list j))
      (check-equal? (state-byte state j) #xA5)))

  (test-case "only the low 8 bits of a byte reach the state"
    (define state (zero-state))
    (state-xor-byte! state 3 (+ #x5A (expt 2 70)))
    (check-equal? (state-halves state)
                  (vector-append (vector (arithmetic-shift #x5A 24)) (make-vector 49 0))))

  (test-case "the checked and the unchecked round agree"
    (when (fixnum? #xFFFFFFFF)
      (define checked (make-vector 50 0))
      (define unchecked (make-vector 50 0))
      (for* ([_ (in-range 10)]
             [(low high) (in-parallel round-constants-low round-constants-high)])
        (round!/checked checked low high)
        (round!/unchecked unchecked low high)
        (check-equal? checked unchecked)))))
