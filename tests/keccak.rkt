#lang racket/base

(module+ test
  (require keccak
           racket/file
           racket/match
           racket/runtime-path
           rackunit)

  (define-runtime-path vectors-path "vectors.rktd")

  (define vectors (file->value vectors-path))

  (define digesters
    (hash 'keccak256 (λ (message _) (keccak256 message))
          'FIPS202-SHA3-224 (λ (message _) (FIPS202-SHA3-224 message))
          'FIPS202-SHA3-256 (λ (message _) (FIPS202-SHA3-256 message))
          'FIPS202-SHA3-384 (λ (message _) (FIPS202-SHA3-384 message))
          'FIPS202-SHA3-512 (λ (message _) (FIPS202-SHA3-512 message))
          'FIPS202-SHAKE128 FIPS202-SHAKE128
          'FIPS202-SHAKE256 FIPS202-SHAKE256))

  (define (pattern n)
    (define message (make-bytes n))
    (for ([i (in-range n)])
      (bytes-set! message i (modulo (+ (* 31 i) n) 256)))
    message)

  (define (accumulated digests)
    (define joined (apply bytes-append digests))
    (bytes->hex-string (sha256-bytes joined)))

  (for ([entry (in-list (hash-ref vectors 'digests))])
    (match-define (list name message expected) entry)
    (define digest (hash-ref digesters name))
    (define output-length (quotient (string-length expected) 2))
    (test-equal? (format "~a of ~a bytes" name (quotient (string-length message) 2))
                 (bytes->hex-string (digest (hex-string->bytes message) output-length))
                 expected))

  (for ([entry (in-list (hash-ref vectors 'message-sweeps))])
    (match-define (list name start end output-length expected) entry)
    (define digest (hash-ref digesters name))
    (test-equal? (format "~a of every length from ~a to ~a" name start (sub1 end))
                 (accumulated (for/list ([n (in-range start end)])
                                (digest (pattern n) output-length)))
                 expected))

  (for ([entry (in-list (hash-ref vectors 'output-sweeps))])
    (match-define (list name message start end expected) entry)
    (define digest (hash-ref digesters name))
    (test-equal? (format "~a to every length from ~a to ~a" name start (sub1 end))
                 (accumulated (for/list ([output-length (in-range start end)])
                                (digest (hex-string->bytes message) output-length)))
                 expected))

  (for ([entry (in-list (hash-ref vectors 'sponge-sweeps))])
    (match-define (list rate suffix message-lengths output-lengths expected) entry)
    (test-equal? (format "Keccak with rate ~a and suffix ~a" rate suffix)
                 (accumulated (for*/list ([n (in-list message-lengths)]
                                          [output-length (in-list output-lengths)])
                                (Keccak rate (- 1600 rate) (pattern n) suffix output-length)))
                 expected))

  (test-case "Solidity function selectors"
    (for ([entry (in-list '(("transfer(address,uint256)" "a9059cbb")
                            ("main()" "dffeadd0")
                            ("run_example()" "d142d10d")
                            ("increaseVotePower(uint256,uint256)" "75e02cd9")
                            ("claimDomainFunds(address,uint256)" "53b9f589")))])
      (match-define (list signature selector) entry)
      (check-equal? (bytes->hex-string (subbytes (keccak256 signature) 0 4)) selector)))

  (test-case "a string is hashed as its UTF-8 encoding"
    (check-equal? (keccak256 "naïve λ") (keccak256 (string->bytes/utf-8 "naïve λ")))
    (check-equal? (keccak 1088 512 "naïve λ" #x01 32) (keccak256 "naïve λ")))

  (test-case "the named functions are Keccak with the parameters of FIPS 202"
    (define message (pattern 300))
    (check-equal? (keccak256 message) (Keccak 1088 512 message #x01 32))
    (check-equal? (FIPS202-SHA3-224 message) (Keccak 1152 448 message #x06 28))
    (check-equal? (FIPS202-SHA3-256 message) (Keccak 1088 512 message #x06 32))
    (check-equal? (FIPS202-SHA3-384 message) (Keccak 832 768 message #x06 48))
    (check-equal? (FIPS202-SHA3-512 message) (Keccak 576 1024 message #x06 64))
    (check-equal? (FIPS202-SHAKE128 message 500) (Keccak 1344 256 message #x1F 500))
    (check-equal? (FIPS202-SHAKE256 message 500) (Keccak 1088 512 message #x1F 500)))

  (test-case "a shorter output is the start of a longer one"
    (define long (FIPS202-SHAKE128 #"abc" 400))
    (for ([output-length (in-list '(0 1 167 168 169 399))])
      (check-equal? (FIPS202-SHAKE128 #"abc" output-length) (subbytes long 0 output-length))))

  (test-case "the message is left as it was"
    (define message (pattern 300))
    (keccak256 message)
    (check-equal? message (pattern 300)))

  (test-case "hashes running in other threads do not disturb each other"
    (define message (pattern 300000))
    (define expected (keccak256 message))
    (define results (make-channel))
    (for ([_ (in-range 4)])
      (thread (λ () (channel-put results (keccak256 message)))))
    (for ([_ (in-range 4)])
      (check-equal? (channel-get results) expected)))

  (test-case "arguments that are no sponge are refused"
    (check-exn #rx"Keccak: contract violation.*given: 0"
               (λ () (Keccak 1088 0 #"" #x01 32)))
    (check-exn #rx"Keccak: contract violation.*given: 1089"
               (λ () (Keccak 1089 511 #"" #x01 32)))
    (check-exn #rx"Keccak: contract violation.*given: 0"
               (λ () (Keccak 0 1600 #"" #x01 32)))
    (check-exn #rx"Keccak: contract violation.*given: 1608"
               (λ () (Keccak 1608 -8 #"" #x01 32)))
    (check-exn #rx"Keccak: contract violation.*given: \"abc\""
               (λ () (Keccak 1088 512 "abc" #x01 32)))
    (check-exn #rx"Keccak: contract violation.*given: 512.0"
               (λ () (Keccak 1088 512.0 #"" #x01 32)))
    (check-exn #rx"Keccak: contract violation.*given: 256"
               (λ () (Keccak 1088 512 #"" 256 32)))
    (check-exn #rx"Keccak: contract violation.*given: -1"
               (λ () (Keccak 1088 512 #"" -1 32)))
    (check-exn #rx"Keccak: contract violation.*given: -1"
               (λ () (Keccak 1088 512 #"" #x01 -1)))
    (check-exn #rx"keccak: contract violation.*given: 0"
               (λ () (keccak 1088 0 "abc" #x01 32)))
    (check-exn #rx"keccak256: contract violation.*given: 'abc"
               (λ () (keccak256 'abc)))
    (check-exn #rx"FIPS202-SHA3-256: contract violation.*given: \"abc\""
               (λ () (FIPS202-SHA3-256 "abc")))
    (check-exn #rx"FIPS202-SHAKE128: contract violation.*given: 1.5"
               (λ () (FIPS202-SHAKE128 #"abc" 1.5)))))
