keccak-rkt
=========

The [Keccak](https://keccak.team/keccak.html) hash functions, written in
Racket: Ethereum's `keccak256`, the SHA-3 and SHAKE functions of [FIPS
202](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf), and the sponge
they are made from.

```
raco pkg install keccak
```

`keccak256` is the hash of [Solidity function
selectors](https://docs.soliditylang.org/en/latest/abi-spec.html#function-selector).

```racket
> (require keccak)
> (bytes->hex-string (subbytes (keccak256 "transfer(address,uint256)") 0 4))
"a9059cbb"
```

__Note:__ Keccak-256 is **not** SHA3-256. The standard changed the padding of
the message, so `keccak256` does not match the `sha3-256` digest of the Racket
[crypto](https://docs.racket-lang.org/crypto/index.html) library.
`FIPS202-SHA3-256` does.

```racket
> (bytes->hex-string (subbytes (keccak256 #"") 0 4))
"c5d24601"
> (bytes->hex-string (subbytes (FIPS202-SHA3-256 #"") 0 4))
"a7ffc6f8"
```

The manual is at <https://docs.racket-lang.org/keccak/index.html>.

## Tests

```
raco test -p keccak
```
