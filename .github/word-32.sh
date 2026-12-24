set -eu
sh /racket.sh --in-place --dest /racket > /dev/null
PATH=/racket/bin:$PATH
racket -e '(when (fixnum? #xFFFFFFFF) (error "this Racket would run the unchecked round"))'
cp -r /checkout /keccak
cd /keccak
raco pkg install --batch --no-docs --auto --name keccak
raco test -x -p keccak
