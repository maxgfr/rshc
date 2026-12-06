#!/usr/bin/env bash
# End-to-end data-mode regression tests with ordinary text documents only.
set -euo pipefail
rshc=${1:?path to rshc required}
temp=$(mktemp -d "${TMPDIR:-/tmp}/rshc-data-test.XXXXXX")
trap 'rm -r -- "$temp"' EXIT

printf 'sample document\n' > "$temp/document.txt"
"$rshc" data keygen kem --suite pqbox-max --out "$temp/recipient"
"$rshc" data seal --to "$temp/recipient.pub" --input "$temp/document.txt" --output "$temp/document.pqb"
"$rshc" data open --key "$temp/recipient.sec" --input "$temp/document.pqb" --output "$temp/restored.txt"
cmp "$temp/document.txt" "$temp/restored.txt"
test ! -x "$temp/restored.txt"
"$rshc" data info "$temp/document.pqb"

# A key belonging to a different recipient must not open the document.
"$rshc" data keygen kem --suite pqbox-max --out "$temp/other"
if "$rshc" data open --key "$temp/other.sec" --input "$temp/document.pqb" --output "$temp/wrong.txt"; then
    echo 'wrong recipient key unexpectedly accepted' >&2
    exit 1
fi
test ! -e "$temp/wrong.txt"

printf 'invalid sealed data\n' > "$temp/invalid.pqb"
if "$rshc" data open --key "$temp/recipient.sec" --input "$temp/invalid.pqb" --output "$temp/invalid.txt"; then
    echo 'invalid sealed data unexpectedly accepted' >&2
    exit 1
fi
test ! -e "$temp/invalid.txt"

"$rshc" data keygen sign --suite pqbox-max --out "$temp/signer"
"$rshc" data sign --key "$temp/signer.sec" --input "$temp/document.txt" --output "$temp/document.sig"
"$rshc" data verify --key "$temp/signer.pub" --input "$temp/document.txt" --sig "$temp/document.sig"
printf 'modified document\n' > "$temp/changed.txt"
if "$rshc" data verify --key "$temp/signer.pub" --input "$temp/changed.txt" --sig "$temp/document.sig"; then
    echo 'modified document unexpectedly verified' >&2
    exit 1
fi

"$rshc" data hash --alg sha256 --input "$temp/document.txt"
"$rshc" data pack -o "$temp/documents.tar" "$temp/document.txt" "$temp/changed.txt"
test -f "$temp/documents.tar"
"$rshc" data selftest
echo 'Independent pqbox data-mode tests passed.'
