#!/usr/bin/env bash
# End-to-end data-mode regression tests with ordinary text documents only.
set -euo pipefail
rshc=${1:?path to rshc required}
temp=$(mktemp -d "${TMPDIR:-/tmp}/rshc-data-test.XXXXXX")
trap 'rm -r -- "$temp"' EXIT

printf 'sample document\n' > "$temp/document.txt"
"$rshc" keygen kem --out "$temp/recipient"
"$rshc" seal --to "$temp/recipient.pub" --input "$temp/document.txt" --output "$temp/document.pqb"
"$rshc" open --key "$temp/recipient.sec" --input "$temp/document.pqb" --output "$temp/restored.txt"
cmp "$temp/document.txt" "$temp/restored.txt"
test ! -x "$temp/restored.txt"
if cmp -s "$temp/document.txt" "$temp/document.pqb"; then
    echo 'sealed document is identical to plaintext' >&2
    exit 1
fi
info=$("$rshc" info "$temp/document.pqb")
printf '%s\n' "$info" | grep -E '^suite:[[:space:]]+pqbox-max$'

# A key belonging to a different recipient must not open the document.
"$rshc" keygen kem --out "$temp/other"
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

"$rshc" keygen sign --out "$temp/signer"
"$rshc" sign --key "$temp/signer.sec" --input "$temp/document.txt" --output "$temp/document.sig"
info=$("$rshc" info "$temp/document.sig")
printf '%s\n' "$info" | grep -E '^suite:[[:space:]]+pqbox-max$'
"$rshc" data verify --key "$temp/signer.pub" --input "$temp/document.txt" --sig "$temp/document.sig"
printf 'modified document\n' > "$temp/changed.txt"
if "$rshc" data verify --key "$temp/signer.pub" --input "$temp/changed.txt" --sig "$temp/document.sig"; then
    echo 'modified document unexpectedly verified' >&2
    exit 1
fi

"$rshc" hash --alg sha256 --input "$temp/document.txt"
"$rshc" pack -o "$temp/documents.tar" "$temp/document.txt" "$temp/changed.txt"
test -f "$temp/documents.tar"
"$rshc" selftest
echo 'Independent pqbox data-mode tests passed.'
