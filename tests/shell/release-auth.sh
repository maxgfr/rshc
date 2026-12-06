#!/usr/bin/env bash
# Verify the detached release-signature workflow using only dummy files.
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
auth="$root/scripts/release-auth.sh"
pqbox=${PQBOX_BIN:-pqbox}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/rshc-auth-test.XXXXXX")
trap 'rm -r -- "$tmp"' EXIT
mkdir "$tmp/artifacts"
assets=(
    rshc-linux-x64 rshc-macos-arm64 rshc-macos-x64
    rshc-runner-linux-x64 rshc-runner-macos-arm64 rshc-runner-macos-x64
)
for asset in "${assets[@]}"; do
    printf 'test artifact %s\n' "$asset" > "$tmp/artifacts/$asset"
done

expect_failure() {
    if "$@"; then
        echo "Operation unexpectedly succeeded" >&2
        exit 1
    fi
}

"$pqbox" keygen sign --suite pqbox-max --out "$tmp/key"
"$pqbox" keygen sign --suite pqbox-max --out "$tmp/other"
bash "$auth" sign v1.2.3 "$tmp/key.sec" "$tmp/artifacts"
bash "$auth" verify v1.2.3 "$tmp/key.pub" "$tmp/artifacts"

# Wrong release tag, wrong signing key, and accidental replacement.
expect_failure bash "$auth" verify v1.2.4 "$tmp/key.pub" "$tmp/artifacts"
expect_failure bash "$auth" verify v1.2.3 "$tmp/other.pub" "$tmp/artifacts"
expect_failure bash "$auth" sign v1.2.3 "$tmp/key.sec" "$tmp/artifacts"

# A changed or missing file must never verify.
asset="$tmp/artifacts/rshc-linux-x64"
cp "$asset" "$tmp/original"
printf 'changed\n' > "$asset"
expect_failure bash "$auth" verify v1.2.3 "$tmp/key.pub" "$tmp/artifacts"
mv "$tmp/original" "$asset"
mv "$asset" "$tmp/original"
expect_failure bash "$auth" verify v1.2.3 "$tmp/key.pub" "$tmp/artifacts"
ln -s "$tmp/original" "$asset"
expect_failure bash "$auth" verify v1.2.3 "$tmp/key.pub" "$tmp/artifacts"
rm -- "$asset"
mv "$tmp/original" "$asset"

# A changed manifest must fail cryptographic verification.
manifest="$tmp/artifacts/rshc-release.manifest"
cp "$manifest" "$tmp/original"
printf 'tampered\n' >> "$manifest"
expect_failure bash "$auth" verify v1.2.3 "$tmp/key.pub" "$tmp/artifacts"
mv "$tmp/original" "$manifest"

signature="$tmp/artifacts/rshc-release.manifest.sig"
cp "$signature" "$tmp/original"
printf 'invalid signature\n' > "$signature"
expect_failure bash "$auth" verify v1.2.3 "$tmp/key.pub" "$tmp/artifacts"
mv "$tmp/original" "$signature"
bash "$auth" verify v1.2.3 "$tmp/key.pub" "$tmp/artifacts"
echo 'Release authentication regression tests passed.'
