#!/usr/bin/env bash
# Sign or verify a release manifest without executing any artifact.
set -euo pipefail

if [[ $# -ne 4 || ( "$1" != sign && "$1" != verify ) ]]; then
    echo "Usage: $0 {sign|verify} vX.Y.Z KEY_FILE ARTIFACT_DIR" >&2
    exit 2
fi

mode=$1
version=$2
key=$3
directory=$4
pqbox=${PQBOX_BIN:-pqbox}

if ! [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Expected a release tag in the form vX.Y.Z" >&2
    exit 2
fi
if [[ ! -f "$key" || ! -d "$directory" ]]; then
    echo "A key file and an artifact directory are required" >&2
    exit 2
fi
command -v "$pqbox" >/dev/null || { echo "pqbox CLI is required" >&2; exit 2; }

directory=$(cd -- "$directory" && pwd -P)
manifest="$directory/rshc-release.manifest"
signature="$directory/rshc-release.manifest.sig"

# Fixed order and fixed names bind the version and all six distribution files.
assets=(
    rshc-linux-x64
    rshc-macos-arm64
    rshc-macos-x64
    rshc-runner-linux-x64
    rshc-runner-macos-arm64
    rshc-runner-macos-x64
)

make_manifest() {
    local asset file digest
    printf 'rshc-release-manifest-v1\nversion %s\n' "$version"
    for asset in "${assets[@]}"; do
        file="$directory/$asset"
        if [[ ! -f "$file" || -L "$file" ]]; then
            echo "Missing or non-regular release artifact: $asset" >&2
            return 1
        fi
        digest=$("$pqbox" hash --alg sha256 --input "$file") || return 1
        if ! [[ "$digest" =~ ^[a-f0-9]{64}$ ]]; then
            echo "Invalid digest from pqbox for $asset" >&2
            return 1
        fi
        printf 'sha256 %s %s\n' "$digest" "$asset"
    done
}

if [[ "$mode" == sign ]]; then
    if [[ -e "$manifest" || -L "$manifest" || -e "$signature" || -L "$signature" ]]; then
        echo "Release authentication files already exist; refusing to replace them" >&2
        exit 1
    fi
    # Stage next to the destination so exclusive hard links can publish files
    # without overwriting an existing manifest or signature.
    tmp=$(mktemp -d "$directory/.rshc-auth.XXXXXX")
else
    if [[ ! -f "$manifest" || ! -f "$signature" || -L "$manifest" || -L "$signature" ]]; then
        echo "Missing or non-regular release authentication files" >&2
        exit 1
    fi
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/rshc-auth.XXXXXX")
fi
trap 'rm -r -- "$tmp"' EXIT

if [[ "$mode" == sign ]]; then
    make_manifest > "$tmp/manifest"
    # pqbox accepts only its Max (ML-DSA-87 + ECDSA P-384) suite by default.
    "$pqbox" sign --key "$key" --input "$tmp/manifest" --output "$tmp/signature"
    ln -- "$tmp/manifest" "$manifest"
    if ! ln -- "$tmp/signature" "$signature"; then
        rm -- "$manifest"
        exit 1
    fi
    echo "Release manifest signed: $manifest"
else
    # Verify against an independently trusted public key before checking the
    # canonical manifest and the hashes of the downloaded artifacts.
    "$pqbox" verify --key "$key" --sig "$signature" --input "$manifest"
    make_manifest > "$tmp/manifest"
    if ! cmp -s "$tmp/manifest" "$manifest"; then
        echo "Release version or artifact digest does not match the signed manifest" >&2
        exit 1
    fi
    echo "Release $version: signature and all six artifact digests verified"
fi
