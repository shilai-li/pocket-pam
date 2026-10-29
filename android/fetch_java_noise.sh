#!/usr/bin/env bash
# Fetches java-noise (MIT licence, https://github.com/jchambers/java-noise) for
# the app into android/third_party/java-noise (not committed), at the commit
# and with the patch verified for A3 (docs/protocol_v2.md §14).
set -euo pipefail

REPO=https://github.com/jchambers/java-noise
COMMIT=4de5aefbf2bb19bf2efcfbe97d3d13231e693488
PATCH_SHA256=bc06b550ace315e2652b1b58a663dc956f09dbebdeeaabd9396db67fc83757b3
TREE_SHA256=0141ad85d8d065c503d69ba3f2ee2df8632749f0cdcaf7ea17486307d92bd6fd
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dest=$here/third_party/java-noise
patch=$here/java_noise_android.patch

got_patch=$(sha256sum "$patch" | awk '{print $1}')
if [ "$got_patch" != "$PATCH_SHA256" ]; then
    echo "java-noise: patch SHA-256 $got_patch does not match pinned $PATCH_SHA256" >&2
    exit 1
fi

if [ ! -d "$dest/.git" ]; then
    mkdir -p "$here/third_party"
    git clone --quiet --no-checkout "$REPO" "$dest"
else
    origin_url=$(git -C "$dest" remote get-url origin)
    if [ "$origin_url" != "$REPO" ]; then
        echo "java-noise: existing origin '$origin_url' does not match pinned '$REPO'" >&2
        exit 1
    fi
fi

git -C "$dest" fetch --quiet origin
git -C "$dest" checkout --quiet --force --detach "$COMMIT"
git -C "$dest" clean -fdq
head=$(git -C "$dest" rev-parse HEAD)
if [ "$head" != "$COMMIT" ]; then
    echo "java-noise: HEAD $head is not the pinned $COMMIT" >&2
    exit 1
fi
if [ -n "$(git -C "$dest" status --porcelain)" ]; then
    echo "java-noise: the working tree differs from $COMMIT" >&2
    exit 1
fi
# The only local change: Android's ByteBuffer.flip() returns Buffer, so four
# `return x.flip();` lines need a cast to compile (A3).
git -C "$dest" apply "$patch"

got_tree=$(cd "$dest" && find src/main/java LICENSE -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | awk '{print $1}')
if [ "$got_tree" != "$TREE_SHA256" ]; then
    echo "java-noise: patched source tree SHA-256 $got_tree does not match pinned $TREE_SHA256" >&2
    exit 1
fi

echo "java-noise $COMMIT ready in $dest, with java_noise_android.patch applied and verified"
