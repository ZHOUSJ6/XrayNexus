#!/bin/sh
# Publish exactly the preview version in VERSION. Requires a multi-platform builder.
set -eu
cd "$(dirname "$0")/.."
version=$(cat VERSION)
repository=zhousj6/xray-nexus
image="$repository:$version"
if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]+$'; then
    echo "Expected a preview version, e.g. 0.1.0-preview.1" >&2
    exit 1
fi
grep -Fq "NEXUS_IMAGE:-$image}" deploy/compose.yaml || {
    echo "Compose image and VERSION disagree" >&2
    exit 1
}
if result=$(docker buildx imagetools inspect "$image" 2>&1); then
    echo "Refusing to overwrite existing tag $image" >&2
    exit 1
else
    case "$result" in
        *"not found"*|*"manifest unknown"*) ;;
        *) printf '%s\n' "$result" >&2; exit 1 ;;
    esac
fi
docker buildx build --platform linux/amd64,linux/arm64 \
    --build-arg "VERSION=$version" --provenance=false --tag "$image" --push .
docker buildx imagetools inspect "$image"
