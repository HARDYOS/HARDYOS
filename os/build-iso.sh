#!/bin/bash
# Builds the HardlineOS live/installer ISO in a privileged Debian 13 container.
# Works in WSL2 (with Docker Desktop or Docker Engine) and on any Linux host.
#
# Usage: os/build-iso.sh            (expects dist/hardyos-core_*.deb from `make deb`)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=${VERSION:-$("$ROOT/scripts/version.sh")}
# The build image: debian:trixie from Docker Hub by default. Docker Hub
# sometimes refuses anonymous pulls for a while; the default is then
# retried with backoff and, failing that, taken from the official images'
# public mirror on Amazon ECR (the same Docker official image). An IMAGE
# given explicitly is only retried, never replaced.
DEFAULT_IMAGE=debian:trixie
MIRROR_IMAGE=public.ecr.aws/docker/library/debian:trixie
IMAGE=${IMAGE:-$DEFAULT_IMAGE}

# An image reference never starts with "-": refuse one that would be read
# as an option by docker.
case $IMAGE in
  -*|*[[:space:]]*)
    echo "IMAGE must be an image reference (got \"$IMAGE\")." >&2
    exit 1
    ;;
esac

if ! command -v docker >/dev/null; then
  echo "Docker is required. In WSL2, install Docker Desktop with WSL integration or Docker Engine." >&2
  exit 1
fi

# pull_image IMAGE: pulls it (or finds it locally), trying a few times.
pull_image() {
  local img=$1 delay=5 i
  if docker image inspect "$img" >/dev/null 2>&1; then
    return 0
  fi
  for i in 1 2 3 4; do
    if docker pull -q "$img" >/dev/null; then
      return 0
    fi
    if [ "$i" -lt 4 ]; then
      echo "Pulling $img failed (attempt $i); trying again in ${delay}s..." >&2
      sleep "$delay"
      delay=$((delay * 2))
    fi
  done
  return 1
}

if ! pull_image "$IMAGE"; then
  if [ "$IMAGE" = "$DEFAULT_IMAGE" ] && pull_image "$MIRROR_IMAGE"; then
    echo "Docker Hub refused $DEFAULT_IMAGE; using the same official image from $MIRROR_IMAGE." >&2
    IMAGE=$MIRROR_IMAGE
  else
    echo "Couldn't pull the build image $IMAGE." >&2
    exit 1
  fi
fi
# Resolve the image once and build with exactly what is logged: its ID
# (sha256 of its configuration) names one local image, whatever the tag
# points at later. The registry digest is logged too when there is one (a
# locally built or loaded image has none).
IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$IMAGE")
case $IMAGE_ID in
  sha256:[0-9a-f]*) ;;
  *)
    echo "Couldn't read the ID of the build image $IMAGE." >&2
    exit 1
    ;;
esac
REPO_DIGEST=$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' "$IMAGE" 2>/dev/null || true)
echo "Build image: $IMAGE (${REPO_DIGEST:-no registry digest, local image}; id $IMAGE_ID)"

mkdir -p "$ROOT/dist"
echo "Building HardlineOS $VERSION ISO in $IMAGE (this takes 15-40 minutes)..."
docker run --rm --privileged \
  -e VERSION="$VERSION" \
  -v "$ROOT:/src" \
  -v hardyos-live-build:/build \
  "$IMAGE_ID" bash /src/os/build-in-container.sh
