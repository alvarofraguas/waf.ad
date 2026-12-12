#!/usr/bin/env bash
# Runs this package's tests, including the network namespace test, in a
# privileged Linux container. For a development machine that has no network
# namespaces (macOS). The namespaces live and die inside the container; no
# site is contacted. The container needs the nftables and iproute2 packages.
#
# Usage: internal/attach/netns-in-docker.sh [image]   (default alpine:3)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
out="$(mktemp -d "${TMPDIR:-/tmp}/wea-attach.XXXXXX")"
trap 'rm -rf "$out"' EXIT
arch="$(docker info --format '{{.Architecture}}')"
case "$arch" in aarch64) arch=arm64 ;; x86_64) arch=amd64 ;; esac
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$out/attach.test" ./internal/attach
docker run --rm --privileged -e WEA_NETNS=require -v "$out:/w:ro" "${1:-alpine:3}" \
  sh -c 'command -v nft >/dev/null && command -v ip >/dev/null || apk add --no-cache nftables iproute2 >/dev/null; exec /w/attach.test -test.v'
