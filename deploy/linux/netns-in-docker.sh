#!/usr/bin/env bash
# Runs this directory's tests, including the network namespace test of the
# installed IPv6 front door, in a privileged Linux container. For a
# development machine that has no network namespaces (macOS). The namespaces
# live and die inside the container; no site is contacted. The container
# needs bash, nftables and iproute2 (ip and ss).
#
# Usage: deploy/linux/netns-in-docker.sh [image]   (default alpine:3)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
out="$(mktemp -d "${TMPDIR:-/tmp}/wea-deploy.XXXXXX")"
trap 'rm -rf "$out"' EXIT
arch="$(docker info --format '{{.Architecture}}')"
case "$arch" in aarch64) arch=arm64 ;; x86_64) arch=amd64 ;; esac
export GOOS=linux GOARCH="$arch" CGO_ENABLED=0
go test -c -o "$out/deploy.test" ./deploy/linux
go build -o "$out/bin/" ./cmd/frontdoor ./cmd/attach
# The tests read the scripts and units beside them and the front door's
# fixture pack parts, so the tree is mounted read-only at the same depth.
docker run --rm --privileged -e WEA_NETNS=require -e WEA_DEPLOY_BIN=/w/bin \
  -v "$out:/w:ro" -v "$PWD:/src:ro" -w /src/deploy/linux "${1:-alpine:3}" \
  sh -c 'for t in bash nft ip ss; do command -v $t >/dev/null || { apk add --no-cache bash nftables iproute2 >/dev/null; break; }; done; exec /w/deploy.test -test.v'
