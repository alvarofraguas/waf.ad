# Developer and release entry points. CI (.github/workflows/ci.yml) runs the
# same commands.

GO          ?= go
GOVULNCHECK ?= govulncheck

.PHONY: vet test race vuln check release

vet:
	$(GO) vet ./...
	GOOS=windows $(GO) vet ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

# Needs govulncheck (go install golang.org/x/vuln/cmd/govulncheck@latest) and
# the vulnerability database at vuln.go.dev.
vuln:
	$(GOVULNCHECK) ./...
	GOOS=windows $(GOVULNCHECK) ./...

check: vet race vuln

# make release TAG=v1.0.0   (the tag must exist and be the checked-out commit)
release: check
	@test -n "$(TAG)" || { echo "usage: make release TAG=vX.Y.Z" >&2; exit 2; }
	scripts/release.sh $(TAG)
