# Tailcoat build targets. Requires Go 1.22 or newer.

GO      ?= go
BIN     := bin
PREFIX  ?= /usr/local
PROGRAMS := tailcoatd tailcoat tailcoat-helper

# A build of a release tag vX.Y.Z reports version X.Y.Z, with "-dirty" if
# the tree has uncommitted changes. Any other build names itself after its
# commit (see internal/version). "make VERSION=..." overrides both.
VERSION ?= $(shell git describe --tags --exact-match --dirty --match 'v[0-9]*' 2>/dev/null | sed 's/^v//')
LDFLAGS := $(if $(VERSION),-X github.com/olivwebf/tailcoat/internal/version.Agent=$(VERSION))

.PHONY: all build test vet fmt check install dist clean

all: build

build:
	@mkdir -p $(BIN)
	@for p in $(PROGRAMS); do \
		echo "building $$p"; \
		$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/$$p ./cmd/$$p || exit 1; \
	done

test:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then echo "needs gofmt:"; echo "$$unformatted"; exit 1; fi

# Everything CI runs.
check: fmt vet test

# Installs the three programs only; run "make build" first, as yourself.
# The service user, config and systemd units are separate steps; see
# README.md.
install:
	@for p in $(PROGRAMS); do \
		test -x $(BIN)/$$p || { echo "$(BIN)/$$p is missing: run 'make build' first"; exit 1; }; \
	done
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(addprefix $(BIN)/,$(PROGRAMS)) $(DESTDIR)$(PREFIX)/bin/

# The files of a release: for each architecture, an archive of the three
# programs with the systemd units, the example config and the documents, and
# a Debian package of the same programs (see packaging/deb/build.sh; it
# needs dpkg-deb); and one list of checksums. "make dist VERSION=1.2.3"; the release workflow runs
# it for a tag.
#
# The programs are built without cgo, so that they run whatever C library
# the server has. Built that way they find users in /etc/passwd only.
DIST       := dist
DIST_ARCHS := amd64 arm64
DIST_DOCS  := README.md LICENSE SECURITY.md CHANGELOG.md AGENTS.md

dist:
	@test -n "$(VERSION)" || { echo "make dist needs a version: make dist VERSION=1.2.3"; exit 1; }
	@rm -rf $(DIST) && mkdir -p $(DIST)
	@for arch in $(DIST_ARCHS); do \
		dir=$(DIST)/tailcoat-$(VERSION)-linux-$$arch; \
		mkdir -p $$dir; \
		for p in $(PROGRAMS); do \
			echo "building $$p for linux/$$arch"; \
			CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -buildvcs=false -ldflags '-s -w $(LDFLAGS)' -o $$dir/$$p ./cmd/$$p || exit 1; \
		done; \
		cp -r packaging $(DIST_DOCS) $$dir/ || exit 1; \
		mkdir $$dir/docs && cp docs/*.md $$dir/docs/ || exit 1; \
		SOURCE_DATE_EPOCH=0 packaging/deb/build.sh $(VERSION) $$arch $$dir $(DIST) || exit 1; \
		tar -C $(DIST) --sort=name --owner=0 --group=0 --numeric-owner --mtime='@0' \
			-czf $(DIST)/tailcoat-linux-$$arch.tar.gz tailcoat-$(VERSION)-linux-$$arch || exit 1; \
		rm -r $$dir; \
	done
	@cd $(DIST) && sha256sum *.tar.gz *.deb > SHA256SUMS && cat SHA256SUMS

clean:
	rm -rf $(BIN) $(DIST)
