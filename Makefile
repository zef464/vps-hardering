.PHONY: lint test check checksums
SHELL_FILES := harden.sh audit.sh tests/integration.sh
RELEASE_FILES := harden.sh audit.sh harden.conf.example

lint:
	shellcheck --severity=style $(SHELL_FILES)
	@for f in $(SHELL_FILES); do bash -n $$f; done

test:
	bats tests/

check: lint test

# SHA256SUMS for a release: verify on the server with `sha256sum -c SHA256SUMS`
checksums:
	sha256sum $(RELEASE_FILES) > SHA256SUMS
