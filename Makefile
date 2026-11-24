.PHONY: lint test check
SHELL_FILES := harden.sh audit.sh tests/integration.sh

lint:
	shellcheck --severity=style $(SHELL_FILES)
	@for f in $(SHELL_FILES); do bash -n $$f; done

test:
	bats tests/

check: lint test
