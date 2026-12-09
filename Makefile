include .project/gomod-project.mk
PROJ_PACKAGE := ${REPO_NAME}
BUILD_FLAGS=
# LDFLAGS sets the build version reported by xpkitui (internal/version).
LDFLAGS=-ldflags "-X github.com/effective-security/xpkitui/internal/version.build=$(GIT_VERSION)"

# Left out of the coverage total: the entry point.
export COVERAGE_EXCLUSIONS="main\.go"

.PHONY: *

.SILENT:

default: help

all: clean tools generate change_log covtest

#
# clean produced files
#
clean:
	go clean ./...
	rm -rf \
		${COVPATH} \
		${PROJ_BIN}

# Tool versions. They are pinned to releases tested with this module's Go
# version and .golangci.yaml; `@latest` would let a golangci-lint major bump
# break the lint configuration. To update: change the version here, run
# `make tools lint covtest` on a clean checkout, and commit the result
# together with any .golangci.yaml change the new release needs.
GOLANGCI_LINT_VERSION ?= v2.15.0
COV_REPORT_VERSION ?= v1.2.1
GOVULNCHECK_VERSION ?= v1.8.0

tools:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	go install github.com/effective-security/cov-report/cmd/cov-report@$(COV_REPORT_VERSION)
	go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

# The import rules of Documentation/design/DESIGN.md, section 3.1. The check
# is a part of lint.
check-imports:
	echo "Running check-imports"
	./scripts/check-imports.sh

lint: check-imports

version:
	echo "$(GIT_VERSION)"

change_log:
	echo "Recent changes" > ./change_log.txt
	echo "Build Version: $(GIT_VERSION)" >> ./change_log.txt
	echo "Commit: $(GIT_HASH)" >> ./change_log.txt
	echo "==================================" >> ./change_log.txt
	git log -n 20 --pretty=oneline --abbrev-commit >> ./change_log.txt

hashbin:
	mkdir -p bin && echo "hash:" > ./build_log.txt

build: hashbin
	echo "*** Building xpkitui"
	go build ${BUILD_FLAGS} ${LDFLAGS} -o ${PROJ_ROOT}/bin/xpkitui ./cmd/xpkitui
	md5sum ./bin/xpkitui >> ./build_log.txt
