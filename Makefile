include .project/gomod-project.mk
PROJ_PACKAGE := ${REPO_NAME}
BUILD_FLAGS=
# LDFLAGS sets the build version reported by xpkitui (internal/version).
LDFLAGS=-ldflags "-X github.com/effective-security/xpkitui/internal/version.build=$(GIT_VERSION)"

# Left out of the coverage total: the entry point.
export COVERAGE_EXCLUSIONS="main\.go"

.PHONY: *

.SILENT:

# The included makefile has targets of its own, and the first of them would
# be what a plain `make` runs.
.DEFAULT_GOAL := help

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

# Fixtures of the gated tests (internal/testenv). A test that needs one is
# skipped without it, and fails without it when XPKI_INTEGRATION=required,
# as in CI.
#
# The script, scripts/fixture-lib.sh and docker-compose.yml are taken from
# xpki at commit b4ab8ad8e41b (v2.1.337); the target of xpki also runs
# hsm-tool on the new token, which this module does not build. The locations
# are those of xpki, so one SoftHSM token and one set of local-kms containers
# serve the tests of both repositories: SOFTHSM_CONFIG is the path of
# testenv.SoftHSMConfig, and SOFTHSM_DIR/softhsm2.conf that of
# testenv.SoftHSMConf. They are per user and not in the shared /tmp: the
# fixture holds a PIN and a PKCS#11 module that gets loaded.
XPKI_USER_DIR := ${HOME}/.xpki
SOFTHSM_DIR := ${XPKI_USER_DIR}/softhsm2pqc
SOFTHSM_CONFIG := ${XPKI_USER_DIR}/softhsm_unittest.json
# A softhsm2pqc release tarball to install SoftHSM from, for a machine without
# Docker; empty for the image of the softhsm service in docker-compose.yml.
SOFTHSM_TARBALL ?=

# SoftHSM with the post-quantum algorithms (softhsm2pqc) is copied out of its
# image into SOFTHSM_DIR, which gets its own softhsm2.conf and a new token;
# the token that was there is erased. The machine needs Docker, x86-64 Linux
# and glibc 2.38 or newer, and no installed SoftHSM.
hsmconfig:
	echo "*** Running hsmconfig"
	mkdir -p "${XPKI_USER_DIR}"
	chmod 700 "${XPKI_USER_DIR}"
	./scripts/config-softhsm.sh \
		--dir "${SOFTHSM_DIR}" \
		--slot xpki_unittest \
		--out-cfg "${SOFTHSM_CONFIG}" \
		$(if ${SOFTHSM_TARBALL},--tarball "${SOFTHSM_TARBALL}")
	echo ""

start-local-kms:
	echo "*** starting local-kms"
	docker compose -f docker-compose.yml -p xpki-kms up -d --force-recreate --remove-orphans

# Reduced builds. A build tag of xpki leaves one provider out of the
# binary, and a build without cgo leaves out the PKCS#11 provider; About
# says what a build has (provider.Built). test-tags vets and tests every
# package with each tag alone, with the three together, which leaves the
# provider in memory, and without cgo. XPKI_INTEGRATION is cleared for it: a
# test of a provider that is left out is not in the build, and a test that
# needs a fixture is skipped without it, so the target needs neither SoftHSM
# nor local-kms.
PROVIDER_TAGS := xpki_without_aws,xpki_without_gcp,xpki_without_pkcs11
comma := ,

test-tags:
	echo "*** Running tests of the reduced builds"
	for tags in $(subst ${comma}, ,${PROVIDER_TAGS}) ${PROVIDER_TAGS}; do \
		echo "vet and test -tags $$tags" ; \
		go vet -tags $$tags ./... || exit 1 ; \
		XPKI_INTEGRATION= go test -tags $$tags ./... || exit 1 ; \
	done
	echo "vet and test with CGO_ENABLED=0"
	CGO_ENABLED=0 go vet ./...
	XPKI_INTEGRATION= CGO_ENABLED=0 go test ./...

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

# The SHA-256 of the binary goes to the build log. Linux has sha256sum and
# macOS has shasum; a machine with neither still builds.
SHA256SUM := $(shell command -v sha256sum 2>/dev/null || { command -v shasum >/dev/null 2>&1 && echo "shasum -a 256"; })

build: hashbin
	echo "*** Building xpkitui"
	go build ${BUILD_FLAGS} ${LDFLAGS} -o ${PROJ_ROOT}/bin/xpkitui ./cmd/xpkitui
	if [ -n "${SHA256SUM}" ]; then ${SHA256SUM} ./bin/xpkitui >> ./build_log.txt; else echo "no checksum tool" >> ./build_log.txt; fi
