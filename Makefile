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
# are apart from those of xpki (~/.xpki, the token xpki_unittest, the
# project xpki-kms on the ports 14555 and 14556), so the tests of the two
# repositories do not share a token or an emulator: SOFTHSM_CONFIG is the
# path of testenv.SoftHSMConfig, and SOFTHSM_DIR/softhsm2.conf that of
# testenv.SoftHSMConf. They are per user and not in the shared /tmp: the
# fixture holds a PIN and a PKCS#11 module that gets loaded.
#
# The token configuration is also copied to DEV_TOKEN_CONFIGS, the
# examples of etc/dev that name the token (etc/dev/README.md). The copies
# are ignored by git: they have the paths of this machine.
XPKITUI_USER_DIR := ${HOME}/.xpkitui
SOFTHSM_DIR := ${XPKITUI_USER_DIR}/softhsm2pqc
SOFTHSM_CONFIG := ${XPKITUI_USER_DIR}/softhsm_unittest.json
SOFTHSM_TOKEN := xpkitui_unittest
DEV_TOKEN_CONFIGS := etc/dev/crypto/softhsm.json etc/dev/ceremony/softhsm.json
KMS_PROJECT := xpkitui-kms
# A softhsm2pqc release tarball to install SoftHSM from, for a machine without
# Docker; empty for the image of the softhsm service in docker-compose.yml.
SOFTHSM_TARBALL ?=

# SoftHSM with the post-quantum algorithms (softhsm2pqc) is copied out of its
# image into SOFTHSM_DIR, which gets its own softhsm2.conf and a new token;
# the token that was there is erased. The machine needs Docker, x86-64 Linux
# and glibc 2.38 or newer, and no installed SoftHSM.
hsmconfig:
	echo "*** Running hsmconfig"
	mkdir -p "${XPKITUI_USER_DIR}"
	chmod 700 "${XPKITUI_USER_DIR}"
	./scripts/config-softhsm.sh \
		--dir "${SOFTHSM_DIR}" \
		--slot ${SOFTHSM_TOKEN} \
		--out-cfg "${SOFTHSM_CONFIG}" \
		$(if ${SOFTHSM_TARBALL},--tarball "${SOFTHSM_TARBALL}")
	for cfg in ${DEV_TOKEN_CONFIGS}; do install -m 600 "${SOFTHSM_CONFIG}" "$$cfg"; done
	echo ""

start-local-kms:
	echo "*** starting local-kms"
	docker compose -f docker-compose.yml -p ${KMS_PROJECT} up -d --force-recreate --remove-orphans

stop-local-kms:
	echo "*** stopping local-kms"
	docker compose -f docker-compose.yml -p ${KMS_PROJECT} down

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

# release builds the archive of a release for the platform of the machine,
# in dist/: the binary, built with cgo (every provider) and -trimpath, with
# the version of the release, and LICENSE and README.md. RELEASE_VERSION
# is the version: GIT_VERSION, or the tag that the workflow of a release
# gives. The binary must report it. Documentation/release.md has the rest
# of a release.
RELEASE_VERSION ?= $(GIT_VERSION)
RELEASE_NAME = xpkitui_$(RELEASE_VERSION)_$(shell go env GOOS)_$(shell go env GOARCH)
DIST := ${PROJ_ROOT}/dist
# the archive does not keep the owner of the builder, nor the extended
# attributes of macOS (bsdtar), which GNU tar warns about
ifeq ($(shell go env GOOS),darwin)
RELEASE_TAR := COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs --uid 0 --gid 0 --numeric-owner
else
RELEASE_TAR := tar --owner=0 --group=0 --numeric-owner
endif

release:
	echo "*** Building ${RELEASE_NAME}"
	rm -rf "${DIST}/${RELEASE_NAME}" "${DIST}/${RELEASE_NAME}.tar.gz"
	mkdir -p "${DIST}/${RELEASE_NAME}"
	CGO_ENABLED=1 go build -trimpath \
		-ldflags "-X github.com/effective-security/xpkitui/internal/version.build=$(RELEASE_VERSION)" \
		-o "${DIST}/${RELEASE_NAME}/xpkitui" ./cmd/xpkitui
	test "$$("${DIST}/${RELEASE_NAME}/xpkitui" --version)" = "$(RELEASE_VERSION)" || \
		{ echo "the binary does not report $(RELEASE_VERSION)"; exit 1; }
	cp LICENSE README.md "${DIST}/${RELEASE_NAME}/"
	${RELEASE_TAR} -C "${DIST}" -czf "${DIST}/${RELEASE_NAME}.tar.gz" "${RELEASE_NAME}"
	echo "${DIST}/${RELEASE_NAME}.tar.gz"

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
