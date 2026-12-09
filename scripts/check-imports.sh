#!/usr/bin/env bash
#
# Checks the import rules of Documentation/design/DESIGN.md, section 3.1:
#
#   1. Only the packages of the screen import Bubble Tea and its libraries:
#      cmd/xpkitui, internal/app, internal/tui and what is under it, and
#      internal/tuitest. The rule covers test files.
#   2. Only internal/tui/form imports huh.
#   3. No package imports a command of xpki (xpki/v2/cmd/...): xpkitui calls
#      the xpki packages, and never the code of hsm-tool or xpki-tool. A test
#      file may: the parity test compares the command lines.
#
# Usage: scripts/check-imports.sh [directory of the module]
# Prints the violations and exits with status 1 when there is one.

set -euo pipefail

cd "${1:-.}"
module=$(go list -m)

# one line for every import: <package> code|test <imported package>
imports=$(go list -f '{{$p := .ImportPath}}{{range .Imports}}{{$p}} code {{.}}{{"\n"}}{{end}}{{range .TestImports}}{{$p}} test {{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{$p}} test {{.}}{{"\n"}}{{end}}' ./...)

echo "${imports}" | awk -v module="${module}" '
BEGIN {
	screen = "^" module "/(cmd/xpkitui|internal/app|internal/tuitest|internal/tui(/.*)?)$"
	form = module "/internal/tui/form"
}
$3 ~ /^(charm\.land|github\.com\/charmbracelet)\// && $1 !~ screen {
	printf "%s imports %s: only the packages of the screen import Bubble Tea and its libraries\n", $1, $3
	bad = 1
}
$3 ~ /^(charm\.land|github\.com\/charmbracelet)\/huh(\/|$)/ && $1 != form {
	printf "%s imports %s: only internal/tui/form imports huh\n", $1, $3
	bad = 1
}
$2 == "code" && $3 ~ /^github\.com\/effective-security\/xpki\/v2\/cmd(\/|$)/ {
	printf "%s imports %s: xpkitui calls the xpki packages, not the commands\n", $1, $3
	bad = 1
}
END { exit bad }
'
