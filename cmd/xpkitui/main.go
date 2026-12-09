// Command xpkitui is a terminal UI for xpki: key ceremonies, provider
// configurations, profiles, and everything hsm-tool and xpki-tool do.
package main

import (
	"os"

	"github.com/effective-security/xpkitui/internal/app"
)

func main() {
	os.Exit(app.Main(os.Args, os.Stdout, os.Stderr))
}
