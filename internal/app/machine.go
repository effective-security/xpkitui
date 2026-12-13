package app

import (
	"os"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/provider"
)

// readMachine returns what the program is, with the kinds of providers its
// build has, and the machine it runs on: the evidence of a session records
// them, and its preflight checks them.
func readMachine() (evidence.Tool, evidence.Host, error) {
	var kinds []string
	for _, c := range provider.Built() {
		if c.Excluded == "" {
			kinds = append(kinds, string(c.Type))
		}
	}
	tool, err := evidence.ReadTool(kinds)
	if err != nil {
		return evidence.Tool{}, evidence.Host{}, err
	}
	host, err := evidence.ReadHost(os.Getenv)
	if err != nil {
		return evidence.Tool{}, evidence.Host{}, err
	}
	return tool, host, nil
}
