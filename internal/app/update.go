package app

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/upgrade"
	"github.com/effective-security/xpkitui/internal/version"
)

// commandVersion is the command of runVersion, as kong names it.
const commandVersion = "version"

// versionCmd is xpkitui version: the version of the program and, with
// --check, the latest release (DESIGN.md, section 13).
type versionCmd struct {
	Check bool `name:"check" help:"Ask GitHub for the latest release and compare it with this build, with the network settings of About"`
}

// updateClient returns the client of the GitHub API with the network
// settings of About: the proxy and the timeout of a request, the one About
// shows when none was chosen (ops.DefaultHTTPTimeout). api is the address
// of the API; the one of GitHub when empty.
func updateClient(api string, settings state.Settings) (*upgrade.Client, error) {
	proxy, err := ops.ParseProxy(settings.Proxy)
	if err != nil {
		return nil, err
	}
	return upgrade.NewClient(upgrade.ClientOptions{
		API:     api,
		Proxy:   proxy,
		Timeout: settingTimeout(settings.HTTPTimeout),
	}), nil
}

// settingTimeout is the timeout of a request for the seconds of the
// settings: the default About shows for none, and the longest duration for
// a number of seconds that is longer, written to the state file by hand,
// which About shows as it is. The product would overflow otherwise.
func settingTimeout(seconds int) time.Duration {
	switch {
	case seconds <= 0:
		return ops.DefaultHTTPTimeout
	case int64(seconds) > math.MaxInt64/int64(time.Second):
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(seconds) * time.Second
}

// checkUpdate returns the check of About: the latest release next to
// build, in one sentence.
func checkUpdate(api, build string) func(ctx context.Context, settings state.Settings) (string, error) {
	return func(ctx context.Context, settings state.Settings) (string, error) {
		client, err := updateClient(api, settings)
		if err != nil {
			return "", err
		}
		status, err := upgrade.Check(ctx, client, build)
		if err != nil {
			return "", err
		}
		return status.Text(), nil
	}
}

// runVersion prints the version and, with --check, what the latest
// release is. The settings of the network are those of the state file.
func runVersion(cfg config, cmd versionCmd) int {
	build := version.Current().String()
	_, _ = fmt.Fprintln(cfg.out, build)
	if !cmd.Check {
		return exitOK
	}
	store, notice := openState(cfg.statePath)
	if notice != "" {
		// the error of a state file quotes what it has
		_, _ = fmt.Fprintln(cfg.errOut, "xpkitui:", kit.SanitizeLine(notice))
	}
	client, err := updateClient(cfg.api, store.Settings())
	if err != nil {
		_, _ = fmt.Fprintln(cfg.errOut, "xpkitui: the proxy of the settings:", kit.SanitizeLine(err.Error()))
		return exitError
	}
	status, err := upgrade.Check(context.Background(), client, build)
	if err != nil {
		_, _ = fmt.Fprintln(cfg.errOut, "xpkitui: check for updates:", kit.SanitizeLine(err.Error()))
		return exitError
	}
	_, _ = fmt.Fprintln(cfg.out, kit.SanitizeLine(status.Text()))
	if status.Newer() || status.Unknown {
		_, _ = fmt.Fprintln(cfg.out, status.Latest.Page())
	}
	return exitOK
}
