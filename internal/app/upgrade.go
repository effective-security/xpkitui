package app

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/upgrade"
	"github.com/effective-security/xpkitui/internal/version"
)

// commandUpgrade is the command of runUpgrade, as kong names it.
const commandUpgrade = "upgrade"

// upgradeCmd is xpkitui upgrade (DESIGN.md, section 13). From and
// Checksums are the files of an upgrade without a network, which go
// together: the archive and the checksum file, with its signature next to
// it.
type upgradeCmd struct {
	From      string `name:"from" type:"path" and:"offline" placeholder:"ARCHIVE" help:"Install from this archive of a release, for a machine without a network; with --checksums"`
	Checksums string `name:"checksums" type:"path" and:"offline" placeholder:"FILE" help:"The checksums.txt of the release of --from; its signature, checksums.txt.minisig, is next to it"`
}

// runUpgrade installs the latest release in place of the executable, or
// the release of the files of --from and --checksums: the signature of
// the checksum file and the digest of the archive are verified before the
// executable is replaced, and the previous one is kept. ctrl+c, or a
// terminal that is closed, stops it, and the executable stays as it was.
// The settings of the network are those of the state file.
func runUpgrade(cfg config, cmd upgradeCmd) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	fail := func(err error) int {
		_, _ = fmt.Fprintln(cfg.errOut, "xpkitui: upgrade:", kit.SanitizeLine(err.Error()))
		if errors.Is(err, upgrade.ErrHalfway) {
			// the error names where the executable is
			_, _ = fmt.Fprintln(cfg.errOut, "Give it its name again to start xpkitui.")
			return exitError
		}
		_, _ = fmt.Fprintln(cfg.errOut, "The executable was not changed.")
		return exitError
	}

	build := cmp.Or(cfg.build, version.Current().String())
	newInstaller := cfg.installer
	if newInstaller == nil {
		newInstaller = upgrade.NewInstaller
	}
	in, err := newInstaller()
	if err != nil {
		return fail(err)
	}
	in.Report = func(line string) {
		_, _ = fmt.Fprintln(cfg.out, kit.SanitizeLine(line))
	}

	var res *upgrade.Result
	if cmd.From != "" {
		// no network: nothing of the settings is needed
		res, err = in.InstallFrom(ctx, build, cmd.From, cmd.Checksums)
	} else {
		store, notice := openState(cfg.statePath)
		if notice != "" {
			_, _ = fmt.Fprintln(cfg.errOut, "xpkitui:", kit.SanitizeLine(notice))
		}
		client, cerr := updateClient(cfg.api, store.Settings())
		if cerr != nil {
			return fail(errors.WithMessage(cerr, "the proxy of the settings"))
		}
		res, err = in.Upgrade(ctx, client, build)
	}
	if errors.Is(err, upgrade.ErrUpToDate) {
		if cmd.From != "" {
			_, _ = fmt.Fprintln(cfg.out, "This is "+kit.SanitizeLine(build)+", the release of the files: there is nothing to upgrade.")
		} else {
			_, _ = fmt.Fprintln(cfg.out, "This is the latest release, "+kit.SanitizeLine(build)+": there is nothing to upgrade.")
		}
		return exitOK
	}
	if err != nil {
		return fail(err)
	}
	to := kit.SanitizeLine(res.To)
	_, _ = fmt.Fprintln(cfg.out, "xpkitui "+kit.SanitizeLine(res.From)+" was upgraded to "+to+": "+kit.SanitizeLine(res.Path))
	if res.Old != "" {
		_, _ = fmt.Fprintln(cfg.out, "The previous executable is "+kit.SanitizeLine(res.Old)+"; to go back, rename it to "+kit.SanitizeLine(res.Path)+".")
	} else {
		_, _ = fmt.Fprintln(cfg.out, "The previous executable was not kept.")
	}
	_, _ = fmt.Fprintln(cfg.out, "Start xpkitui again to use "+to+".")
	return exitOK
}
