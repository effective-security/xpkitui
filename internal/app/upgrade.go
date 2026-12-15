package app

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/release"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/upgrade"
	"github.com/effective-security/xpkitui/internal/version"
)

// commandUpgrade is the command of runUpgrade, as kong names it.
const commandUpgrade = "upgrade"

// What the upgrade prints when it does not change the executable.
const (
	upgradePrefix   = "xpkitui: upgrade: "
	notChangedText  = "The executable was not changed."
	halfwayText     = "Give it its name again to start xpkitui."
	sessionOpenText = upgradePrefix + "a ceremony session is not sealed: "
	sessionsText    = "A session is resumed and sealed only by the executable that opened it, " +
		"and the version of the tool is part of its evidence. Resume it in the Ceremony " +
		"workspace (7) and close or abort it, then run xpkitui upgrade again."
	otherSessionText = "xpkitui: a ceremony session opened by another executable is not sealed, " +
		"which this one cannot resume: "
	noSessionsText = "xpkitui: the ceremony sessions were not looked at."
	olderText      = "An upgrade does not go back to an older release."
	notReleaseText = "This build has no version of a release: no release can be compared with it."
	linuxOS        = "linux"
	darwinOS       = "darwin"
	shaLinux       = "sha256sum"
	shaDarwin      = "shasum -a 256"
)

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
	var in *upgrade.Installer
	fail := func(err error) int {
		var open *sessionsOpen
		if errors.As(err, &open) {
			for _, dir := range open.dirs {
				_, _ = fmt.Fprintln(cfg.errOut, sessionOpenText+kit.SanitizeLine(dir))
			}
			_, _ = fmt.Fprintln(cfg.errOut, sessionsText)
			_, _ = fmt.Fprintln(cfg.errOut, notChangedText)
			return exitError
		}
		_, _ = fmt.Fprintln(cfg.errOut, upgradePrefix+kit.SanitizeLine(err.Error()))
		if errors.Is(err, upgrade.ErrHalfway) {
			// the error names where the executable is
			_, _ = fmt.Fprintln(cfg.errOut, halfwayText)
			return exitError
		}
		_, _ = fmt.Fprintln(cfg.errOut, notChangedText)
		var m *upgrade.Manual
		if errors.As(err, &m) && in != nil {
			printManual(cfg.errOut, m, in.Key)
		}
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

	// the sessions the program opened, and the settings of the network
	store, notice := openState(cfg.statePath)
	if notice != "" {
		_, _ = fmt.Fprintln(cfg.errOut, "xpkitui:", kit.SanitizeLine(notice))
		_, _ = fmt.Fprintln(cfg.errOut, noSessionsText)
	}
	// asked when the release is newer, before a download, and again just
	// before the rename: a session opened meanwhile is found then
	named := map[string]bool{}
	in.Ready = func() error {
		mine, others := openSessions(store, in.Path)
		for _, dir := range others {
			if !named[dir] {
				named[dir] = true
				_, _ = fmt.Fprintln(cfg.errOut, otherSessionText+kit.SanitizeLine(dir))
			}
		}
		if len(mine) > 0 {
			return &sessionsOpen{dirs: mine}
		}
		return nil
	}

	var res *upgrade.Result
	if cmd.From != "" {
		// no network
		res, err = in.InstallFrom(ctx, build, cmd.From, cmd.Checksums)
	} else {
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

// sessionsOpen is the refusal of an upgrade while ceremony sessions of the
// executable are not sealed: their folders.
type sessionsOpen struct {
	dirs []string
}

// Error names the folders.
func (e *sessionsOpen) Error() string {
	return "a ceremony session is not sealed: " + strings.Join(e.dirs, ", ")
}

// openSessions returns the folders of the ceremony sessions that the
// program knows and that are not sealed: the session of the state file,
// the recent ones, and every session in their folders and in the folder
// of the sessions. mine were opened by the executable at path, which
// alone resumes and seals them (evidence.Resume refuses another tool):
// an upgrade would leave them without it. others were opened by another
// executable, which this one cannot resume either, and are no refusal.
// When path cannot be read every session is mine. A folder that is no
// session, or whose transcript cannot be read, is not one that can go on.
func openSessions(store *state.Store, path string) (mine, others []string) {
	digest, err := fileDigest(path)
	var dirs, folders []string
	add := func(list *[]string, dir string) {
		if dir == "" {
			return
		}
		if dir = filepath.Clean(dir); !slices.Contains(*list, dir) {
			*list = append(*list, dir)
		}
	}
	for _, dir := range append([]string{store.Selected(state.KindSession)}, store.Recent(state.KindSession)...) {
		add(&dirs, dir)
		if dir != "" {
			add(&folders, filepath.Dir(dir))
		}
	}
	add(&folders, store.Folder(state.KindSession))
	seen := map[string]bool{}
	check := func(g *evidence.Glance) {
		dir := filepath.Clean(g.Dir)
		if seen[dir] || g.Sealed {
			return
		}
		seen[dir] = true
		if err != nil || g.Tool.SHA256 == digest {
			mine = append(mine, dir)
		} else {
			others = append(others, dir)
		}
	}
	for _, dir := range dirs {
		if g, err := evidence.Look(dir); err == nil {
			check(g)
		}
	}
	for _, folder := range folders {
		list, _, err := evidence.LookAll(folder)
		if err != nil {
			continue
		}
		for _, g := range list {
			check(g)
		}
	}
	return mine, others
}

// fileDigest returns the SHA-256 of the file at path in hexadecimal, as
// evidence.Tool has the one of the executable that opened a session.
func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", errors.WithMessage(err, "read the executable")
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", errors.WithMessage(err, "read the executable")
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// printManual prints what to do instead of an upgrade that was refused:
// why it was, and the steps of an install by hand of the release, with
// the checks of the upgrade (Documentation/release.md, "Checking a
// download"): from GitHub, or from the files of an upgrade without a
// network. A system without archives of releases gets their page.
func printManual(w io.Writer, m *upgrade.Manual, key release.PublicKey) {
	tag := kit.SanitizeLine(m.Release)
	archive := kit.SanitizeLine(m.Archive)
	path := kit.SanitizeLine(m.Path)
	switch {
	case errors.Is(m.Err, upgrade.ErrOlder):
		_, _ = fmt.Fprintln(w, olderText+" To install "+tag+" in place of this build, do it by hand:")
	case errors.Is(m.Err, upgrade.ErrNotRelease):
		_, _ = fmt.Fprintln(w, notReleaseText+" To install "+tag+" in its place, do it by hand:")
	case errors.Is(m.Err, upgrade.ErrNotWritable):
		_, _ = fmt.Fprintln(w, "To install "+tag+" by hand, as a user who can write in "+kit.SanitizeLine(filepath.Dir(m.Path))+":")
	default:
		_, _ = fmt.Fprintln(w, "To install "+tag+" by hand:")
	}
	sha := shaLinux
	switch runtime.GOOS {
	case linuxOS:
	case darwinOS:
		sha = shaDarwin
	default:
		_, _ = fmt.Fprintln(w, "  Download it from "+kit.SanitizeLine(upgrade.ReleasePage(m.Release))+".")
		return
	}
	sums := release.ChecksumsFile
	if m.From != "" {
		// sha256sum finds the archive by its name, next to the checksums
		sums = kit.SanitizeLine(filepath.Base(m.Checksums))
		dir := kit.SanitizeLine(filepath.Dir(m.Checksums))
		if filepath.Dir(m.From) == filepath.Dir(m.Checksums) && filepath.Base(m.From) == m.Archive {
			_, _ = fmt.Fprintln(w, "  1. Go to "+dir+", with "+archive+" and "+sums+release.SignatureSuffix+" in it.")
		} else {
			_, _ = fmt.Fprintln(w, "  1. Copy "+kit.SanitizeLine(m.From)+" to "+dir+" as "+archive+
				", next to "+sums+" and "+sums+release.SignatureSuffix+", and go to "+dir+".")
		}
	} else {
		_, _ = fmt.Fprintln(w, "  1. Download "+archive+", "+release.ChecksumsFile+" and "+release.SignatureFile+
			" from "+kit.SanitizeLine(upgrade.ReleasePage(m.Release)))
	}
	_, _ = fmt.Fprintln(w, "  2. minisign -Vm "+sums+" -P "+key.String())
	_, _ = fmt.Fprintln(w, "     The trusted comment it prints must be: xpkitui "+tag)
	_, _ = fmt.Fprintln(w, "     "+sha+" --ignore-missing -c "+sums)
	_, _ = fmt.Fprintln(w, "  3. tar xzf "+archive)
	_, _ = fmt.Fprintln(w, "  4. Put "+kit.SanitizeLine(m.Binary())+" in place of "+path+".")
}
