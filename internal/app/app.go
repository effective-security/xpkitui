package app

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/alecthomas/kong"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/ctl"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/release"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screens/about"
	"github.com/effective-security/xpkitui/internal/tui/screens/ceremony"
	"github.com/effective-security/xpkitui/internal/tui/screens/certs"
	"github.com/effective-security/xpkitui/internal/tui/screens/home"
	"github.com/effective-security/xpkitui/internal/tui/screens/inspect"
	"github.com/effective-security/xpkitui/internal/tui/screens/keys"
	"github.com/effective-security/xpkitui/internal/tui/screens/logs"
	"github.com/effective-security/xpkitui/internal/tui/screens/profiles"
	"github.com/effective-security/xpkitui/internal/tui/screens/providers"
	"github.com/effective-security/xpkitui/internal/upgrade"
	"github.com/effective-security/xpkitui/internal/version"
)

// The exit codes of the program.
const (
	exitOK    = 0
	exitError = 1
)

// closeTimeout is how long the end of the run waits for the providers to
// close.
const closeTimeout = 5 * time.Second

// cli is the command line. No flag names an input of an operation: files
// and folders are picked in the program and remembered. The commands
// without a screen are ceremony verify, version and upgrade (DESIGN.md,
// section 5.5).
type cli struct {
	Version     ctl.VersionFlag `name:"version" help:"Print version information and quit" hidden:""`
	ASCII       bool            `name:"ascii" help:"Draw borders with ASCII characters, for a terminal without box drawing characters"`
	Open        openCmd         `cmd:"" default:"withargs" hidden:"" help:"Start the screen"`
	Ceremony    ceremonyCmd     `cmd:"" help:"Commands of a key ceremony without the screen"`
	VersionInfo versionCmd      `cmd:"" name:"version" help:"Print the version; with --check, compare it with the latest release"`
	Upgrade     upgradeCmd      `cmd:"" help:"Install the latest release in place of this executable, or the one of --from and --checksums, after its signature and its digest are verified; the previous one is kept as xpkitui.old"`
}

// openCmd starts the screen: xpkitui [path].
type openCmd struct {
	Path string `arg:"" optional:"" help:"File or folder to look at"`
}

// commandVerify is the command of runVerify, as kong names it.
const commandVerify = "ceremony verify <session>"

// terminal is where the program draws and reads keys.
type terminal struct {
	in  io.Reader
	out io.Writer
	// release gives the terminal back.
	release func()
}

// config is what a run of the program is given.
type config struct {
	args []string
	// out and errOut get the output of --help and --version and the errors
	// of the start. The screen is not drawn on them.
	out    io.Writer
	errOut io.Writer
	// open returns the terminal of the screen.
	open func() (terminal, error)
	// harden protects the memory of the process before the screen starts.
	harden func() error
	// untraced is the notice of the variables of the environment that
	// would make a library write what is typed to a file, which Main
	// removed (traceNotice): empty when none was set.
	untraced string
	// statePath is the location of the state file; when it is empty, the
	// default location is used.
	statePath string
	// logBase is the directory under which the run keeps its log files;
	// when it is empty, the default location is used.
	logBase string
	// redirect points file descriptors 1 and 2 at files of the run while
	// the screen is on, so that a library that prints does not write over
	// it. A test keeps its own streams.
	redirect bool
	// editor is the command of the editor of the operator, for the text
	// of a profile: empty when none is set.
	editor string
	// asciiLocale says that the locale is not UTF-8: the screen is drawn
	// with ASCII, as with --ascii.
	asciiLocale bool
	// options are more options of the program, for tests.
	options []tea.ProgramOption
	// observe wraps the root model, for tests: a test reads the frames
	// the program draws, which the terminal gets as differences only.
	observe func(tea.Model) tea.Model
	// ask opens the terminal for the questions of a command without a
	// screen: the confirmation of a module and a PIN.
	ask func() (asker, error)
	// loaders replace the loaders of the providers of a command without
	// a screen, for tests.
	loaders map[cryptoprov.ProviderType]cryptoprov.ProviderLoader
	// api is the address of the GitHub API that a check for updates
	// asks; the one of GitHub when empty. A test gives its server.
	api string
	// build is the version of the program an upgrade compares with the
	// latest release; version.Current when empty. A test gives one.
	build string
	// installer returns the installer of an upgrade; upgrade.NewInstaller
	// when nil. A test gives an executable of its own and its key.
	installer func() (*upgrade.Installer, error)
}

// The variables of the environment that name the editor of the operator,
// the first that is set.
const (
	envVisual = "VISUAL"
	envEditor = "EDITOR"
)

// Main runs xpkitui with the given command line, the first element of which
// is the name of the program, and returns its exit code. The screen is drawn
// on the controlling terminal, whatever the standard streams are: out and
// errOut get only what the program prints without a screen.
func Main(args []string, out, errOut io.Writer) int {
	// before the program of the screen is made, which reads them
	untraced := untraced()
	return run(config{
		args:     args,
		out:      out,
		errOut:   errOut,
		open:     controllingTerminal,
		harden:   disableCoreDumps,
		untraced: untraced,
		redirect: true,
		editor:   cmp.Or(os.Getenv(envVisual), os.Getenv(envEditor)),
		ask:      openAsker,
		// the locale of the terminal
		asciiLocale: !utf8Locale(os.Getenv),
	})
}

// controllingTerminal opens the terminal the program was started from. The
// program does not use its standard streams for the screen: they may be
// redirected, and what a library writes to them must not reach the screen.
func controllingTerminal() (terminal, error) {
	in, out, err := tea.OpenTTY()
	if err != nil {
		return terminal{}, errors.WithMessage(err, "xpkitui needs a terminal")
	}
	return terminal{in: in, out: out, release: func() {
		_ = in.Close()
		_ = out.Close()
	}}, nil
}

func run(cfg config) int {
	var flags cli
	// kong calls exit for --help, --version and an error on the command
	// line, and goes on when exit returns: the first code is the result
	exited, code := false, exitOK
	exit := func(c int) {
		if !exited {
			exited, code = true, c
		}
	}
	parser, err := kong.New(&flags,
		kong.Name("xpkitui"),
		kong.Description("Terminal UI for xpki: key ceremonies, provider configurations, profiles, keys and certificates.\n\n"+
			"Without a command xpkitui starts the screen. Given a file or a folder, it starts in the browser there."),
		kong.Writers(cfg.out, cfg.errOut),
		kong.Exit(exit),
		kong.Vars{"version": version.Current().String()},
	)
	if err != nil {
		// the command line definition is wrong: a programming error
		_, _ = fmt.Fprintln(cfg.errOut, err)
		return exitError
	}
	parsed, err := parser.Parse(cfg.args[1:])
	if !exited {
		parser.FatalIfErrorf(err)
	}
	if exited {
		return code
	}
	switch parsed.Command() {
	case commandVersion:
		// reads no PIN and no key
		return runVersion(cfg, flags.VersionInfo)
	case commandUpgrade:
		return runUpgrade(cfg, flags.Upgrade)
	}
	// core files are disabled before a PIN is read: in a form of the
	// screen, or by ceremony verify --crypto
	hardened := cfg.harden()
	if parsed.Command() == commandVerify {
		if hardened != nil {
			_, _ = fmt.Fprintln(cfg.errOut, "xpkitui: core files are not disabled:", hardened)
		}
		return runVerify(cfg, flags.Ceremony.Verify)
	}

	var lookDir, lookFocus string
	if flags.Open.Path != "" {
		if lookDir, lookFocus, err = locate(flags.Open.Path); err != nil {
			_, _ = fmt.Fprintln(cfg.errOut, "xpkitui:", err)
			return exitError
		}
	}

	// what went wrong before the screen: shown on it, in one line
	var notices []string
	if hardened != nil {
		notices = append(notices, "Core files are not disabled: "+hardened.Error())
	}
	if cfg.untraced != "" {
		notices = append(notices, cfg.untraced)
	}
	store, notice := openState(cfg.statePath)
	if notice != "" {
		notices = append(notices, notice)
	}
	settings := store.Settings()
	log, logNotices := startLog(cfg, settings.LogLevel)
	notices = append(notices, logNotices...)
	// ends what waits in the background when the screen is gone
	ctx, cancel := context.WithCancel(context.Background())
	stop := func() {
		cancel()
		// the end of the run is not in the log of a session
		log.sessions.close()
		logger.KV(xlog.NOTICE, "status", "stopped")
		log.stop()
	}

	theme := kit.NewTheme(flags.ASCII || settings.ASCII || cfg.asciiLocale)
	// a program of a workspace runs in the terminal, which is opened below
	inTerminal := &ttyExec{}
	current := version.Current()
	logger.KV(xlog.NOTICE,
		"status", "started",
		"version", current.Build,
		"runtime", current.Runtime,
		"platform", runtime.GOOS+"/"+runtime.GOARCH,
	)
	for _, notice := range notices {
		logger.KV(xlog.WARNING, "start", notice)
	}
	homeScreen := home.New(theme, store)
	if lookDir != "" {
		// the program was given a path: it starts in the browser
		homeScreen = homeScreen.Look(lookDir, lookFocus)
	}
	// a PIN is known to the log before a provider gets it
	manager := provider.New(provider.Options{
		Redact: func(secret string) { log.redactor.Add(secret) },
	})
	// one runner for the workspaces: its operations share the session
	// the lines the screen asks to print after it ends
	afterExit := &kept{}
	// one runner for the workspaces; its fetches are off while a session of
	// a plan without network is open
	network := &ops.NetworkSwitch{}
	runner := ops.New(manager, ops.Options{Network: network})
	model := tui.New(tui.Options{
		Version:  current.Build,
		Theme:    theme,
		Notice:   strings.Join(notices, "; "),
		Context:  ctx,
		LogLevel: log.level,
		Clock:    time.Now,
		Workspaces: []kit.Workspace{
			homeScreen,
			// the plans and the sessions of a ceremony, next to Home
			// (DESIGN.md, section 5.2)
			ceremony.New(theme, ceremony.Options{
				Store:  store,
				Dir:    lookDir,
				Redact: func(secret string) { log.redactor.Add(secret) },
				// a rehearsal keeps the secrets of the run out of the log
				// of its sessions
				Redactor: log.redactor,
				// a session loads the providers of its plan in the place of
				// the ones the Providers workspace opened
				Manager: manager,
				Machine: readMachine,
				// the log of the program, and the output of the libraries,
				// go to the files of a session while it is open
				Attach:  log.sessions.attach,
				Log:     log.capture,
				Context: ctx,
				Network: network,
				// what is printed after the screen, kept outside the
				// model and before the sealed page is drawn: a quit at
				// once, or a panic of the screen, loses none of it
				Keep: afterExit.add,
			}),
			providers.New(theme, providers.Options{
				Store:    store,
				Manager:  manager,
				Redact:   func(secret string) { log.redactor.Add(secret) },
				Dir:      lookDir,
				NoPKCS11: provider.PKCS11Excluded(),
			}),
			keys.New(theme, keys.Options{
				Store:   store,
				Manager: manager,
				Runner:  runner,
				Dir:     lookDir,
			}),
			inspect.New(theme, inspect.Options{
				Store:  store,
				Runner: runner,
				Dir:    lookDir,
			}),
			profiles.New(theme, profiles.Options{
				Store:  store,
				Runner: runner,
				Dir:    lookDir,
				Editor: cfg.editor,
				Exec:   inTerminal.run,
			}),
			// Sign is after the files it takes: profiles, CA
			// configurations, requests
			certs.New(theme, certs.Options{
				Store:   store,
				Manager: manager,
				Runner:  runner,
				Dir:     lookDir,
			}),
			logs.New(theme, logs.Options{
				Context: ctx,
				Source:  log.capture,
				Dir:     log.dir,
			}),
			about.New(theme, about.Options{
				Info: about.Info{
					Version:    current.Build,
					Runtime:    current.Runtime,
					Platform:   runtime.GOOS + "/" + runtime.GOARCH,
					Providers:  builtProviders(),
					ReleaseKey: releaseKeyID(),
				},
				Store:    store,
				Levels:   logLevels,
				Level:    log.level,
				SetLevel: setLevel,
				// the settings of the requests of Inspect
				Timeouts:   ops.HTTPTimeouts,
				CheckProxy: ops.CheckProxy,
				// asked only when the operator presses its key
				CheckUpdate: checkUpdate(cfg.api, current.Build),
			}),
		},
	})

	term, err := cfg.open()
	inTerminal.in = term.in
	if err != nil {
		// the streams are the ones of the start again before a word is
		// written to them
		stop()
		_, _ = fmt.Fprintln(cfg.errOut, err)
		return exitError
	}
	// the keys some terminals send otherwise are rewritten
	options := append([]tea.ProgramOption{tea.WithInput(keyInput(term.in)), tea.WithOutput(term.out)}, cfg.options...)
	var root tea.Model = model
	if cfg.observe != nil {
		root = cfg.observe(root)
	}
	_, err = tea.NewProgram(root, options...).Run()
	term.release()
	if err != nil {
		logger.KV(xlog.ERROR, "reason", "screen", "err", err.Error())
	}
	disconnect(manager.Close, closeTimeout)
	stop()
	// after the streams are the ones of the start again: the values the
	// witnesses keep stay in the scrollback of the terminal
	printKept(cfg.out, afterExit.lines())
	if err != nil {
		_, _ = fmt.Fprintln(cfg.errOut, "xpkitui:", err)
		if log.dir != "" {
			// what the program and the libraries wrote before the end
			_, _ = fmt.Fprintln(cfg.errOut, "The log of the run is in", log.dir)
		}
		return exitError
	}
	return exitOK
}

// kept is the lines the screen asks to print after it ends.
type kept struct {
	mu  sync.Mutex
	all []string
}

// add keeps lines, in the order they come.
func (k *kept) add(lines []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.all = append(k.all, lines...)
}

// lines returns the lines that were kept.
func (k *kept) lines() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.all)
}

// printKept prints the lines a workspace kept for after the screen
// (ceremony.Options.Keep), each sanitized.
func printKept(w io.Writer, lines []string) {
	if len(lines) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w)
	for _, line := range lines {
		_, _ = fmt.Fprintln(w, kit.SanitizeLine(line))
	}
}

// builtProviders says for About which kinds of providers the build has.
func builtProviders() []about.Provider {
	var out []about.Provider
	for _, c := range provider.Built() {
		out = append(out, about.Provider{
			Name:     c.Name,
			Excluded: c.Excluded,
		})
	}
	return out
}

// releaseKeyID is the ID of the key of the releases for About, or an empty
// string for a build whose key file is not a key (a test of
// internal/release fails on such a file).
func releaseKeyID() string {
	key, err := release.Key()
	if err != nil {
		return ""
	}
	return key.ID()
}

// disconnect closes the providers at the end of the run. It does not wait
// longer than timeout for a device that does not answer: the program ends
// either way, and the log says why.
func disconnect(closeAll func() error, timeout time.Duration) {
	done := make(chan error, 1)
	go func() { done <- closeAll() }()
	select {
	case err := <-done:
		if err != nil {
			logger.KV(xlog.WARNING, "reason", "close_providers", "err", err.Error())
		}
	case <-time.After(timeout):
		logger.KV(xlog.WARNING, "reason", "close_providers", "err", "no answer in "+timeout.String())
	}
}

// locate returns the folder to look at for a path of the command line, and
// the name of the entry in it when the path is a file.
func locate(path string) (dir, focus string, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", errors.WithMessage(err, path)
	}
	stat, err := os.Stat(abs)
	if err != nil {
		return "", "", errors.WithStack(err)
	}
	if stat.IsDir() {
		return abs, "", nil
	}
	return filepath.Dir(abs), filepath.Base(abs), nil
}

// openState loads the remembered state. The program runs without it: a
// state that cannot be located or read is empty, and the reason is returned
// to be shown once.
func openState(path string) (*state.Store, string) {
	if path == "" {
		var err error
		if path, err = state.DefaultPath(); err != nil {
			return state.New(""), "Nothing will be remembered: " + err.Error()
		}
	}
	store, err := state.Load(path)
	if err != nil {
		return store, "The remembered state was not loaded: " + err.Error()
	}
	return store, ""
}
