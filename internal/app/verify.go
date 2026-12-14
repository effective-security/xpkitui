package app

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/term"
	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// confirmWord is what the operator types to load a PKCS#11 module.
const confirmWord = "yes"

// ceremonyCmd is the commands of a ceremony that need no screen.
type ceremonyCmd struct {
	Verify verifyCmd `cmd:"" help:"Verify sealed ceremony sessions: the plan, the transcript, the log, the files, the manifest, the report, the results and the links between them"`
}

// verifyCmd is xpkitui ceremony verify (ceremony.md, section 7, "Verify").
// The folders of the sessions are what is verified, not the input of an
// operation: a session that is verified is not changed.
type verifyCmd struct {
	Sessions []string `arg:"" name:"session" help:"Folder of a sealed session; give the sessions a signing session took its files from too, to check the links"`
	Crypto   string   `name:"crypto" help:"Crypto or token configuration: every key of the results is read back from its provider and compared" placeholder:"CONFIGURATION"`
}

// asker asks the operator on the terminal, for a command without a
// screen.
type asker interface {
	// Line shows a question and returns the line that was typed.
	Line(question string) (string, error)
	// Secret shows a question and returns what was typed, which is not
	// shown.
	Secret(question string) (string, error)
	// Close gives the terminal back.
	Close()
}

// ttyAsker asks on the controlling terminal, as the screen is drawn on
// it: the standard streams may be redirected.
type ttyAsker struct {
	in, out *os.File
	lines   *bufio.Reader
}

// openAsker opens the controlling terminal.
func openAsker() (asker, error) {
	in, out, err := tea.OpenTTY()
	if err != nil {
		return nil, errors.WithMessage(err, "the PIN and the modules are asked for on a terminal")
	}
	return &ttyAsker{
		in:    in,
		out:   out,
		lines: bufio.NewReader(in),
	}, nil
}

func (a *ttyAsker) Line(question string) (string, error) {
	_, _ = io.WriteString(a.out, question)
	line, err := a.lines.ReadString('\n')
	if err != nil {
		return "", errors.WithMessage(err, "read the answer")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (a *ttyAsker) Secret(question string) (string, error) {
	_, _ = io.WriteString(a.out, question)
	secret, err := term.ReadPassword(a.in.Fd())
	_, _ = io.WriteString(a.out, "\n")
	if err != nil {
		return "", errors.WithMessage(err, "read the PIN")
	}
	defer clear(secret)
	return string(secret), nil
}

func (a *ttyAsker) Close() {
	_ = a.in.Close()
	_ = a.out.Close()
}

// runVerify verifies the sessions, prints what it found to cfg.out and
// returns exitOK when every session verifies.
func runVerify(cfg config, cmd verifyCmd) int {
	ctx := context.Background()
	opts := evidence.VerifyOptions{
		Dirs:           cmd.Sessions,
		ApprovalDigest: ceremony.ApprovalDigest,
	}
	if cmd.Crypto != "" {
		// what the libraries log goes to the files of a run, without a PIN
		logCfg := cfg
		logCfg.redirect = false
		log, notices := startLog(logCfg, "")
		defer log.stop()
		for _, n := range notices {
			_, _ = fmt.Fprintln(cfg.errOut, "xpkitui:", n)
		}
		manager := provider.New(provider.Options{
			Redact:  func(secret string) { log.redactor.Add(secret) },
			Loaders: cfg.loaders,
		})
		defer disconnect(manager.Close, closeTimeout)
		if err := openProviders(ctx, cfg, manager, cmd.Crypto); err != nil {
			_, _ = fmt.Fprintln(cfg.errOut, "xpkitui:", kit.SanitizeLine(err.Error()))
			return exitError
		}
		opts.PublicKey = ceremony.PublicKeys(manager)
	}

	ok := true
	for _, v := range evidence.Verify(ctx, opts) {
		ok = ok && v.OK()
		printVerified(cfg.out, v)
	}
	if !ok {
		return exitError
	}
	return exitOK
}

// openProviders loads the providers of a configuration: each PKCS#11
// module once the operator confirmed it, and each token with the PIN that
// was typed when its configuration has none.
func openProviders(ctx context.Context, cfg config, manager *provider.Manager, path string) error {
	plan, err := manager.Inspect(ctx, provider.Source{Config: path})
	if err != nil {
		return err
	}
	answers := provider.Answers{
		PINs:    make(map[int]string),
		Modules: make(map[string]string),
	}
	modules := plan.Modules()
	asks := len(modules) > 0
	for _, t := range plan.Tokens {
		asks = asks || t.AsksPIN
	}
	if !asks {
		_, err = manager.Open(ctx, plan, answers)
		return err
	}
	ask, err := cfg.ask()
	if err != nil {
		return err
	}
	defer ask.Close()
	for _, m := range modules {
		question := fmt.Sprintf("PKCS#11 module %s\n  file  %s\n  owner %s, mode %s, %d bytes\n  sha256 %s\n",
			kit.SanitizeLine(m.Path), kit.SanitizeLine(m.Resolved), kit.SanitizeLine(m.Owner), m.Mode, m.Size, m.SHA256)
		if m.OthersCanWrite() {
			question += "  Others than its owner can change this file.\n"
		}
		answer, err := ask.Line(question + "Type " + confirmWord + " to load it: ")
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(answer), confirmWord) {
			return errors.Wrapf(provider.ErrModuleNotConfirmed, "%s", m.Path)
		}
		answers.Modules[m.Path] = m.SHA256
	}
	for i, t := range plan.Tokens {
		if !t.AsksPIN {
			continue
		}
		pin, err := ask.Secret(fmt.Sprintf("PIN of the token %s of %s: ",
			kit.SanitizeLine(t.TokenLabel+t.TokenSerial), kit.SanitizeLine(t.Manufacturer)))
		if err != nil {
			return err
		}
		answers.PINs[i] = pin
	}
	_, err = manager.Open(ctx, plan, answers)
	return err
}

// printVerified prints what Verify found of a session. Every text from the
// session goes through kit.SanitizeLine: a folder or a subject with an
// escape sequence does not reach the terminal as one.
func printVerified(w io.Writer, v *evidence.Verified) {
	result := "verified"
	if !v.OK() {
		result = "NOT VERIFIED"
	}
	_, _ = fmt.Fprintf(w, "%s: %s\n", kit.SanitizeLine(v.Dir), result)
	if v.Type != "" {
		_, _ = fmt.Fprintf(w, "  %s session of %s, %s\n",
			kit.SanitizeLine(string(v.Type)), kit.SanitizeLine(v.Name), kit.SanitizeLine(string(v.Result)))
	}
	if v.Seal.TranscriptHead != "" {
		_, _ = fmt.Fprintf(w, "  Transcript head: %s\n", v.Seal.TranscriptHead)
	}
	if v.Seal.ManifestDigest != "" {
		_, _ = fmt.Fprintf(w, "  Manifest digest: %s\n", v.Seal.ManifestDigest)
	}
	for _, f := range v.Findings {
		_, _ = fmt.Fprintf(w, "  FAIL %s: %s\n", f.Check, kit.SanitizeLine(f.Problem))
	}
	if v.KeysChecked {
		// --crypto says how many keys it read back that are the keys of
		// their results, 0 included; a key it could not read, or that is
		// another key, is a FAIL, and one without a URI a Not checked
		_, _ = fmt.Fprintf(w, "  Keys read back: %d, each the key of its result\n", v.KeysRead)
	}
	for _, n := range v.Notes {
		_, _ = fmt.Fprintf(w, "  Not checked: %s\n", kit.SanitizeLine(n))
	}
}
