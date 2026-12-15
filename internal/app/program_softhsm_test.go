//go:build cgo && !xpki_without_pkcs11 && (linux || darwin)

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/testenv"
)

// pinKey is the key of the PIN in a token configuration, and pinFile the
// start of a value that names a file with the PIN, as the one of the
// fixture does.
const (
	pinKey  = "Pin"
	pinFile = "file:"
)

// privateKeyMark is in a PEM file of a private key, whatever its kind.
const privateKeyMark = "PRIVATE KEY"

// The runs of the ceremony on SoftHSM, each a child process, and the
// folders and files the child keeps in the folder of the test: the folder
// of the plans, the logs of a run, its temporary files, every byte the
// terminal got and every frame drawn.
const (
	runRehearsal  = "rehearsal"
	runRequest    = "request"
	runSigning    = "signing"
	plansFolder   = "plans"
	tmpFolder     = "tmp"
	logsPrefix    = "logs-"
	screenSuffix  = ".screen"
	framesSuffix  = ".frames"
	lateSuffix    = ".late"
	childLateCode = 7
)

func init() {
	ceremonyChild = softHSMChild
}

// TestProgramCeremonyOnSoftHSM is the integration ceremony of the whole
// program: a plan of the hierarchy template on the SoftHSM token of the
// fixture, whose configuration has no PIN, is rehearsed, run in a request
// session and in a signing session, each with the PIN typed at the screen.
// Each run is a child process, as the program is started: its standard
// streams are redirected to the files of the run and of a session, so
// what a library writes to them is kept too, and its temporary files are
// in the folder of the test.
//
// Then nothing the program left has the PIN or a private key: every byte
// the terminal got, every frame drawn, what the child printed, and every
// file under the folder of the test, which has the state file, the logs of
// each run, the temporary files, and the plan with its rehearsal and the
// evidence of the sessions. A file there is 0600 and a folder 0700
// (DESIGN.md, section 9). The keys have a label of this run and are
// destroyed at its end.
//
// It does not run in parallel: the token is the fixture's while the test
// runs.
func TestProgramCeremonyOnSoftHSM(t *testing.T) {
	config := testenv.RequireSoftHSM(t)
	pin, err := fixturePIN(config)
	require.NoError(t, err)

	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	// the configuration of the token without its PIN, which the operator
	// types
	data, err := os.ReadFile(config)
	require.NoError(t, err)
	var token map[string]any
	require.NoError(t, json.Unmarshal(data, &token))
	delete(token, pinKey)
	asked, err := json.Marshal(token)
	require.NoError(t, err)
	site := filepath.Join(base, "site")
	require.NoError(t, os.Mkdir(site, 0o700))
	tokenPath := filepath.Join(site, "softhsm.json")
	require.NoError(t, os.WriteFile(tokenPath, asked, 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(base, tmpFolder), 0o700))

	plans := filepath.Join(base, plansFolder)
	require.NoError(t, os.Mkdir(plans, 0o700))
	name := "sec_" + uuid.NewV4().String()[:8]
	req, err := plan.NewPlan(plan.TemplateHierarchy)
	require.NoError(t, err)
	req.Folder = plans
	req.Name = name
	req.Organization = "Example"
	req.Country = "US"
	req.Crypto = tokenPath
	d, err := plan.NewDraft(req, plan.LintOptions{})
	require.NoError(t, err)
	require.False(t, d.Report.BlocksRehearsal(), "%v", d.Report.Findings)
	_, err = d.Save()
	require.NoError(t, err)
	planPath := filepath.Join(d.Dir, plan.PlanFile)
	// before a key is made: the keys are destroyed whatever the runs do
	t.Cleanup(func() { destroyRunKeys(t, tokenPath, pin, name+"_", 3) })

	store := state.New(filepath.Join(base, state.FileName))
	store.Select(state.KindPlan, planPath)
	store.Select(state.KindOutput, plans)
	require.NoError(t, store.Save())

	for _, stage := range []string{runRehearsal, runRequest, runSigning} {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(),
			childEnv+"="+base,
			childCeremonyEnv+"="+stage,
			"TMPDIR="+filepath.Join(base, tmpFolder),
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		late, _ := os.ReadFile(filepath.Join(base, stage+lateSuffix))
		require.NoError(t, err, "the %s run: %s%s\n%s", stage, stdout.String(), stderr.String(), late)
		for what, out := range map[string]string{
			"standard output": stdout.String(),
			"standard error":  stderr.String(),
		} {
			assert.NotContains(t, out, pin, "the %s run: %s", stage, what)
			assert.NotContains(t, out, privateKeyMark, "the %s run: %s", stage, what)
		}
		// the streams of the run were redirected to its files
		logs := runDir(t, filepath.Join(base, logsPrefix+stage))
		for _, file := range []string{logcapture.LogFile, logcapture.StdoutFile, logcapture.StderrFile} {
			assert.FileExists(t, filepath.Join(logs, file), "the %s run", stage)
		}
	}

	request := sessionOf(t, plans, evidence.SessionRequest, name)
	signing := sessionOf(t, plans, evidence.SessionSigning, name)
	for _, dir := range []string{request, signing} {
		list := evidence.Verify(context.Background(), evidence.VerifyOptions{Dirs: []string{dir}})
		require.Len(t, list, 1)
		assert.Equal(t, evidence.OutcomeClosed, list[0].Result, dir)
	}

	files := assertNoSecret(t, base, pin)
	assert.Greater(t, files, 40, "the plan, its rehearsal, the evidence of two sessions, the logs of three runs")
	t.Logf("read %d files", files)
}

// softHSMChild is a run of TestProgramCeremonyOnSoftHSM in the child
// process, with the folder of the test and the name of the run: it runs
// the program as it is
// started, with its streams redirected, and leaves what the terminal got
// and every frame drawn in files of the folder. When the program does not
// show what a step waits for, it writes the last frame to a file and
// returns childLateCode.
func softHSMChild(dir, stage string) int {
	pin, err := fixturePIN(testenv.SoftHSMConfig())
	if err != nil {
		return 2
	}
	var steps []step
	switch stage {
	case runRehearsal:
		// the rehearsal, in memory
		steps = append(openPlan(),
			step{until: onPlan, keys: "h"},
			step{until: shows("The folder has no rehearsal"), keys: keyEnter},
			step{until: shows("h rehearses the plan again"), keys: keyEscape},
			step{until: both(onPlan, shows("of this plan")), keys: keyCtrlC},
		)
	case runRequest:
		// enter on the start of the session loads the providers: the
		// module is confirmed and the PIN typed first
		steps = append(openPlan(),
			step{until: onPlan, keys: "s"},
			step{until: shows("its preflight is next"), keys: keyEnter},
		)
		steps = append(steps, confirmProviders(pin)...)
		steps = append(steps, preflight(clockQuestion)...)
		steps = append(steps, runSteps(
			sessionStep{"root", "root", true},
			sessionStep{"request", "l1_ca", true},
			sessionStep{"request", "l2_ca", true},
		)...)
	case runSigning:
		// the signing session takes the request session
		list, err := filepath.Glob(filepath.Join(dir, plansFolder, string(evidence.SessionRequest)+"-*"))
		if err != nil || len(list) != 1 {
			return 3
		}
		request := filepath.Base(list[0])
		steps = append(openPlan(),
			step{until: onPlan, keys: "s"},
			step{until: shows("its preflight is next"), keys: "t"},
			step{until: shows("signing: signs the requests"), keys: "a"},
			step{until: both(shows("Pick a sealed session"), shows(">  rehearsal/")), keys: keyDown},
			step{until: both(shows("Pick a sealed session"), shows(">* "+request)), keys: keyEnter},
			step{until: both(shows("Input sessions"), shows(request)), keys: keyEnter},
		)
		steps = append(steps, confirmProviders(pin)...)
		steps = append(steps, preflight(clockQuestion)...)
		steps = append(steps, runSteps(
			sessionStep{"signing", "l1_ca", true},
			sessionStep{"signing", "l2_ca", true},
			sessionStep{"bundle", "cabundle", false},
		)...)
	default:
		return 4
	}

	// as Main does: a trace the environment of the test names would have
	// the PIN, outside the folder that is scanned
	untraced := untraced()
	var screen screenBuffer
	seen := &frames{keep: true}
	input := &operator{screen: seen, steps: steps, patience: time.Minute, done: make(chan struct{})}
	code := run(config{
		args:   []string{"xpkitui"},
		out:    os.Stdout,
		errOut: os.Stderr,
		open: func() (terminal, error) {
			return terminal{in: input, out: &screen, release: func() {}}, nil
		},
		harden:    disableCoreDumps,
		untraced:  untraced,
		statePath: filepath.Join(dir, state.FileName),
		logBase:   filepath.Join(dir, logsPrefix+stage),
		redirect:  true,
		options:   []tea.ProgramOption{tea.WithWindowSize(120, 40), tea.WithoutSignalHandler()},
		observe: func(m tea.Model) tea.Model {
			return framed{Model: m, frames: seen}
		},
	})
	close(input.done)
	keep := map[string]string{
		stage + screenSuffix: screen.String(),
		stage + framesSuffix: seen.drawn(),
	}
	late := input.late.Load() || int(input.typed.Load()) != len(steps)
	if late {
		keep[stage+lateSuffix] = seen.String()
	}
	for file, text := range keep {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
			return 5
		}
	}
	if late {
		return childLateCode
	}
	return code
}

// fixturePIN returns the PIN of a token configuration, read from its file
// when the configuration names one, as the one of the fixture does.
func fixturePIN(config string) (string, error) {
	data, err := os.ReadFile(config)
	if err != nil {
		return "", errors.WithStack(err)
	}
	var token map[string]any
	if err := json.Unmarshal(data, &token); err != nil {
		return "", errors.WithStack(err)
	}
	pin, _ := token[pinKey].(string)
	if path, ok := strings.CutPrefix(pin, pinFile); ok {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", errors.WithStack(err)
		}
		pin = strings.TrimSpace(string(data))
	}
	if len(pin) < logcapture.MinSecret {
		return "", errors.New("the PIN of the fixture is too short to be found")
	}
	return pin, nil
}

// confirmProviders answers the form of the providers of a session: the
// module of the token is confirmed and the PIN typed. Enter is pressed
// once the field is drawn with the PIN masked, so that a frame with the
// field filled is drawn.
func confirmProviders(pin string) []step {
	return []step{
		{until: both(shows(focused+"Load the module"), shows(focused+"> No")), keys: keyDown + keyNext},
		{until: shows(focused + "PIN of SoftHSM"), keys: pin},
		{until: shows(strings.Repeat("*", len(pin))), keys: keyEnter},
		{until: shows("Press enter to"), keys: keyEnter},
	}
}

// assertNoSecret checks each file under root: it has neither the secret
// nor a private key, and is 0600 in a folder 0700. It returns how many
// files it read.
func assertNoSecret(t *testing.T, root, secret string) int {
	t.Helper()
	files := 0
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			// root is the test's
			if path != root {
				assert.Equal(t, fs.FileMode(0o700), info.Mode().Perm(), "the folder %s", path)
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			assert.Failf(t, "not a file", "%s is %s", path, info.Mode())
			return nil
		}
		files++
		assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm(), "the file %s", path)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		assert.False(t, bytes.Contains(data, []byte(secret)), "%s has the PIN", path)
		assert.False(t, bytes.Contains(data, []byte(privateKeyMark)), "%s has a private key", path)
		return nil
	}))
	return files
}

// destroyRunKeys destroys the keys of the run on the token of the
// fixture, and checks there were as many as the run made.
func destroyRunKeys(t *testing.T, tokenPath, pin, prefix string, want int) {
	t.Helper()
	ctx := context.Background()
	manager := provider.New(provider.Options{})
	defer manager.Close()
	inspected, err := manager.Inspect(ctx, provider.Source{Config: tokenPath})
	if !assert.NoError(t, err) {
		return
	}
	answers := inspected.Confirm()
	for i, tok := range inspected.Tokens {
		if tok.AsksPIN {
			answers.PINs[i] = pin
		}
	}
	if _, err := manager.Open(ctx, inspected, answers); !assert.NoError(t, err) {
		return
	}
	r := ops.New(manager, ops.Options{})
	left, err := r.ListKeys(ctx, &ops.ListKeysRequest{Prefix: prefix})
	if !assert.NoError(t, err) {
		return
	}
	assert.Len(t, left.Keys, want, "the keys of the run")
	for _, key := range left.Keys {
		_, err := r.DestroyKey(ctx, &ops.DestroyKeyRequest{
			ID:      key.ID,
			Confirm: ops.Confirmation(&key),
		})
		assert.NoError(t, err, key.Label)
	}
}
