package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// abandoned returns a session that stopped in the middle of its step l1,
// as a program that was killed leaves it: the root is done, l1 started.
func abandoned(t *testing.T) (Options, string) {
	t.Helper()
	opts := options(t, "root", "l1")
	s := create(t, opts)
	record(t, s, "", Participant{Role: "operator", Name: "Olga"})
	rootStep(t, s)
	record(t, s, "l1",
		Approval{
			Operation: "create a certificate request",
			Key: Key{
				Provider: rootKey.Provider,
				Label:    "prod_l1*",
			},
			Request: aDigest,
		},
		StepStart{
			Kind:      "request",
			Operation: "create a certificate request",
		})
	_, _ = fmt.Fprintln(s.Log(), `{"level":"I","msg":"l1 runs"}`)
	s.closeFiles()
	return opts, s.Dir()
}

// resumeOptions are the options that resume a session of opts.
func resumeOptions(opts Options, dir string) ResumeOptions {
	return ResumeOptions{
		Dir:      dir,
		Tool:     opts.Tool,
		Host:     opts.Host,
		Redactor: opts.Redactor,
		Clock:    opts.Clock,
	}
}

func resume(t *testing.T, opts ResumeOptions) (*Session, *Resumption) {
	t.Helper()
	s, r, err := Resume(opts)
	require.NoError(t, err)
	t.Cleanup(s.closeFiles)
	return s, r
}

// TestResume: a session that stopped in the middle of a step goes on
// where it stopped, and is closed with one chain and one manifest.
func TestResume(t *testing.T) {
	t.Parallel()
	opts, dir := abandoned(t)
	before := len(strings.Split(strings.TrimSpace(string(readFile(t, dir, TranscriptFile))), "\n"))

	ropts := resumeOptions(opts, dir)
	ropts.Host.User = "witness"
	s, r := resume(t, ropts)
	assert.Empty(t, s.Ended())
	assert.Zero(t, r.Torn)
	require.Len(t, r.Records, before)
	assert.Equal(t, TypeStepStart, r.Last().Type)
	assert.Equal(t, "l1", r.Last().Step)
	assert.Equal(t, []StepResult{
		{Step: "root", Result: StepDone},
		{Step: "l1", Result: StepFailed},
	}, s.states(), "a step that started and has no end failed")

	records, _ := chain(t, s)
	require.Len(t, records, before+1)
	last := records[before]
	assert.Equal(t, string(TypeResume), last["type"])
	data := last["data"].(map[string]any)
	assert.Equal(t, "witness", data["host"].(map[string]any)["user"])
	assert.Equal(t, s.PlanDigest(), data["plan_digest"])

	// the step runs again, and the session is closed
	record(t, s, "", Participant{Role: "operator", Name: "Olga"}, Participant{Role: "witness", Name: "Walter"})
	record(t, s, "l1", StepFail{Error: "the program stopped while the step ran"})
	record(t, s, "l1", StepStart{Kind: "request"})
	require.NoError(t, s.WriteFile("l1", "out/trustyca_l1.csr", []byte("request\n")))
	record(t, s, "l1", StepFinish{Subject: "CN=L1"})
	seal, err := s.Close()
	require.NoError(t, err)

	records, head := chain(t, s)
	assert.Equal(t, head, seal.TranscriptHead)
	var m Manifest
	require.NoError(t, json.Unmarshal(readFile(t, dir, ManifestFile), &m))
	assert.Equal(t, OutcomeClosed, m.Result)
	assert.Equal(t, len(records), m.Transcript.Records)
	assert.Equal(t, opts.Host, m.Host, "the manifest has the machine that opened the session")
	assert.Equal(t, []Participant{
		{Role: "operator", Name: "Olga"},
		{Role: "witness", Name: "Walter"},
	}, m.Participants, "a participant entered again is there once")
	assert.Len(t, m.Results, 2)
	report := string(readFile(t, dir, ReportFile))
	assert.Contains(t, report, "- Resumed after the program stopped: ")
	assert.Contains(t, report, "on ceremony as witness")
}

func readFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
	require.NoError(t, err)
	return data
}

// TestResumeTorn: a last record that was not written whole is taken out,
// and its length is recorded.
func TestResumeTorn(t *testing.T) {
	t.Parallel()
	opts, dir := abandoned(t)
	name := filepath.Join(dir, TranscriptFile)
	whole := readFile(t, dir, TranscriptFile)
	torn := []byte(`{"seq":99,"time":"2026-12-`)
	require.NoError(t, os.WriteFile(name, append(bytes.Clone(whole), torn...), 0o600))

	s, r := resume(t, resumeOptions(opts, dir))
	assert.Equal(t, int64(len(torn)), r.Torn)
	records, _ := chain(t, s)
	last := records[len(records)-1]
	assert.Equal(t, string(TypeResume), last["type"])
	assert.EqualValues(t, len(torn), last["data"].(map[string]any)["torn_bytes"])
	assert.True(t, bytes.HasPrefix(readFile(t, dir, TranscriptFile), whole))
	_, err := s.Abort("the test is over")
	require.NoError(t, err)
	assert.Contains(t, string(readFile(t, dir, ReportFile)), fmt.Sprintf("A record of %d bytes was not written whole", len(torn)))
}

// TestResumeEnded: a session whose last record was written and whose
// manifest was not is sealed as it ended, and gets no other record.
func TestResumeEnded(t *testing.T) {
	t.Parallel()
	for _, outcome := range []Outcome{OutcomeClosed, OutcomeAborted} {
		opts := options(t, "root")
		s := create(t, opts)
		rootStep(t, s)
		s.mu.Lock()
		var last Entry = closed{Steps: s.states()}
		if outcome == OutcomeAborted {
			last = aborted{Reason: "stopped", Steps: s.states()}
		}
		require.NoError(t, s.finish(outcome, last))
		s.mu.Unlock()
		s.closeFiles()
		count := len(strings.Split(strings.TrimSpace(string(readFile(t, s.Dir(), TranscriptFile))), "\n"))

		again, r := resume(t, resumeOptions(opts, s.Dir()))
		assert.Equal(t, outcome, again.Ended())
		assert.Len(t, r.Records, count)
		require.ErrorIs(t, again.Record("", Participant{Role: "operator", Name: "Olga"}), ErrSealed)
		var seal Seal
		var err error
		if outcome == OutcomeClosed {
			seal, err = again.Close()
		} else {
			seal, err = again.Abort("not this reason")
		}
		require.NoError(t, err)
		records, head := chain(t, again)
		assert.Len(t, records, count, "no record after the last one")
		assert.Equal(t, head, seal.TranscriptHead)
		var m Manifest
		require.NoError(t, json.Unmarshal(readFile(t, s.Dir(), ManifestFile), &m))
		assert.Equal(t, outcome, m.Result)
		if outcome == OutcomeAborted {
			assert.Equal(t, "stopped", m.Reason)
		}
	}
}

// TestResumeRefused: what is not resumed.
func TestResumeRefused(t *testing.T) {
	t.Parallel()
	// lines returns the lines of the transcript of a session.
	lines := func(dir string) []string {
		return strings.SplitAfter(string(readFile(t, dir, TranscriptFile)), "\n")
	}
	setLines := func(dir string, list []string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, TranscriptFile), []byte(strings.Join(list, "")), 0o600))
	}
	for name, tc := range map[string]struct {
		change func(opts *ResumeOptions, dir string)
		cause  error
		text   string
	}{
		"relative": {
			change: func(o *ResumeOptions, _ string) { o.Dir = "sessions/x" },
			text:   "not an absolute path",
		},
		"no redactor": {
			change: func(o *ResumeOptions, _ string) { o.Redactor = nil },
			text:   "a redactor",
		},
		"another type": {
			change: func(o *ResumeOptions, _ string) { o.Type = SessionSigning },
			text:   "a request session, and a signing session is resumed",
		},
		"another plan": {
			change: func(o *ResumeOptions, _ string) { o.Name = "other" },
			text:   `of the plan "trustyca-prod"`,
		},
		"another plan digest": {
			change: func(o *ResumeOptions, _ string) { o.PlanDigest = strings.Repeat("0", 64) },
			cause:  ErrChanged,
			text:   "the plan digest",
		},
		"sealed": {
			change: func(_ *ResumeOptions, dir string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, ManifestFile), []byte("{}"), 0o600))
			},
			cause: ErrSealed,
		},
		"another program": {
			change: func(o *ResumeOptions, _ string) { o.Tool.SHA256 = strings.Repeat("0", 64) },
			cause:  ErrOtherTool,
		},
		"a changed byte": {
			change: func(_ *ResumeOptions, dir string) {
				list := lines(dir)
				list[2] = strings.Replace(list[2], `"seq":2`, `"seq":2 `, 1)
				setLines(dir, list)
			},
			cause: ErrBroken,
			text:  "record 3 does not follow",
		},
		"a removed record": {
			change: func(_ *ResumeOptions, dir string) {
				list := lines(dir)
				setLines(dir, append(list[:3], list[4:]...))
			},
			cause: ErrBroken,
			text:  "record 3 has the number 4",
		},
		"another first digest": {
			change: func(_ *ResumeOptions, dir string) {
				list := lines(dir)
				list[0] = strings.Replace(list[0], `"prev":"`, `"prev":"0`, 1)
				setLines(dir, list)
			},
			cause: ErrBroken,
			text:  "record 0 does not follow",
		},
		"an unknown field": {
			change: func(_ *ResumeOptions, dir string) {
				setLines(dir, append(lines(dir), `{"seq":0,"unknown":1}`+"\n"))
			},
			cause: ErrBroken,
			text:  "unknown",
		},
		"an unknown type": {
			change: func(_ *ResumeOptions, dir string) {
				setLines(dir, append(lines(dir), `{"seq":0,"time":"","type":"other","data":{},"prev":""}`+"\n"))
			},
			cause: ErrBroken,
			text:  `"other" is not a type of a record`,
		},
		"no record": {
			change: func(_ *ResumeOptions, dir string) { setLines(dir, nil) },
			cause:  ErrBroken,
			text:   "no record",
		},
		"a changed plan": {
			change: func(_ *ResumeOptions, dir string) {
				name := filepath.Join(dir, PlanFolder, "ceremony.yaml")
				require.NoError(t, os.Chmod(name, 0o600))
				require.NoError(t, os.WriteFile(name, []byte("version: 2\n"), 0o600))
			},
			cause: ErrChanged,
			text:  PlanFolder,
		},
		"a changed log": {
			change: func(_ *ResumeOptions, dir string) {
				name := filepath.Join(dir, "xpki.log")
				data := readFile(t, dir, "xpki.log")
				data[0] ^= 1
				require.NoError(t, os.WriteFile(name, data, 0o600))
			},
			cause: ErrChanged,
			text:  "is not what its anchor of",
		},
		"open to others": {
			change: func(_ *ResumeOptions, dir string) { require.NoError(t, os.Chmod(dir, 0o750)) },
			text:   "only this user",
		},
		"no folder": {
			change: func(o *ResumeOptions, dir string) { o.Dir = filepath.Join(dir, "none") },
			text:   "open the folder of the session",
		},
	} {
		opts, dir := abandoned(t)
		ropts := resumeOptions(opts, dir)
		tc.change(&ropts, dir)
		_, _, err := Resume(ropts)
		require.Error(t, err, name)
		if tc.cause != nil {
			assert.ErrorIs(t, err, tc.cause, name)
		}
		assert.ErrorContains(t, err, tc.text, name)
	}
}

// TestResumeAfterTheLastRecord: a record after the last one is a broken
// transcript.
func TestResumeAfterTheLastRecord(t *testing.T) {
	t.Parallel()
	opts := options(t, "root")
	s := create(t, opts)
	rootStep(t, s)
	s.mu.Lock()
	require.NoError(t, s.finish(OutcomeAborted, aborted{Reason: "stopped", Steps: s.states()}))
	head := s.transcript.head
	s.mu.Unlock()
	s.closeFiles()
	data := readFile(t, s.Dir(), TranscriptFile)
	count := bytes.Count(data, []byte("\n"))
	line := fmt.Sprintf(`{"seq":%d,"time":"2026-12-07T15:03:01.120Z","type":"participant","data":{"role":"operator","name":"Olga"},"prev":"%s"}`+"\n", count, head)
	require.NoError(t, os.WriteFile(filepath.Join(s.Dir(), TranscriptFile), append(data, line...), 0o600))
	_, _, err := Resume(resumeOptions(opts, s.Dir()))
	require.ErrorIs(t, err, ErrBroken)
	assert.ErrorContains(t, err, "follows the last record")
}

// TestResumeEveryType: every type of record is read back as it was
// written, for the manifest and the report of the resumed session.
func TestResumeEveryType(t *testing.T) {
	t.Parallel()
	opts := options(t, "root")
	s := create(t, opts)
	record(t, s, "",
		Participant{Role: "operator", Name: "Olga"},
		Check{Name: "clock", Result: CheckPassed, Details: "confirmed"},
		ModuleConfirmed{Path: "/usr/lib/softhsm/libsofthsm2.so", Owner: "root", Mode: "-rw-r--r--", SHA256: aDigest},
		ProviderOpened{Manufacturer: "SoftHSM", Model: "xpki_ceremony", Type: "PKCS11", Tokens: []Token{{Slot: 1, Label: "ceremony", Serial: "0001"}}},
		Input{Session: "request-20261207T150233Z-trustyca-prod", Type: SessionRequest, ManifestSHA256: aDigest, Head: aDigest},
		Decision{Prompt: "clock", Answer: "2026-12-07T15:02:33Z"},
	)
	rootStep(t, s)
	record(t, s, "root",
		StepFail{Error: "a check failed", LeftOver: []Key{rootKey}},
		KeyDestroyed{Key: rootKey},
	)
	written := slices.Clone(s.records)
	s.closeFiles()

	again, r := resume(t, resumeOptions(opts, s.Dir()))
	require.Len(t, r.Records, len(written))
	assert.Equal(t, written, again.records[:len(written)])
	seen := map[RecordType]bool{}
	for _, rec := range r.Records {
		seen[rec.Type] = true
	}
	for _, typ := range []RecordType{
		TypeOpen, TypeParticipant, TypeCheck, TypeModule, TypeProvider, TypeInput, TypeDecision,
		TypeApproval, TypeStepStart, TypeKeyCreated, TypeFileWritten, TypeStepFinish, TypeStepFail,
		TypeKeyDestroyed, TypeAnchor,
	} {
		assert.True(t, seen[typ], "no %s record", typ)
	}
	_, err := again.Abort("the test is over")
	require.NoError(t, err)
}

// TestResumeCheck: the records are checked before anything is written,
// and a check that fails leaves the session as it was.
func TestResumeCheck(t *testing.T) {
	t.Parallel()
	opts, dir := abandoned(t)
	name := filepath.Join(dir, TranscriptFile)
	require.NoError(t, os.WriteFile(name, append(readFile(t, dir, TranscriptFile), `{"seq":`...), 0o600))
	before := readFile(t, dir, TranscriptFile)

	ropts := resumeOptions(opts, dir)
	var seen []Record
	ropts.Check = func(records []Record) error {
		seen = records
		return errors.New("not this session")
	}
	_, _, err := Resume(ropts)
	require.ErrorContains(t, err, "not this session")
	assert.Equal(t, before, readFile(t, dir, TranscriptFile), "the transcript is as it was, with its torn record")
	assert.Equal(t, TypeOpen, seen[0].Type)

	ropts.Check = func([]Record) error { return nil }
	s, r := resume(t, ropts)
	assert.Len(t, r.Records, len(seen))
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}
