package evidence

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/logcapture"
)

// update writes the golden files in place of comparing them:
// go test ./internal/evidence -update.
var update = flag.Bool("update", false, "write the golden files")

const (
	secret = "4711-secret-pin"
	// aDigest stands for a SHA-256 that a test does not compute.
	aDigest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	// expected is what a rehearsal made.
	expected = `{"rehearsed":true}`
)

// golden compares content with a golden file.
func golden(t *testing.T, name string, content []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, content, 0o644))
	}
	want, err := os.ReadFile(path)
	require.NoError(t, err, "run the test with -update to create the golden file")
	assert.Equal(t, string(want), string(content), "%s differs; run the test with -update when the change is intended", path)
}

// options returns a session whose clock goes one second with each look.
func options(t *testing.T, steps ...string) Options {
	t.Helper()
	redactor := &logcapture.Redactor{}
	require.True(t, redactor.Add(secret))
	var mu sync.Mutex
	now := time.Date(2026, 12, 7, 15, 2, 33, 120e6, time.UTC)
	return Options{
		Folder: t.TempDir(),
		Type:   SessionRequest,
		Name:   "trustyca-prod",
		Steps:  steps,
		Plan: []File{
			{
				Path: "ceremony.yaml",
				Data: []byte("version: 1\n"),
			},
			{
				Path: "tokens/softhsm.yaml",
				Data: []byte("pin: <redacted>\n"),
			},
		},
		Rehearsal: []byte(expected),
		Tool: Tool{
			Version:   "v0.1.42",
			Go:        "go1.27.5",
			Build:     map[string]string{"-trimpath": "true"},
			SHA256:    aDigest,
			Providers: []string{"pkcs11", "aws"},
		},
		Host: Host{
			Hostname: "ceremony",
			OS:       "linux/amd64",
			User:     "operator",
		},
		Redactor: redactor,
		Clock: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			out := now
			now = now.Add(time.Second)
			return out
		},
	}
}

func create(t *testing.T, opts Options) *Session {
	t.Helper()
	s, err := Create(opts)
	require.NoError(t, err)
	t.Cleanup(s.closeFiles)
	return s
}

func record(t *testing.T, s *Session, step string, entries ...Entry) {
	t.Helper()
	for _, e := range entries {
		require.NoError(t, s.Record(step, e))
	}
}

func read(t *testing.T, s *Session, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(s.Path(name))
	require.NoError(t, err)
	return data
}

// contents returns every file of a folder by its path.
func contents(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(dir, path)
		out[filepath.ToSlash(name)] = data
		return err
	}))
	return out
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// chain reads a transcript as somebody who does not have this program
// does: lines of JSON, each with the digest of the one before it.
func chain(t *testing.T, s *Session) (records []map[string]any, head string) {
	t.Helper()
	head = s.PlanDigest()
	lines := bufio.NewScanner(bytes.NewReader(read(t, s, "transcript.jsonl")))
	for lines.Scan() {
		var record map[string]any
		require.NoError(t, json.Unmarshal(lines.Bytes(), &record), lines.Text())
		require.EqualValues(t, len(records), record["seq"])
		require.Equal(t, head, record["prev"], "record %d", len(records))
		require.Regexp(t, `^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$`, record["time"])
		head = digestOf(lines.Bytes())
		records = append(records, record)
	}
	require.NoError(t, lines.Err())
	return records, head
}

// types returns the types of the records.
func types(records []map[string]any) []string {
	out := make([]string, len(records))
	for i, r := range records {
		out[i] = r["type"].(string)
	}
	return out
}

// plainKey returns a private key in PEM.
func plainKey(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
}

var rootKey = Key{
	Provider:   "SoftHSM/xpki_ceremony",
	KeyID:      "9f3a",
	Label:      "prod_root_ab12",
	Type:       "ML-DSA",
	Size:       65,
	URI:        "pkcs11:manufacturer=SoftHSM;id=9f3a;type=private",
	SPKISHA256: aDigest,
}

// rootStep records the step of a root.
func rootStep(t *testing.T, s *Session) {
	t.Helper()
	record(t, s, "root",
		Approval{
			Operation: "create a root certificate",
			Key: Key{
				Provider: rootKey.Provider,
				Label:    rootKey.Label,
			},
			Request: aDigest,
		},
		StepStart{
			Kind:      "root",
			Operation: "create a root certificate",
			Request:   map[string]any{"Profile": "ROOT"},
			Inputs: []FileInfo{{
				Path:   "plan/ceremony.yaml",
				Size:   11,
				SHA256: aDigest,
			}},
		})
	_, _ = fmt.Fprintln(s.Log(), `{"level":"I","msg":"root created"}`)
	record(t, s, "root", KeyCreated{Key: rootKey})
	require.NoError(t, s.WriteFile("root", "out/trustyca_root.pem", []byte("certificate\n")))
	require.NoError(t, s.WriteFile("root", "out/trustyca_root.key", []byte(rootKey.URI)))
	record(t, s, "root",
		Check{
			Name:   "public key",
			Result: CheckPassed,
		},
		StepFinish{
			Subject:   "CN=TrustyCA Root CA",
			Key:       rootKey,
			CA:        true,
			Serial:    "1234567890",
			NotBefore: time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC),
			NotAfter:  time.Date(2046, 12, 2, 15, 0, 0, 0, time.UTC),
			SHA256:    aDigest,
		})
}

// TestRequestSession: a session from its start to its seal.
func TestRequestSession(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	assert.Equal(t, "request-20261207T150233Z-trustyca-prod", filepath.Base(s.Dir()))
	record(t, s, "",
		Participant{
			Role: "operator",
			Name: "Ana",
		},
		Participant{
			Role: "witness",
			Name: "Rui",
		},
		ModuleConfirmed{
			Path:   "/usr/lib/softhsm/libsofthsm2.so",
			Owner:  "root",
			Mode:   "-rw-r--r--",
			SHA256: aDigest,
		},
		ProviderOpened{
			Manufacturer: "SoftHSM",
			Model:        "xpki_ceremony",
			Type:         "pkcs11",
			Tokens: []Token{{
				Label:  "ceremony",
				Serial: "5d2c",
			}},
		},
		Decision{
			Prompt: "clock",
			Answer: "confirmed",
		})
	rootStep(t, s)

	seal, err := s.Close()
	require.NoError(t, err)

	records, head := chain(t, s)
	assert.Equal(t, head, seal.TranscriptHead)
	assert.Equal(t, digestOf(read(t, s, "manifest.json")), seal.ManifestDigest)
	assert.Equal(t, []string{
		"session.open", "participant", "participant", "module.confirm", "provider.open", "decision",
		"approval", "log.anchor", "step.start", "key.created", "file.written", "file.written",
		"check", "log.anchor", "step.finish", "log.anchor", "session.close",
	}, types(records))

	// every file but the manifest and the report is in the manifest
	var m Manifest
	require.NoError(t, json.Unmarshal(read(t, s, "manifest.json"), &m))
	files := contents(t, s.Dir())
	delete(files, "manifest.json")
	delete(files, "REPORT.md")
	assert.Len(t, m.Files, len(files))
	for _, f := range m.Files {
		assert.Equal(t, digestOf(files[f.Path]), f.SHA256, f.Path)
		assert.EqualValues(t, len(files[f.Path]), f.Size, f.Path)
	}
	assert.Contains(t, files, "plan/rehearsal/expect.json")
	assert.NotContains(t, files, "out/HANDOVER.md", "a request session hands nothing over")

	golden(t, "request/transcript.jsonl", read(t, s, "transcript.jsonl"))
	golden(t, "request/manifest.json", read(t, s, "manifest.json"))
	golden(t, "request/REPORT.md", read(t, s, "REPORT.md"))

	// nothing is taken any more
	require.ErrorIs(t, s.Record("", Decision{}), ErrSealed)
	require.ErrorIs(t, s.WriteFile("root", "out/more.pem", nil), ErrSealed)
	require.ErrorIs(t, s.AddFile("root", "out/trustyca_root.pem"), ErrSealed)
	_, err = s.Close()
	require.ErrorIs(t, err, ErrSealed)
	_, err = s.Abort("again")
	require.ErrorIs(t, err, ErrSealed)
}

// TestSigningSession: what it took from another session, and the
// handover.
func TestSigningSession(t *testing.T) {
	t.Parallel()
	opts := options(t, "l1_ca", "server")
	opts.Type = SessionSigning
	s := create(t, opts)
	record(t, s, "", Input{
		Session:        "request-20261207T150233Z-trustyca-prod",
		Type:           SessionRequest,
		ManifestSHA256: aDigest,
		Head:           aDigest,
	})
	require.NoError(t, s.WriteFile("", "in/trustyca_root.pem", []byte("root\n")))
	l1 := Key{
		Provider: "AWSKMS/trustyca",
		URI:      "pkcs11:manufacturer=AWSKMS;id=77;type=private",
	}
	record(t, s, "l1_ca", StepStart{Kind: "signing"})
	require.NoError(t, s.WriteFile("l1_ca", "out/trustyca_l1_ca.pem", []byte("l1\n")))
	record(t, s, "l1_ca", StepFinish{
		Subject: "CN=TrustyCA Level 1 CA",
		Key:     l1,
		CA:      true,
	})
	record(t, s, "server", StepStart{Kind: "signing"}, StepFinish{Subject: "CN=server"})

	_, err := s.Close()
	require.NoError(t, err)
	golden(t, "signing/HANDOVER.md", read(t, s, "out/HANDOVER.md"))
	golden(t, "signing/REPORT.md", read(t, s, "REPORT.md"))

	var m Manifest
	require.NoError(t, json.Unmarshal(read(t, s, "manifest.json"), &m))
	require.Len(t, m.Inputs, 1)
	assert.Equal(t, aDigest, m.Inputs[0].ManifestSHA256)
	require.Len(t, m.Results, 2)
	assert.Equal(t, l1.URI, m.Results[0].KeyURI)
	records, _ := chain(t, s)
	assert.Contains(t, types(records), "file.written")
}

// TestPlanOfSession: the plan digest is of the files of the plan on the
// disk, as sha256sum prints them, without what the rehearsal made.
func TestPlanOfSession(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	files := contents(t, s.Path("plan"))
	assert.Equal(t, expected, string(files["rehearsal/expect.json"]))
	delete(files, "rehearsal/expect.json")
	listing := digestOf(files["ceremony.yaml"]) + "  ceremony.yaml\n" +
		digestOf(files["tokens/softhsm.yaml"]) + "  tokens/softhsm.yaml\n"
	assert.Len(t, files, 2)
	assert.Equal(t, digestOf([]byte(listing)), s.PlanDigest())
}

// TestModes: nothing of a session is for others, also what an operation
// wrote for everybody.
func TestModes(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	rootStep(t, s)
	require.NoError(t, os.WriteFile(s.Path("out/trustyca_root.csr"), []byte("request\n"), 0o644))
	require.NoError(t, s.AddFile("root", "out/trustyca_root.csr"))
	_, err := s.Close()
	require.NoError(t, err)
	require.NoError(t, filepath.WalkDir(s.Dir(), func(path string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		info, err := d.Info()
		require.NoError(t, err)
		want := fs.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		assert.Equal(t, want, info.Mode().Perm(), path)
		return nil
	}))
}

// TestCreateErrors: a session that is not created leaves nothing.
func TestCreateErrors(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change func(o *Options)
		want   string
	}{
		"a relative folder": {func(o *Options) { o.Folder = "sessions" }, "not an absolute path"},
		"no type":           {func(o *Options) { o.Type = "" }, "not a type"},
		"a path as a name":  {func(o *Options) { o.Name = "../x" }, "not a name"},
		"a long name":       {func(o *Options) { o.Name = strings.Repeat("x", maxName+1) }, "not a name"},
		"no step":           {func(o *Options) { o.Steps = nil }, "at least one step"},
		"a step twice":      {func(o *Options) { o.Steps = []string{"a", "a"} }, "there twice"},
		"no plan":           {func(o *Options) { o.Plan = nil }, "has a plan"},
		"no redactor":       {func(o *Options) { o.Redactor = nil }, "has a redactor"},
		"a plan that leaves": {func(o *Options) {
			o.Plan = append(o.Plan, File{Path: "../out.yaml"})
		}, "not a path in the folder of a plan"},
		"a plan with a file twice": {func(o *Options) {
			o.Plan = append(o.Plan, o.Plan[0])
		}, "create a file of the session"},
		"a plan with the file of the rehearsal": {func(o *Options) {
			o.Plan = append(o.Plan, File{Path: RehearsalFile})
		}, "create a file of the session"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := options(t, "root")
			dir := opts.Folder
			tc.change(&opts)
			_, err := Create(opts)
			require.ErrorContains(t, err, tc.want)
			left, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Empty(t, left)
		})
	}

	t.Run("a folder that is there", func(t *testing.T) {
		t.Parallel()
		opts := options(t, "root")
		dir := filepath.Join(opts.Folder, "request-20261207T150233Z-trustyca-prod")
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "mine"), nil, 0o600))
		_, err := Create(opts)
		require.ErrorIs(t, err, fs.ErrExist)
		assert.Len(t, contents(t, dir), 1, "what was there stays")
	})

	t.Run("a folder that is not there", func(t *testing.T) {
		t.Parallel()
		opts := options(t, "root")
		opts.Folder = filepath.Join(opts.Folder, "none")
		_, err := Create(opts)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	// another folder at the name of the one that was made, before it is
	// opened
	for name, tc := range map[string]struct {
		put  func(t *testing.T, parent, name string)
		want string
	}{
		"a folder others can write": {
			put: func(t *testing.T, parent, name string) {
				require.NoError(t, os.Mkdir(filepath.Join(parent, name), 0o700))
				require.NoError(t, os.Chmod(filepath.Join(parent, name), 0o777))
			},
			want: "only this user can write",
		},
		"a folder with a file": {
			put: func(t *testing.T, parent, name string) {
				require.NoError(t, os.Mkdir(filepath.Join(parent, name), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(parent, name, "f"), nil, 0o600))
			},
			want: "not empty",
		},
		"a link to another folder of the user": {
			put: func(t *testing.T, parent, name string) {
				require.NoError(t, os.Mkdir(filepath.Join(parent, "old"), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(parent, "old", "manifest.json"), nil, 0o600))
				require.NoError(t, os.Symlink("old", filepath.Join(parent, name)))
			},
			want: "not empty",
		},
		"a link that leaves": {
			put: func(t *testing.T, parent, name string) {
				require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(parent, name)))
			},
			want: "open the folder of the session",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			parent := t.TempDir()
			tc.put(t, parent, "session")
			root, err := os.OpenRoot(parent)
			require.NoError(t, err)
			defer func() { _ = root.Close() }()
			_, err = openMade(root, "session")
			require.ErrorContains(t, err, tc.want)
		})
	}

	t.Run("the folder that was made", func(t *testing.T) {
		t.Parallel()
		root, err := os.OpenRoot(t.TempDir())
		require.NoError(t, err)
		defer func() { _ = root.Close() }()
		require.NoError(t, root.Mkdir("session", dirMode))
		made, err := openMade(root, "session")
		require.NoError(t, err)
		require.NoError(t, made.Close())
	})
}

// TestAnchors: every anchor is of the log as it was then, and the last
// one of all of it.
func TestAnchors(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	_, _ = fmt.Fprintln(s.Log(), `{"msg":"before the step"}`)
	rootStep(t, s)
	_, _ = fmt.Fprintln(s.Log(), `{"msg":"after the step"}`)
	_, err := s.Close()
	require.NoError(t, err)

	log := read(t, s, "xpki.log")
	records, _ := chain(t, s)
	var lengths []int
	for _, r := range records {
		if r["type"] != "log.anchor" {
			continue
		}
		data := r["data"].(map[string]any)
		length := int(data["length"].(float64))
		assert.Equal(t, "xpki.log", data["file"])
		require.LessOrEqual(t, length, len(log))
		assert.Equal(t, digestOf(log[:length]), data["sha256"])
		lengths = append(lengths, length)
	}
	require.Len(t, lengths, 3)
	assert.Less(t, lengths[0], lengths[1])
	assert.Less(t, lengths[1], lengths[2])
	assert.Equal(t, len(log), lengths[2])
}

// TestNotClosed: a session is closed when its steps are done and its files
// are the ones it wrote, and goes on until then.
func TestNotClosed(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		// change breaks the session, and mend corrects it
		change, mend func(t *testing.T, s *Session)
		want         error
		says         string
	}{
		"a result that was changed": {
			change: func(t *testing.T, s *Session) { write(t, s, "out/trustyca_root.pem", "another\n") },
			mend:   func(t *testing.T, s *Session) { write(t, s, "out/trustyca_root.pem", "certificate\n") },
			says:   "out/trustyca_root.pem",
		},
		"a result that is gone": {
			change: func(t *testing.T, s *Session) { require.NoError(t, os.Remove(s.Path("out/trustyca_root.pem"))) },
			mend:   func(t *testing.T, s *Session) { write(t, s, "out/trustyca_root.pem", "certificate\n") },
			says:   "out/trustyca_root.pem",
		},
		"a plan that was changed": {
			change: func(t *testing.T, s *Session) { write(t, s, "plan/ceremony.yaml", "version: 2\n") },
			mend:   func(t *testing.T, s *Session) { write(t, s, "plan/ceremony.yaml", "version: 1\n") },
			says:   "plan",
		},
		"a file more in the plan": {
			change: func(t *testing.T, s *Session) { write(t, s, "plan/more.yaml", "") },
			mend:   func(t *testing.T, s *Session) { require.NoError(t, os.Remove(s.Path("plan/more.yaml"))) },
			says:   "plan",
		},
		"a transcript that was changed": {
			change: func(t *testing.T, s *Session) {
				write(t, s, "transcript.jsonl", strings.Replace(string(read(t, s, "transcript.jsonl")), "ROOT", "LEAF", 1))
			},
			mend: func(t *testing.T, s *Session) {
				write(t, s, "transcript.jsonl", strings.Replace(string(read(t, s, "transcript.jsonl")), "LEAF", "ROOT", 1))
			},
			says: "transcript.jsonl",
		},
		"a file that no record names": {
			change: func(t *testing.T, s *Session) { write(t, s, "out/stray.pem", "") },
			mend:   func(t *testing.T, s *Session) { require.NoError(t, os.Remove(s.Path("out/stray.pem"))) },
			says:   "out/stray.pem is not a file of the session",
		},
		"a file of the session's own": {
			change: func(t *testing.T, s *Session) { write(t, s, "notes.txt", "") },
			mend:   func(t *testing.T, s *Session) { require.NoError(t, os.Remove(s.Path("notes.txt"))) },
			says:   "notes.txt is not a file of the session",
		},
		"a link": {
			change: func(t *testing.T, s *Session) { require.NoError(t, os.Symlink("root.pem", s.Path("out/link.pem"))) },
			mend:   func(t *testing.T, s *Session) { require.NoError(t, os.Remove(s.Path("out/link.pem"))) },
			says:   "out/link.pem is not a file",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := create(t, options(t, "root"))
			rootStep(t, s)
			tc.change(t, s)
			_, err := s.Close()
			require.ErrorIs(t, err, ErrChanged)
			assert.ErrorContains(t, err, tc.says)
			assert.NoFileExists(t, s.Path("manifest.json"))

			tc.mend(t, s)
			_, err = s.Close()
			require.NoError(t, err)
			chain(t, s)
		})
	}

	t.Run("steps", func(t *testing.T) {
		t.Parallel()
		s := create(t, options(t, "root", "l1_ca"))
		rootStep(t, s)
		_, err := s.Close()
		require.ErrorIs(t, err, ErrStepsLeft)
		assert.ErrorContains(t, err, "l1_ca: not started")
		record(t, s, "l1_ca", StepStart{Kind: "request"})
		_, err = s.Close()
		require.ErrorIs(t, err, ErrStepsLeft)
		assert.ErrorContains(t, err, "l1_ca: failed", "a step without an end failed")
		record(t, s, "l1_ca", StepFail{Error: "no"}, StepStart{Kind: "request"}, StepFinish{})
		_, err = s.Close()
		require.NoError(t, err)
	})
}

func write(t *testing.T, s *Session, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(s.Path(name), []byte(content), 0o600))
}

// TestAbort: what was done until then is evidence, with the keys nobody
// has a use for.
func TestAbort(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root", "l1_ca", "l2_ca"))
	// the first attempt leaves a key, and so does the second: of the
	// first root the operator destroys the key
	destroyed := Key{Provider: rootKey.Provider, KeyID: "1111", Label: "prod_root_first"}
	left := Key{Provider: rootKey.Provider, KeyID: "2222", Label: "prod_root_second"}
	record(t, s, "root",
		StepStart{Kind: "root"}, StepFail{Error: "CKR_DEVICE_ERROR", LeftOver: []Key{destroyed}},
		StepStart{Kind: "root"}, StepFail{Error: "CKR_DEVICE_ERROR", LeftOver: []Key{left}})
	record(t, s, "", KeyDestroyed{Key: destroyed})
	rootStep(t, s)
	// the request is signed at the second attempt, by the key of the first
	retried := Key{Provider: "AWSKMS", KeyID: "3333", URI: "pkcs11:id=33"}
	record(t, s, "l1_ca",
		StepStart{Kind: "request"}, KeyCreated{Key: retried}, StepFail{Error: "no network", LeftOver: []Key{retried}},
		StepStart{Kind: "request"}, StepFinish{Key: Key{URI: retried.URI}})
	// a key in plain is in a file and is not left over in a provider
	record(t, s, "l2_ca", StepStart{Kind: "request"}, KeyCreated{Key: Key{Label: "plain"}})
	write(t, s, "out/trustyca_root.pem", "changed\n")

	_, err := s.Abort("the HSM does not answer " + secret)
	require.NoError(t, err)
	assert.Equal(t, []Key{left}, s.leftOver())

	var m Manifest
	require.NoError(t, json.Unmarshal(read(t, s, "manifest.json"), &m))
	assert.Equal(t, OutcomeAborted, m.Result)
	assert.Equal(t, "the HSM does not answer <redacted>", m.Reason)
	records, _ := chain(t, s)
	last := records[len(records)-1]
	assert.Equal(t, "session.abort", last["type"])
	assert.Equal(t, []any{
		map[string]any{"step": "root", "result": "done"},
		map[string]any{"step": "l1_ca", "result": "done"},
		map[string]any{"step": "l2_ca", "result": "failed"},
	}, last["data"].(map[string]any)["steps"])
	report := string(read(t, s, "REPORT.md"))
	assert.Contains(t, report, "**The session was aborted.** Reason: `the HSM does not answer <redacted>`")
	assert.Contains(t, report, "## Keys left over\n\n- Key `prod_root_second`\n")
	assert.Contains(t, report, "## Keys destroyed\n\n- Key `prod_root_first`\n")
}

// TestSealAgain: a seal that fails is tried again, and the session stays
// what it became.
func TestSealAgain(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"stdout.log.new", "REPORT.md.new", "manifest.json.new", "REPORT.md"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := options(t, "root")
			opts.Type = SessionSigning
			s := create(t, opts)
			rootStep(t, s)
			// a folder is in the way
			require.NoError(t, os.Mkdir(s.Path(name), 0o700))
			_, err := s.Close()
			require.Error(t, err)
			assert.NoFileExists(t, s.Path("manifest.json"))
			_, err = s.Abort("no")
			require.ErrorIs(t, err, ErrSealed, "it is closed, and not aborted")
			require.ErrorIs(t, s.Record("root", Check{}), ErrSealed)

			require.NoError(t, os.Remove(s.Path(name)))
			seal, err := s.Close()
			require.NoError(t, err)
			records, head := chain(t, s)
			assert.Equal(t, head, seal.TranscriptHead)
			assert.Equal(t, 1, strings.Count(strings.Join(types(records), " "), "session.close"))
			assert.NoFileExists(t, s.Path("REPORT.md.new"))
		})
	}

	t.Run("the last record", func(t *testing.T) {
		t.Parallel()
		opts := options(t, "root")
		opts.Type = SessionSigning
		s := create(t, opts)
		rootStep(t, s)
		good := s.transcript.file
		bad := &failing{file: good, after: 2}
		s.transcript.file = bad // after the record of the handover and the anchor
		_, err := s.Close()
		require.ErrorIs(t, err, errDisk)
		s.transcript.file = good
		_, err = s.Close()
		require.NoError(t, err, "the handover is written once")
		chain(t, s)
	})
}

var errDisk = errors.New("no space left on device")

// failing is a file that writes a part of a record, or does not sync.
type failing struct {
	file
	// after is the number of records that are written before.
	after       int
	sync        bool
	noTruncate  bool
	truncations int
	// short writes a part of a record without an error.
	short bool
}

func (f *failing) Write(p []byte) (int, error) {
	if f.short {
		return f.file.Write(p[:len(p)/2])
	}
	if f.after > 0 || f.sync {
		return f.file.Write(p)
	}
	n, err := f.file.Write(p[:len(p)/2])
	return n, errors.Join(errDisk, err)
}

func (f *failing) Sync() error {
	if f.after > 0 {
		f.after--
		return f.file.Sync()
	}
	return errDisk
}

func (f *failing) Truncate(size int64) error {
	f.truncations++
	if f.noTruncate {
		return errDisk
	}
	return f.file.Truncate(size)
}

// TestTranscriptFaults: a record that is not written leaves no part of
// itself, and the next one follows the one before.
func TestTranscriptFaults(t *testing.T) {
	t.Parallel()
	for _, sync := range []bool{false, true} {
		t.Run(fmt.Sprintf("sync %t", sync), func(t *testing.T) {
			t.Parallel()
			s := create(t, options(t, "root"))
			good := s.transcript.file
			s.transcript.file = &failing{file: good, sync: sync}
			before := read(t, s, "transcript.jsonl")
			require.ErrorIs(t, s.Record("", Decision{Prompt: "lost"}), errDisk)
			require.ErrorIs(t, s.WriteFile("root", "out/root.pem", []byte("x")), errDisk)
			assert.NoFileExists(t, s.Path("out/root.pem"), "a file that is not recorded is not there")
			assert.Equal(t, before, read(t, s, "transcript.jsonl"))

			s.transcript.file = good
			require.NoError(t, s.WriteFile("root", "out/root.pem", []byte("x")))
			records, _ := chain(t, s)
			assert.Equal(t, []string{"session.open", "file.written"}, types(records))
		})
	}

	t.Run("a short write", func(t *testing.T) {
		t.Parallel()
		s := create(t, options(t, "root"))
		good := s.transcript.file
		before := read(t, s, "transcript.jsonl")
		s.transcript.file = &failing{file: good, short: true}
		require.ErrorIs(t, s.Record("", Decision{Prompt: "lost"}), io.ErrShortWrite)
		assert.Equal(t, before, read(t, s, "transcript.jsonl"))
		s.transcript.file = good
		require.NoError(t, s.Record("", Decision{}))
		records, _ := chain(t, s)
		assert.Equal(t, []string{"session.open", "decision"}, types(records))
	})

	t.Run("a part that stays", func(t *testing.T) {
		t.Parallel()
		s := create(t, options(t, "root"))
		good := s.transcript.file
		s.transcript.file = &failing{file: good, noTruncate: true}
		require.ErrorIs(t, s.Record("", Decision{}), errDisk)
		s.transcript.file = good
		require.ErrorIs(t, s.Record("", Decision{}), errDisk, "nothing is written behind it")
	})
}

// TestLogFault: without its log a step does not begin, and the session is
// given up with evidence.
func TestLogFault(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	// a file that is not written to, and has nothing to sync
	require.NoError(t, s.sink.file.Close())
	var err error
	s.sink.file, err = os.Open(s.Path("xpki.log"))
	require.NoError(t, err)
	_, _ = fmt.Fprintln(s.Log(), "{}")
	require.ErrorContains(t, s.Record("root", StepStart{}), "write the log")
	require.NoError(t, s.Record("root", StepFail{Error: "the log"}))
	_, err = s.Abort("the log is not written")
	require.NoError(t, err)
	records, _ := chain(t, s)
	assert.Equal(t, []string{"session.open", "check", "step.fail", "check", "session.abort"}, types(records))
	assert.Contains(t, string(read(t, s, "REPORT.md")), "- Failed in `root`: `log write the log")
}

// TestSealedFilesStay: what writes to the log or to a stream after the
// seal does not change the evidence.
func TestSealedFilesStay(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	rootStep(t, s)
	// as a descriptor that is still pointed at the file
	late, err := os.OpenFile(s.Path("stderr.log"), os.O_WRONLY|os.O_APPEND, 0)
	require.NoError(t, err)
	defer func() { _ = late.Close() }()
	_, err = s.Close()
	require.NoError(t, err)
	before := contents(t, s.Dir())
	_, err = late.WriteString("late\n")
	require.NoError(t, err)
	_, err = fmt.Fprintln(s.Log(), `{"msg":"late"}`)
	require.NoError(t, err)
	assert.Equal(t, before, contents(t, s.Dir()))
}

// TestPrivateKeys: a private key is not taken, but for one the plan asks
// for, and then the report says so first.
func TestPrivateKeys(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	key := plainKey(t)
	require.ErrorIs(t, s.WriteFile("root", "out/a.key", key), ErrPrivateKey)
	assert.NoFileExists(t, s.Path("out/a.key"))
	require.NoError(t, os.WriteFile(s.Path("out/server.key"), key, 0o600))
	require.ErrorIs(t, s.AddFile("root", "out/server.key"), ErrPrivateKey)
	records, _ := chain(t, s)
	assert.Equal(t, []string{"session.open"}, types(records))

	require.NoError(t, s.AddPlainKey("root", "out/server.key"))
	rootStep(t, s)
	_, err := s.Close()
	require.NoError(t, err)
	records, _ = chain(t, s)
	assert.Equal(t, true, records[1]["data"].(map[string]any)["private_key"])
	report := string(read(t, s, "REPORT.md"))
	warning := strings.Index(report, "**This folder has private keys in plain.**")
	require.Positive(t, warning)
	assert.Less(t, warning, strings.Index(report, "Transcript head"))
	assert.Contains(t, report[warning:], "- `out/server.key`\n")
}

// TestStrays: an aborted session is sealed with the files no record names,
// and its report names them first, a private key above all.
func TestStrays(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	require.NoError(t, os.WriteFile(s.Path("out/server.key"), plainKey(t), 0o600))
	require.ErrorIs(t, s.AddFile("root", "out/server.key"), ErrPrivateKey)
	write(t, s, "notes.txt", "")
	_, err := s.Abort("a key in plain")
	require.NoError(t, err)

	var m Manifest
	require.NoError(t, json.Unmarshal(read(t, s, "manifest.json"), &m))
	var paths []string
	for _, f := range m.Files {
		paths = append(paths, f.Path)
	}
	assert.Subset(t, paths, []string{"notes.txt", "out/server.key"}, "sealed as they are")
	report := string(read(t, s, "REPORT.md"))
	warning := strings.Index(report, "**These files are not of the session.**")
	require.Positive(t, warning)
	assert.Less(t, warning, strings.Index(report, "Transcript head"))
	assert.Contains(t, report[warning:], "\n\n- `notes.txt`\n- `out/server.key`, with a private key in plain\n")
}

// TestFileAgain: a step that is retried writes its file again, and the
// last record of it is the one that counts.
func TestFileAgain(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	for _, content := range []string{"first\n", "second\n"} {
		write(t, s, "out/trustyca_root.csr", content)
		require.NoError(t, s.AddFile("root", "out/trustyca_root.csr"))
	}
	rootStep(t, s)
	_, err := s.Close()
	require.NoError(t, err)
}

// TestFilePaths: a session takes files of two folders, and writes nowhere
// else.
func TestFilePaths(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	for _, name := range []string{
		"", "out", "out/", "../x", "out/../../x", "out/../plan/x", "plan/x", "xpki.log", "/out/x", "out//x",
	} {
		require.ErrorContains(t, s.WriteFile("root", name, nil), "is not a path in out or in", name)
		require.ErrorContains(t, s.AddFile("root", name), "is not a path in out or in", name)
	}
	require.ErrorContains(t, s.WriteFile("root", HandoverFile, nil), "is written by the session")
	require.ErrorContains(t, s.AddFile("root", HandoverFile), "is written by the session")
	require.NoError(t, s.WriteFile("root", "out/x.pem", nil))
	require.ErrorIs(t, s.WriteFile("root", "out/x.pem", nil), fs.ErrExist)
	require.ErrorIs(t, s.AddFile("root", "out/none.pem"), fs.ErrNotExist)

	// what leads to another place
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "f"), nil, 0o644))
	require.NoError(t, os.Symlink(filepath.Join(outside, "f"), s.Path("out/link")))
	require.ErrorContains(t, s.AddFile("root", "out/link"), "is not a file")
	require.NoError(t, os.Symlink(outside, s.Path("out/folder")))
	require.Error(t, s.WriteFile("root", "out/folder/x", nil))
	require.Error(t, s.AddFile("root", "out/folder/f"))
	list, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Len(t, list, 1)
}

// TestConcurrentRecords: records that come from several goroutines are in
// one chain.
func TestConcurrentRecords(t *testing.T) {
	t.Parallel()
	s := create(t, options(t, "root"))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			_, _ = fmt.Fprintf(s.Log(), "{\"msg\":\"%d\"}\n", i)
			assert.NoError(t, s.Record("", Decision{Prompt: fmt.Sprint(i)}))
		})
	}
	wg.Wait()
	records, _ := chain(t, s)
	assert.Len(t, records, 9)
}
