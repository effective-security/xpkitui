package evidence

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testPKI is a root and a CA it signs, with their keys and requests.
type testPKI struct {
	rootKey, l1Key *ecdsa.PrivateKey
	root, l1       *x509.Certificate
	rootCSR, l1CSR []byte
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// newCert returns a certificate of a CA: subject is signed by the key of
// parent, or by its own key without one.
func newCert(t *testing.T, subject, issuer string, pub any, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: subject},
		Issuer:                pkix.Name{CommonName: issuer},
		NotBefore:             time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2027, 12, 7, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	parent := tmpl
	if issuer != subject {
		parent = &x509.Certificate{
			Subject:               pkix.Name{CommonName: issuer},
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	require.NoError(t, err)
	crt, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return crt
}

func newCSR(t *testing.T, subject string, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: subject},
	}, key)
	require.NoError(t, err)
	return der
}

func newPKI(t *testing.T) *testPKI {
	t.Helper()
	p := &testPKI{
		rootKey: newKey(t),
		l1Key:   newKey(t),
	}
	p.root = newCert(t, "Root", "Root", p.rootKey.Public(), p.rootKey)
	p.l1 = newCert(t, "L1", "Root", p.l1Key.Public(), p.rootKey)
	p.rootCSR = newCSR(t, "Root", p.rootKey)
	p.l1CSR = newCSR(t, "L1", p.l1Key)
	return p
}

func pemOf(typ string, ders ...[]byte) []byte {
	var out []byte
	for _, der := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})...)
	}
	return out
}

// keyOf is the record of a key of a token.
func keyOf(t *testing.T, label string, key *ecdsa.PrivateKey) Key {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	return Key{
		Provider:   "SoftHSM/ceremony",
		KeyID:      label + "-id",
		Label:      label,
		Type:       "ECDSA",
		Size:       256,
		URI:        "pkcs11:manufacturer=SoftHSM;model=ceremony;id=" + label + "-id;type=private",
		SPKISHA256: hexSum(der),
	}
}

// sealedPair returns a request session of a root and the request of a CA,
// and the signing session that signs it and writes a bundle.
func sealedPair(t *testing.T) (request, signing string, p *testPKI) {
	t.Helper()
	p = newPKI(t)
	rootKey, l1Key := keyOf(t, "root", p.rootKey), keyOf(t, "l1", p.l1Key)

	s := create(t, options(t, "root", "l1"))
	record(t, s, "", Participant{Role: "operator", Name: "Ana"})
	record(t, s, "root",
		Approval{Operation: "create a root certificate", Key: Key{Provider: rootKey.Provider, Label: rootKey.Label}, Request: requestDigest("create a root certificate", "root")},
		StepStart{Kind: KindRoot, Operation: "create a root certificate", Request: map[string]string{"step": "root"}},
		KeyCreated{Key: rootKey})
	_, err := s.Log().Write([]byte(`{"level":"I","msg":"root created"}` + "\n"))
	require.NoError(t, err)
	require.NoError(t, s.WriteFile("root", "out/t_root.pem", pemOf(pemCertificate, p.root.Raw)))
	require.NoError(t, s.WriteFile("root", "out/t_root.csr", pemOf(pemRequest, p.rootCSR)))
	require.NoError(t, s.WriteFile("root", "out/t_root.key", []byte(rootKey.URI)))
	record(t, s, "root", StepFinish{Subject: "CN=Root", Key: rootKey, CA: true, SHA256: hexSum(p.root.Raw)})
	record(t, s, "l1",
		Approval{Operation: "create a request", Key: Key{Provider: l1Key.Provider, Label: l1Key.Label}, Request: requestDigest("create a request", "l1")},
		StepStart{Kind: KindRequest, Operation: "create a request", Request: map[string]string{"step": "l1"}},
		KeyCreated{Key: l1Key})
	require.NoError(t, s.WriteFile("l1", "out/t_l1.csr", pemOf(pemRequest, p.l1CSR)))
	require.NoError(t, s.WriteFile("l1", "out/t_l1.key", []byte(l1Key.URI)))
	record(t, s, "l1", StepFinish{Subject: "CN=L1", Key: l1Key, SHA256: hexSum(p.l1CSR)})
	reqSeal, err := s.Close()
	require.NoError(t, err)

	opts := options(t, "l1", "cabundle")
	opts.Type = SessionSigning
	g := create(t, opts)
	record(t, g, "", Participant{Role: "operator", Name: "Ana"}, Input{
		Session:        filepath.Base(s.Dir()),
		Type:           SessionRequest,
		ManifestSHA256: reqSeal.ManifestDigest,
		Head:           reqSeal.TranscriptHead,
	})
	require.NoError(t, g.WriteFile("", "in/t_root.pem", pemOf(pemCertificate, p.root.Raw)))
	require.NoError(t, g.WriteFile("", "in/t_l1.csr", pemOf(pemRequest, p.l1CSR)))
	require.NoError(t, g.WriteFile("", "in/t_l1.key", []byte(l1Key.URI)))
	record(t, g, "l1",
		Approval{Operation: "sign a certificate", Key: rootKey, Request: requestDigest("sign a certificate", "l1")},
		StepStart{Kind: KindSigning, Operation: "sign a certificate", Request: map[string]string{"step": "l1"}})
	require.NoError(t, g.WriteFile("l1", "out/t_l1.pem", pemOf(pemCertificate, p.l1.Raw)))
	record(t, g, "l1", StepFinish{Subject: "CN=L1", Key: l1Key, CA: true, SHA256: hexSum(p.l1.Raw)})
	record(t, g, "cabundle", StepStart{Kind: KindBundle, Operation: "write a bundle"})
	require.NoError(t, g.WriteFile("cabundle", "out/t_cabundle.pem", pemOf(pemCertificate, p.l1.Raw, p.root.Raw)))
	record(t, g, "cabundle", StepFinish{})
	_, err = g.Close()
	require.NoError(t, err)
	return s.Dir(), g.Dir(), p
}

// copied copies the folders of sessions into a new folder, each with its
// name, and returns the copies.
func copied(t *testing.T, dirs ...string) []string {
	t.Helper()
	to := t.TempDir()
	out := make([]string, len(dirs))
	for i, dir := range dirs {
		out[i] = filepath.Join(to, filepath.Base(dir))
		require.NoError(t, os.CopyFS(out[i], os.DirFS(dir)))
	}
	return out
}

// checksOf returns the names of the checks that failed.
func checksOf(v *Verified) []string {
	var out []string
	for _, f := range v.Findings {
		if !slices.Contains(out, f.Check) {
			out = append(out, f.Check)
		}
	}
	return out
}

// problems returns the problems of the findings of a check.
func problems(v *Verified, check string) []string {
	var out []string
	for _, f := range v.Findings {
		if f.Check == check {
			out = append(out, f.Problem)
		}
	}
	return out
}

func verify(dirs ...string) []*Verified {
	return Verify(context.Background(), VerifyOptions{
		Dirs:           dirs,
		ApprovalDigest: standInDigest,
	})
}

// standInDigest stands for ops.Digest: the digest of the operation and of
// the request as the record has it.
func standInDigest(operation string, request json.RawMessage) (string, error) {
	if len(request) == 0 {
		return "", errors.New("no request")
	}
	return hexSum(append([]byte(operation+" "), request...)), nil
}

// requestDigest is the digest standInDigest makes of the request of a
// step of the fixture.
func requestDigest(operation, step string) string {
	digest, _ := standInDigest(operation, json.RawMessage(`{"step":"`+step+`"}`))
	return digest
}

// TestVerify: the sessions as they were sealed verify, with the values
// of their seals.
func TestVerify(t *testing.T) {
	t.Parallel()
	req, sign, _ := sealedPair(t)
	list := verify(req, sign)
	require.Len(t, list, 2)
	for _, v := range list {
		assert.True(t, v.OK(), "%s: %v", v.Dir, v.Findings)
		assert.Equal(t, []string{"the keys were not read back from their providers"}, v.Notes)
		var m Manifest
		require.NoError(t, json.Unmarshal(readFile(t, v.Dir, ManifestFile), &m))
		assert.Equal(t, m.Transcript.Head, v.Seal.TranscriptHead)
		assert.Equal(t, digestOf(readFile(t, v.Dir, ManifestFile)), v.Seal.ManifestDigest)
		assert.Equal(t, OutcomeClosed, v.Result)
		assert.Equal(t, "trustyca-prod", v.Name)
	}
	assert.Equal(t, SessionRequest, list[0].Type)
	assert.Equal(t, SessionSigning, list[1].Type)

	// a copy verifies as well
	dirs := copied(t, req, sign)
	for _, v := range verify(dirs...) {
		assert.True(t, v.OK(), "%s: %v", v.Dir, v.Findings)
	}

	// a manifest of the input that reads as the same, and is not the one
	// that was recorded
	name := filepath.Join(dirs[0], ManifestFile)
	data := readFile(t, dirs[0], ManifestFile)
	require.NoError(t, os.WriteFile(name, append(data, ' '), 0o600))
	list = verify(dirs...)
	assert.Equal(t, []string{"the manifest is not written as this program writes it"}, problems(list[0], VerifyManifest))
	assert.Equal(t, []string{
		"the manifest of the input " + filepath.Base(req) + " has the digest " + digestOf(append(data, ' ')) +
			", and " + digestOf(data) + " was recorded",
	}, problems(list[1], VerifyLinks))
}

// TestVerifyChangedByte changes one byte of each file of the two sessions
// in turn: the session of the file does not verify, and the signing
// session does not when the manifest of its input changed.
func TestVerifyChangedByte(t *testing.T) {
	t.Parallel()
	req, sign, _ := sealedPair(t)
	for i, dir := range []string{req, sign} {
		var names []string
		require.NoError(t, filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(dir, name)
				names = append(names, filepath.ToSlash(rel))
			}
			return err
		}))
		require.NotEmpty(t, names)
		for _, name := range names {
			t.Run(filepath.Base(dir)[:7]+"/"+name, func(t *testing.T) {
				t.Parallel()
				dirs := copied(t, req, sign)
				target := filepath.Join(dirs[i], filepath.FromSlash(name))
				data, err := os.ReadFile(target)
				require.NoError(t, err)
				if len(data) == 0 {
					data = []byte{0}
				}
				data[len(data)/2] ^= 0x01
				require.NoError(t, os.WriteFile(target, data, 0o600))

				list := verify(dirs...)
				want := VerifyFiles
				switch name {
				case ManifestFile:
					// the list of the files, or what the transcript has
					want = VerifyFiles
					if !slices.Contains(checksOf(list[i]), VerifyFiles) {
						want = VerifyManifest
					}
				case ReportFile:
					want = VerifyReport
				case TranscriptFile:
					want = VerifyTranscript
				}
				assert.Contains(t, checksOf(list[i]), want, "%v", list[i].Findings)
				if i == 0 {
					if name == ManifestFile {
						assert.Equal(t, []string{VerifyLinks}, checksOf(list[1]))
					} else {
						assert.True(t, list[1].OK(), "%v", list[1].Findings)
					}
				}
			})
		}
	}
}

// TestVerifyRecordsMoved removes, adds and moves a record without
// putting the chain right: the transcript does not verify.
func TestVerifyRecordsMoved(t *testing.T) {
	t.Parallel()
	req, sign, _ := sealedPair(t)
	for name, edit := range map[string]func([][]byte) [][]byte{
		"removed": func(l [][]byte) [][]byte { return slices.Delete(l, 3, 4) },
		"added":   func(l [][]byte) [][]byte { return slices.Insert(l, 3, l[3]) },
		"moved":   func(l [][]byte) [][]byte { l[3], l[4] = l[4], l[3]; return l },
		"last":    func(l [][]byte) [][]byte { return l[:len(l)-1] },
		"torn":    func(l [][]byte) [][]byte { return append(l, []byte(`{"seq":`)) },
		"type": func(l [][]byte) [][]byte {
			l[0] = bytes.Replace(l[0], []byte(`"session":"signing"`), []byte(`"session":"other"`), 1)
			return l
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dirs := copied(t, req, sign)
			file := filepath.Join(dirs[1], TranscriptFile)
			all := bytes.SplitAfter(readFile(t, dirs[1], TranscriptFile), []byte("\n"))
			all = all[:len(all)-1]
			require.NoError(t, os.WriteFile(file, bytes.Join(edit(all), nil), 0o600))
			v := verify(dirs...)[1]
			assert.Contains(t, checksOf(v), VerifyTranscript, "%v", v.Findings)
			if name == "type" {
				assert.Contains(t, problems(v, VerifyTranscript)[0], `"other" is not a type of a session`)
			}
			if name != "last" {
				assert.Empty(t, v.Seal.TranscriptHead, "a transcript that is not read has no head")
				return
			}
			assert.Contains(t, strings.Join(problems(v, VerifyTranscript), "; "), ", and the manifest ")
		})
	}
}

// edited is a session whose transcript was changed and sealed again, as
// whoever has the folder can do: the records are numbered and chained
// again, and the manifest and the report written anew. What is left to
// find is in the records.
func edited(t *testing.T, dir string, edit func(records []Record) []Record) {
	t.Helper()
	data := readFile(t, dir, TranscriptFile)
	var list []Record
	for line := range bytes.SplitSeq(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		var r Record
		require.NoError(t, json.Unmarshal(line, &r))
		list = append(list, r)
	}
	head := list[0].Prev
	var out bytes.Buffer
	for i, r := range edit(list) {
		r.Seq, r.Prev = i, head
		line, err := marshal(r, "")
		require.NoError(t, err)
		head = hexSum(line)
		out.Write(line)
		out.WriteByte('\n')
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, TranscriptFile), out.Bytes(), 0o600))

	v := openVerifier(dir)
	defer v.close()
	require.NotNil(t, v.s, "%v", v.out.Findings)
	m, err := v.s.manifest()
	require.NoError(t, err)
	content, err := marshal(m, "  ")
	require.NoError(t, err)
	content = append(content, '\n')
	strays, err := v.s.readStrays(m.Files)
	require.NoError(t, err)
	report := v.s.report(m, Seal{TranscriptHead: head, ManifestDigest: hexSum(content)}, strays)
	require.NoError(t, os.WriteFile(filepath.Join(dir, ReportFile), report, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ManifestFile), content, 0o600))
}

// at returns the index of the first record of a type and a step.
func at(t *testing.T, list []Record, typ RecordType, step string) int {
	t.Helper()
	i := slices.IndexFunc(list, func(r Record) bool { return r.Type == typ && r.Step == step })
	require.GreaterOrEqual(t, i, 0, "no %s of %s", typ, step)
	return i
}

// newRecord returns a record of an entry.
func newRecord(t *testing.T, step string, e Entry) Record {
	t.Helper()
	data, err := marshal(e, "")
	require.NoError(t, err)
	return Record{
		Time: "2026-12-07T15:03:00.000Z",
		Type: e.recordType(),
		Step: step,
		Data: data,
	}
}

// addFile writes a file into a session and returns the record of it.
func addFile(t *testing.T, dir, step, name string, data []byte) Record {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return newRecord(t, step, fileWritten{FileInfo: FileInfo{
		Path:   name,
		Size:   int64(len(data)),
		SHA256: hexSum(data),
	}})
}

// readHead returns the head of the transcript of a sealed session.
func readHead(t *testing.T, dir string) string {
	t.Helper()
	var m Manifest
	require.NoError(t, json.Unmarshal(readFile(t, dir, ManifestFile), &m))
	return m.Transcript.Head
}

// TestVerifyRecords changes the records of a session and seals it again:
// each change is found by the check of the records or of the results.
func TestVerifyRecords(t *testing.T) {
	t.Parallel()
	req, sign, p := sealedPair(t)
	other := newKey(t)

	type change struct {
		// session is 0 for the request session, 1 for the signing one
		session int
		edit    func(t *testing.T, dir string, list []Record) []Record
		// check is the check of the problems want, and also the other
		// checks that fail
		check string
		want  []string
		also  []string
	}
	for name, c := range map[string]change{
		"nothing": {
			edit: func(_ *testing.T, _ string, list []Record) []Record { return list },
		},
		"a root without its approval": {
			edit: func(t *testing.T, _ string, list []Record) []Record {
				return slices.Delete(list, at(t, list, TypeApproval, "root"), at(t, list, TypeApproval, "root")+1)
			},
			check: VerifyRecords,
			want:  []string{"the step root started without its approval"},
		},
		"a signature without an approval": {
			session: 1,
			edit: func(t *testing.T, _ string, list []Record) []Record {
				return slices.Delete(list, at(t, list, TypeApproval, "l1"), at(t, list, TypeApproval, "l1")+1)
			},
			check: VerifyRecords,
			want:  []string{"the step l1 started without its approval"},
		},
		"an approval of another step": {
			session: 1,
			edit: func(t *testing.T, _ string, list []Record) []Record {
				list[at(t, list, TypeApproval, "l1")].Step = "cabundle"
				return list
			},
			check: VerifyRecords,
			want:  []string{"the step l1 started without its approval"},
		},
		"a key created in a signing session": {
			session: 1,
			edit: func(t *testing.T, _ string, list []Record) []Record {
				return slices.Insert(list, at(t, list, TypeStepStart, "l1")+1,
					newRecord(t, "l1", KeyCreated{Key: keyOf(t, "new", other)}))
			},
			check: VerifyRecords,
			want:  []string{"a signing session created a key (SoftHSM/ceremony new new-id)"},
		},
		"a key that was not created": {
			edit: func(t *testing.T, _ string, list []Record) []Record {
				return slices.Delete(list, at(t, list, TypeKeyCreated, "l1"), at(t, list, TypeKeyCreated, "l1")+1)
			},
			check: VerifyRecords,
			want: []string{
				"the key of the step l1 was not created by it",
				"out/t_l1.csr is not signed by the key its step created",
			},
		},
		"a key created after its step": {
			edit: func(t *testing.T, _ string, list []Record) []Record {
				i := at(t, list, TypeKeyCreated, "root")
				key := list[i]
				list = slices.Delete(list, i, i+1)
				return slices.Insert(list, at(t, list, TypeStepFinish, "root")+1, key)
			},
			check: VerifyRecords,
			want:  []string{"a key was created outside of a step (SoftHSM/ceremony root root-id)"},
		},
		"a step that did not start": {
			edit: func(t *testing.T, _ string, list []Record) []Record {
				return slices.Delete(list, at(t, list, TypeStepStart, "l1"), at(t, list, TypeStepStart, "l1")+1)
			},
			check: VerifyRecords,
			want: []string{
				"a key was created outside of a step (SoftHSM/ceremony l1 l1-id)",
				"the step l1 ended without a start",
			},
		},
		"a kind of the other session": {
			session: 1,
			edit: func(t *testing.T, _ string, list []Record) []Record {
				i := at(t, list, TypeStepStart, "l1")
				list[i] = newRecord(t, "l1", StepStart{Kind: KindRoot, Operation: "sign a certificate", Request: map[string]string{"step": "l1"}})
				return list
			},
			check: VerifyRecords,
			want:  []string{"the step l1 is a root, which a signing session does not run"},
		},
		"a step the session does not run": {
			edit: func(t *testing.T, _ string, list []Record) []Record {
				list[at(t, list, TypeParticipant, "")].Step = "l9"
				return list
			},
			check: VerifyRecords,
			want:  []string{"record participant is of the step l9, which the session does not run"},
		},
		"a certificate that is not a root": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				return slices.Insert(list, at(t, list, TypeStepFinish, "l1"),
					addFile(t, dir, "l1", "out/t_l1.pem", pemOf(pemCertificate, p.l1.Raw)))
			},
			check: VerifyRecords,
			want:  []string{"out/t_l1.pem: a request session has no certificate but a root"},
		},
		"a root of another key": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				crt := newCert(t, "Root", "Root", other.Public(), other)
				i := at(t, list, TypeFileWritten, "root")
				list[i] = addFile(t, dir, "root", "out/t_root.pem", pemOf(pemCertificate, crt.Raw))
				return list
			},
			check: VerifyResults,
			want: []string{
				"the step root has no request, certificate or CRL with the digest " + hexSum(p.root.Raw) + " of its step.finish record",
				"out/t_root.pem: the certificate 1 is not the root of the step root",
			},
			also: []string{VerifyRecords},
		},
		"a file of another session in a request session": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				return slices.Insert(list, at(t, list, TypeApproval, "root"),
					addFile(t, dir, "", "in/t_root.pem", pemOf(pemCertificate, p.root.Raw)))
			},
			check: VerifyRecords,
			want:  []string{"in/t_root.pem: a request session takes no file of another"},
		},
		"a request whose signature is not one": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				csr := slices.Clone(p.l1CSR)
				csr[len(csr)-3] ^= 0x01
				return slices.Insert(list, at(t, list, TypeStepFinish, "l1"),
					addFile(t, dir, "l1", "out/t_l1.csr", pemOf(pemRequest, csr)))
			},
			check: VerifyResults,
		},
		"a file that no record names": {
			edit: func(t *testing.T, _ string, list []Record) []Record {
				i := slices.IndexFunc(list, func(r Record) bool {
					return r.Type == TypeFileWritten && strings.Contains(string(r.Data), "out/t_l1.key")
				})
				return slices.Delete(list, i, i+1)
			},
			check: VerifyFiles,
			want:  []string{"out/t_l1.key is a file no record names, in a session that was closed"},
		},
		"a file of the input that is not": {
			session: 1,
			edit: func(t *testing.T, dir string, list []Record) []Record {
				i := slices.IndexFunc(list, func(r Record) bool {
					return r.Type == TypeFileWritten && strings.Contains(string(r.Data), "in/t_l1.csr")
				})
				list[i] = addFile(t, dir, "", "in/t_l1.csr", pemOf(pemRequest, p.rootCSR))
				return list
			},
			check: VerifyLinks,
			want:  []string{"in/t_l1.csr is not out/t_l1.csr of an input"},
		},
		"an input with another head": {
			session: 1,
			edit: func(t *testing.T, _ string, list []Record) []Record {
				i := at(t, list, TypeInput, "")
				var in Input
				require.NoError(t, json.Unmarshal(list[i].Data, &in))
				in.Head = aDigest
				list[i] = newRecord(t, "", in)
				return list
			},
			check: VerifyLinks,
			want:  []string{"the transcript of the input " + filepath.Base(req) + " has the head " + readHead(t, req) + ", and " + aDigest + " was recorded"},
		},
		"an approval of another operation": {
			session: 1,
			edit: func(t *testing.T, _ string, list []Record) []Record {
				i := at(t, list, TypeApproval, "l1")
				list[i] = newRecord(t, "l1", Approval{Operation: "create a request", Request: requestDigest("create a request", "l1")})
				return list
			},
			check: VerifyRecords,
			want:  []string{`the approval of the step l1 is of the operation "create a request", and the step runs "sign a certificate"`},
		},
		"an approval of another request": {
			session: 1,
			edit: func(t *testing.T, _ string, list []Record) []Record {
				i := at(t, list, TypeApproval, "l1")
				list[i] = newRecord(t, "l1", Approval{Operation: "sign a certificate", Request: requestDigest("sign a certificate", "l2")})
				return list
			},
			check: VerifyRecords,
			want:  []string{"the approval of the step l1 is of another request than the one it runs"},
		},
		"a start without its request": {
			edit: func(t *testing.T, _ string, list []Record) []Record {
				list[at(t, list, TypeStepStart, "l1")] = newRecord(t, "l1", StepStart{Kind: KindRequest, Operation: "create a request"})
				return list
			},
			check: VerifyRecords,
			want:  []string{"the request of the step l1 cannot be read: no request"},
		},
		"an anchor of another file": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				data := readFile(t, dir, "stdout.log")
				i := at(t, list, TypeAnchor, "root")
				list[i] = newRecord(t, "root", anchor{File: "stdout.log", Length: int64(len(data)), SHA256: hexSum(data)})
				return list
			},
			check: VerifyLog,
			want:  []string{`an anchor is of "stdout.log", and not of xpki.log: a file of the session was changed`},
		},
		"a closed session with a step that did not finish": {
			edit: func(t *testing.T, _ string, list []Record) []Record {
				i := at(t, list, TypeStepFinish, "l1")
				return slices.Delete(list, i, i+1)
			},
			check: VerifyRecords,
			want: []string{
				"the session was closed with the step l1 failed",
				"the last record has other states of the steps than the records make",
			},
		},
		"a request more of a step": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				return slices.Insert(list, at(t, list, TypeStepFinish, "l1"),
					addFile(t, dir, "l1", "out/t_l1b.csr", pemOf(pemRequest, newCSR(t, "L1", other))))
			},
			check: VerifyResults,
			want:  []string{"out/t_l1b.csr: the request 1 is not the request of the step l1"},
			also:  []string{VerifyRecords},
		},
		"a request of another key in a root step": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				i := slices.IndexFunc(list, func(r Record) bool {
					return r.Type == TypeFileWritten && strings.Contains(string(r.Data), "out/t_root.csr")
				})
				list[i] = addFile(t, dir, "root", "out/t_root.csr", pemOf(pemRequest, p.l1CSR))
				return list
			},
			check: VerifyResults,
			want:  []string{"out/t_root.csr is not a request of the key of the root root"},
			also:  []string{VerifyRecords},
		},
		"a request in the place of a certificate": {
			session: 1,
			edit: func(t *testing.T, dir string, list []Record) []Record {
				i := slices.IndexFunc(list, func(r Record) bool {
					return r.Type == TypeFileWritten && strings.Contains(string(r.Data), "out/t_l1.pem")
				})
				list[i] = addFile(t, dir, "l1", "out/t_l1.pem", pemOf(pemRequest, p.l1CSR))
				list[at(t, list, TypeStepFinish, "l1")] = newRecord(t, "l1", StepFinish{Subject: "CN=L1", SHA256: hexSum(p.l1CSR)})
				return list
			},
			check: VerifyResults,
			want: []string{
				"out/t_cabundle.pem: the bundle cabundle has a block 1 that is not a certificate of the session or its plan",
				"out/t_l1.pem: the signing l1 writes no request",
			},
		},
		"a chain with a certificate that is not of the session": {
			session: 1,
			edit: func(t *testing.T, dir string, list []Record) []Record {
				// the issuer, made again: it signs, and is no certificate
				// of the session
				twin := newCert(t, "Root", "Root", p.rootKey.Public(), p.rootKey)
				i := slices.IndexFunc(list, func(r Record) bool {
					return r.Type == TypeFileWritten && strings.Contains(string(r.Data), "out/t_l1.pem")
				})
				list[i] = addFile(t, dir, "l1", "out/t_l1.pem", pemOf(pemCertificate, p.l1.Raw, twin.Raw))
				return list
			},
			check: VerifyResults,
			want:  []string{"out/t_l1.pem: the certificate 2 is not the issuer of the one before it, from the session or its plan"},
		},
		"a result no step wrote": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				return slices.Insert(list, at(t, list, TypeApproval, "root"),
					addFile(t, dir, "", "out/extra.csr", pemOf(pemRequest, p.l1CSR)))
			},
			check: VerifyResults,
			want:  []string{"out/extra.csr was written by no step"},
			also:  []string{VerifyRecords},
		},
		"text after a request": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				return slices.Insert(list, at(t, list, TypeStepFinish, "l1"),
					addFile(t, dir, "l1", "out/t_l1.csr", append(pemOf(pemRequest, p.l1CSR), "more\n"...)))
			},
			check: VerifyResults,
			want:  []string{"out/t_l1.csr has text after its last PEM block"},
		},
		"the comment of xpki before a certificate": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				var b bytes.Buffer
				require.NoError(t, certutil.EncodeToPEM(&b, true, p.root))
				i := slices.IndexFunc(list, func(r Record) bool {
					return r.Type == TypeFileWritten && strings.Contains(string(r.Data), "out/t_root.pem")
				})
				list[i] = addFile(t, dir, "root", "out/t_root.pem", b.Bytes())
				return list
			},
		},
		"another comment before a certificate": {
			edit: func(t *testing.T, dir string, list []Record) []Record {
				i := slices.IndexFunc(list, func(r Record) bool {
					return r.Type == TypeFileWritten && strings.Contains(string(r.Data), "out/t_root.pem")
				})
				list[i] = addFile(t, dir, "root", "out/t_root.pem", append([]byte("#   Subject: CN=Other\n"), pemOf(pemCertificate, p.root.Raw)...))
				return list
			},
			check: VerifyResults,
			want:  []string{"out/t_root.pem has text before its PEM block 1 that is not the comment of its certificate"},
		},
		"no last record": {
			edit:  func(_ *testing.T, _ string, list []Record) []Record { return list[:len(list)-1] },
			check: VerifyTranscript,
			want:  []string{"the transcript has no session.close or session.abort record: the session did not end"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dirs := copied(t, req, sign)
			dir := dirs[c.session]
			edited(t, dir, func(list []Record) []Record { return c.edit(t, dir, list) })
			v := verify(dirs...)[c.session]
			if c.check == "" {
				assert.True(t, v.OK(), "%v", v.Findings)
				return
			}
			assert.Equal(t, append([]string{c.check}, c.also...), checksOf(v), "%v", v.Findings)
			if c.want != nil {
				assert.Equal(t, c.want, problems(v, c.check))
			}
		})
	}
}

// TestVerifyNotSealed: what is not a sealed session of this program.
func TestVerifyNotSealed(t *testing.T) {
	t.Parallel()
	req, _, _ := sealedPair(t)
	for name, c := range map[string]struct {
		change func(t *testing.T, dir string)
		check  string
		want   string
	}{
		"no folder": {
			change: func(t *testing.T, dir string) { require.NoError(t, os.RemoveAll(dir)) },
			check:  VerifyFiles,
			want:   "the folder cannot be opened",
		},
		"no manifest": {
			change: func(t *testing.T, dir string) { require.NoError(t, os.Remove(filepath.Join(dir, ManifestFile))) },
			check:  VerifyManifest,
			want:   "the session has no manifest.json: it was not sealed",
		},
		"not a manifest": {
			change: func(t *testing.T, dir string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, ManifestFile), []byte(`{"version":1,"more":2}`), 0o600))
			},
			check: VerifyManifest,
			want:  "manifest.json is not a manifest",
		},
		"another version": {
			change: func(t *testing.T, dir string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, ManifestFile), []byte(`{"version":2}`), 0o600))
			},
			check: VerifyManifest,
			want:  "the manifest is of version 2, and this program reads version 1",
		},
		"a field of the manifest": {
			change: func(t *testing.T, dir string) {
				name := filepath.Join(dir, ManifestFile)
				data, err := os.ReadFile(name)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(name, bytes.ReplaceAll(data, []byte(`"Ana"`), []byte(`"Eve"`)), 0o600))
			},
			check: VerifyManifest,
			want:  "participants of the manifest is not what the transcript and the files have",
		},
		"a file twice in the manifest": {
			change: func(t *testing.T, dir string) {
				var m Manifest
				require.NoError(t, json.Unmarshal(readFile(t, dir, ManifestFile), &m))
				m.Files = append(m.Files, m.Files[0])
				content, err := marshal(m, "  ")
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(dir, ManifestFile), append(content, '\n'), 0o600))
			},
			check: VerifyManifest,
			want:  "files of the manifest is not what the transcript and the files have",
		},
		"a manifest written otherwise": {
			change: func(t *testing.T, dir string) {
				name := filepath.Join(dir, ManifestFile)
				data, err := os.ReadFile(name)
				require.NoError(t, err)
				var compact bytes.Buffer
				require.NoError(t, json.Compact(&compact, data))
				require.NoError(t, os.WriteFile(name, compact.Bytes(), 0o600))
			},
			check: VerifyManifest,
			want:  "the manifest is not written as this program writes it",
		},
		"no transcript": {
			change: func(t *testing.T, dir string) { require.NoError(t, os.Remove(filepath.Join(dir, TranscriptFile))) },
			check:  VerifyTranscript,
			want:   "transcript.jsonl cannot be read",
		},
		"no report": {
			change: func(t *testing.T, dir string) { require.NoError(t, os.Remove(filepath.Join(dir, ReportFile))) },
			check:  VerifyFiles,
			want:   "REPORT.md is not there",
		},
		"a link": {
			change: func(t *testing.T, dir string) {
				require.NoError(t, os.Symlink("t_root.pem", filepath.Join(dir, "out", "link.pem")))
			},
			check: VerifyFiles,
			want:  "out/link.pem is not a file",
		},
		"a file more": {
			change: func(t *testing.T, dir string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "out", "more.pem"), nil, 0o600))
			},
			check: VerifyFiles,
			want:  "out/more.pem is not in the manifest",
		},
		"a file less": {
			change: func(t *testing.T, dir string) { require.NoError(t, os.Remove(filepath.Join(dir, "stdout.log"))) },
			check:  VerifyFiles,
			want:   "stdout.log of the manifest is not there",
		},
		"the log after its anchor": {
			change: func(t *testing.T, dir string) {
				require.NoError(t, os.Truncate(filepath.Join(dir, "xpki.log"), 0))
			},
			check: VerifyLog,
			want:  "xpki.log is not what its anchor of",
		},
		"a file of the plan": {
			change: func(t *testing.T, dir string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "plan", "ceremony.yaml"), []byte("version: 2\n"), 0o600))
			},
			check: VerifyPlan,
			want:  "the files of plan/ have the digest",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := copied(t, req)[0]
			c.change(t, dir)
			v := verify(dir)[0]
			require.False(t, v.OK())
			found := problems(v, c.check)
			require.NotEmpty(t, found, "%v", v.Findings)
			assert.Contains(t, found[0], c.want)
		})
	}
}

// TestChainUp follows chains: to a root, to a CA that is trusted as it
// is, and in a circle.
func TestChainUp(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	end, err := chainUp(p.l1, []*x509.Certificate{p.root}, nil)
	require.NoError(t, err)
	assert.True(t, end.Equal(p.root))

	end, err = chainUp(p.l1, nil, []*x509.Certificate{p.l1})
	require.NoError(t, err)
	assert.True(t, end.Equal(p.l1), "a CA of the plan ends the chain")

	_, err = chainUp(p.l1, nil, nil)
	require.ErrorContains(t, err, `no certificate of the session or of its plan signs "CN=L1"`)

	// two CAs that sign each other
	a, b := newKey(t), newKey(t)
	ab := newCert(t, "A", "B", a.Public(), b)
	ba := newCert(t, "B", "A", b.Public(), a)
	_, err = chainUp(ab, []*x509.Certificate{ab, ba}, nil)
	require.ErrorContains(t, err, "the chain is longer than 16 certificates")
}

// TestPEMBlocks: the text of a file of the results.
func TestPEMBlocks(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	good := pemOf(pemCertificate, p.root.Raw)
	for name, c := range map[string]struct {
		data    []byte
		blocks  int
		problem string
	}{
		"one":          {data: good, blocks: 1},
		"two":          {data: append(slices.Clone(good), good...), blocks: 2},
		"blank lines":  {data: append(append([]byte("\n\n"), good...), "\n\n"...), blocks: 1},
		"text after":   {data: append(slices.Clone(good), "x"...), blocks: 1, problem: "has text after its last PEM block"},
		"broken first": {data: append([]byte("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"), good...), problem: "has a PEM block that cannot be read"},
		"no end":       {data: []byte("-----BEGIN CERTIFICATE-----\nAAAA\n"), problem: "has a PEM block that cannot be read"},
		"nothing":      {data: []byte("pkcs11:id=1"), problem: "has text after its last PEM block"},
	} {
		blocks, prefixes, problem := pemBlocks(c.data)
		assert.Len(t, blocks, c.blocks, name)
		assert.Len(t, prefixes, c.blocks, name)
		assert.Equal(t, c.problem, problem, name)
	}

	// a block with headers, and one of another type, in a result
	v := &verifier{out: &Verified{}}
	headers := pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: p.root.Raw})
	v.readFile("out/a.pem", append(headers, pemOf("PRIVATE KEY", []byte{1})...), false)
	assert.Equal(t, []string{
		"out/a.pem has a PEM block with headers",
		`out/a.pem has a PEM block of the type "PRIVATE KEY"`,
	}, problems(v.out, VerifyResults))
	// a key or a key reference is not a result
	v = &verifier{out: &Verified{}}
	v.readFile("out/a.key", pemOf("PRIVATE KEY", []byte{1}), false)
	v.readFile("out/b.key", []byte("pkcs11:id=1"), false)
	assert.Empty(t, v.out.Findings)
	assert.Empty(t, v.results)
}
