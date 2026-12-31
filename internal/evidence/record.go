package evidence

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"time"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/logcapture"
)

// RecordType says what a record of the transcript is about.
type RecordType string

// The types of the records (ceremony.md, section 7, "Transcript").
const (
	TypeOpen         RecordType = "session.open"
	TypeResume       RecordType = "session.resume"
	TypeParticipant  RecordType = "participant"
	TypeCheck        RecordType = "check"
	TypeModule       RecordType = "module.confirm"
	TypeProvider     RecordType = "provider.open"
	TypeInput        RecordType = "input"
	TypeDecision     RecordType = "decision"
	TypeApproval     RecordType = "approval"
	TypeStepStart    RecordType = "step.start"
	TypeKeyCreated   RecordType = "key.created"
	TypeFileWritten  RecordType = "file.written"
	TypeStepFinish   RecordType = "step.finish"
	TypeStepFail     RecordType = "step.fail"
	TypeKeyDestroyed RecordType = "key.destroyed"
	TypeAnchor       RecordType = "log.anchor"
	TypeClose        RecordType = "session.close"
	TypeAbort        RecordType = "session.abort"
)

// Record is one line of the transcript.
type Record struct {
	// Seq counts the records from 0, without gaps.
	Seq int `json:"seq"`
	// Time is when the record was written: UTC, with milliseconds.
	Time string `json:"time"`
	// Type says what Data is.
	Type RecordType `json:"type"`
	// Step is the ID of the entry of the plan the record is about; empty
	// for the session as a whole.
	Step string `json:"step,omitempty"`
	// Data is the Entry of the record.
	Data json.RawMessage `json:"data"`
	// Prev is the SHA-256, in hex, of the line before this one without
	// its line feed. The first record has the plan digest.
	Prev string `json:"prev"`
}

// Entry is what a record says: one of the types of this package. The ones
// that are exported are given to Session.Record; the others the Session
// writes itself.
type Entry interface {
	recordType() RecordType
}

// Participant is somebody who is present, as the operator entered it.
type Participant struct {
	// Role is what the person does: "operator", "witness".
	Role string `json:"role"`
	Name string `json:"name"`
}

// CheckResult is what came out of a check.
type CheckResult string

// The results of a check.
const (
	CheckPassed CheckResult = "pass"
	CheckFailed CheckResult = "fail"
)

// Check is a check of the preflight or of a step.
type Check struct {
	Name    string      `json:"name"`
	Result  CheckResult `json:"result"`
	Details string      `json:"details,omitempty"`
}

// ModuleConfirmed says that the operator confirmed the file of a PKCS#11
// module.
type ModuleConfirmed struct {
	Path  string `json:"path"`
	Owner string `json:"owner"`
	// Mode is the mode of the file as ls shows it.
	Mode   string `json:"mode"`
	SHA256 string `json:"sha256"`
}

// ProviderOpened says that a provider was loaded.
type ProviderOpened struct {
	Manufacturer string  `json:"manufacturer"`
	Model        string  `json:"model,omitempty"`
	Type         string  `json:"type,omitempty"`
	Region       string  `json:"region,omitempty"`
	Tokens       []Token `json:"tokens,omitempty"`
}

// Token is a token of a provider.
type Token struct {
	Slot   uint   `json:"slot"`
	Label  string `json:"label,omitempty"`
	Serial string `json:"serial,omitempty"`
}

// Input is a sealed session whose results this session takes.
type Input struct {
	// Session is the name of the folder of the sealed session.
	Session string      `json:"session"`
	Type    SessionType `json:"type"`
	// ManifestSHA256 is the digest of its manifest, and Head the head of
	// its transcript.
	ManifestSHA256 string `json:"manifest_sha256"`
	Head           string `json:"transcript_head,omitempty"`
}

// Decision is the answer of the operator to a question. The content of a
// field with a secret is never one.
type Decision struct {
	// Prompt names the question.
	Prompt string `json:"prompt"`
	Answer string `json:"answer"`
}

// Key is a key of a provider. A field that is not known is empty.
type Key struct {
	// Provider is the manufacturer and the model; empty for a key that no
	// provider keeps.
	Provider string `json:"provider,omitempty"`
	KeyID    string `json:"key_id,omitempty"`
	Label    string `json:"label,omitempty"`
	// Type and Size are the algorithm: "ML-DSA" and 65.
	Type string `json:"type,omitempty"`
	Size int    `json:"size,omitempty"`
	// URI is the pkcs11: URI.
	URI string `json:"uri,omitempty"`
	// SPKISHA256 is the SHA-256 of the public key.
	SPKISHA256 string `json:"spki_sha256,omitempty"`
}

// same reports whether two keys are one, as far as it is known.
func (k Key) same(other Key) bool {
	if k.URI != "" && k.URI == other.URI {
		return true
	}
	if k.Provider != other.Provider {
		return false
	}
	if k.KeyID != "" && other.KeyID != "" {
		return k.KeyID == other.KeyID
	}
	return k.Label != "" && k.Label == other.Label
}

// Approval says that the operator typed the word that approves a
// signature (ops.Approve).
type Approval struct {
	// Operation is what was approved (ops.Signing.Operation).
	Operation string `json:"operation"`
	// Key is the key that signs. Of a key that is yet to be created it
	// has the provider and the label.
	Key Key `json:"key"`
	// Request is the digest of the request that was approved
	// (ops.Approval.Digest).
	Request string `json:"request_sha256"`
}

// The kinds of a step, as StepStart has them (ceremony.md, section 4). A
// key signs in every kind but a bundle. A request session runs roots and
// requests, a signing session signings, bundles and CRLs.
const (
	KindRoot    = "root"
	KindRequest = "request"
	KindSigning = "signing"
	KindBundle  = "bundle"
	KindCRL     = "crl"
)

// StepStart says that a step begins.
type StepStart struct {
	// Kind is the kind of the entry: KindRoot, KindRequest, KindSigning,
	// KindBundle or KindCRL.
	Kind string `json:"kind"`
	// Operation is what runs, and Request its parameters, which are
	// written as JSON. Neither has a secret.
	Operation string `json:"operation,omitempty"`
	Request   any    `json:"request,omitempty"`
	// Inputs are the files that are read.
	Inputs []FileInfo `json:"inputs,omitempty"`
}

// FileInfo is a file and its content.
type FileInfo struct {
	// Path of a file of the session is the one in its folder, with "/".
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// KeyCreated says that a key was created.
type KeyCreated struct {
	Key
}

// KeyDestroyed says that the operator destroyed a key.
type KeyDestroyed struct {
	Key
}

// StepFinish says that the checks of a step passed.
type StepFinish struct {
	// Subject is the one of the request or of the certificate, or the CA
	// of a CRL; a bundle has none.
	Subject string `json:"subject,omitempty"`
	// Key is the key the request or the certificate is for.
	Key Key `json:"key"`
	// CA says that the certificate is the one of a CA.
	CA bool `json:"ca,omitempty"`
	// Serial, NotBefore and NotAfter are of a certificate.
	Serial    string    `json:"serial,omitempty"`
	NotBefore time.Time `json:"not_before,omitzero"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	// SHA256 is the digest of the certificate, of the request or of the CRL
	// in DER: the fingerprint.
	SHA256 string `json:"sha256,omitempty"`
	// CRL describes a CRL; nil for every other step.
	CRL *CRLMade `json:"crl,omitempty"`
}

// CRLMade describes a CRL that was made.
type CRLMade struct {
	// Number is the number of the CRL, and Entries how many certificates
	// it revokes.
	Number  string `json:"number"`
	Entries int    `json:"entries"`
	// ThisUpdate is its date, and NextUpdate the date by which the next
	// one is there.
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update"`
}

// StepFail says that a step, or one of its checks, failed.
type StepFail struct {
	// Error is the error with its causes.
	Error string `json:"error"`
	// LeftOver are the keys the step created and no result has.
	LeftOver []Key `json:"left_over,omitempty"`
}

// opened is the first record of a session.
type opened struct {
	// Version is the version of the format of the evidence.
	Version    int         `json:"version"`
	Session    SessionType `json:"session"`
	Name       string      `json:"name"`
	Steps      []string    `json:"steps"`
	Tool       Tool        `json:"tool"`
	Host       Host        `json:"host"`
	PlanDigest string      `json:"plan_digest"`
}

// resumed says that the program goes on with a session after it stopped:
// it is opened as the first record says, and the program and the machine
// are the ones of now. Torn is the length of a record that was not written
// whole and was taken out.
type resumed struct {
	Version    int         `json:"version"`
	Session    SessionType `json:"session"`
	Name       string      `json:"name"`
	Steps      []string    `json:"steps"`
	Tool       Tool        `json:"tool"`
	Host       Host        `json:"host"`
	PlanDigest string      `json:"plan_digest"`
	Torn       int64       `json:"torn_bytes,omitempty"`
}

// fileWritten says that a file of the session is complete.
type fileWritten struct {
	FileInfo
	// PrivateKey says that the file has a private key in plain.
	PrivateKey bool `json:"private_key,omitempty"`
}

// anchor binds the log to the transcript: the first Length bytes of File
// have this digest.
type anchor struct {
	File   string `json:"file"`
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
}

// StepResult is how far a step of a session came.
type StepResult struct {
	Step   string    `json:"step"`
	Result StepState `json:"result"`
}

// StepState is how far a step came.
type StepState string

// The states of a step. One that was started and has no end is failed.
const (
	StepDone       StepState = "done"
	StepFailed     StepState = "failed"
	StepNotStarted StepState = "not started"
)

// closed is the last record of a session that did what it was to do.
type closed struct {
	Steps []StepResult `json:"steps"`
}

// aborted is the last record of a session that was given up.
type aborted struct {
	Reason string       `json:"reason"`
	Steps  []StepResult `json:"steps"`
}

func (opened) recordType() RecordType          { return TypeOpen }
func (resumed) recordType() RecordType         { return TypeResume }
func (Participant) recordType() RecordType     { return TypeParticipant }
func (Check) recordType() RecordType           { return TypeCheck }
func (ModuleConfirmed) recordType() RecordType { return TypeModule }
func (ProviderOpened) recordType() RecordType  { return TypeProvider }
func (Input) recordType() RecordType           { return TypeInput }
func (Decision) recordType() RecordType        { return TypeDecision }
func (Approval) recordType() RecordType        { return TypeApproval }
func (StepStart) recordType() RecordType       { return TypeStepStart }
func (KeyCreated) recordType() RecordType      { return TypeKeyCreated }
func (fileWritten) recordType() RecordType     { return TypeFileWritten }
func (StepFinish) recordType() RecordType      { return TypeStepFinish }
func (StepFail) recordType() RecordType        { return TypeStepFail }
func (KeyDestroyed) recordType() RecordType    { return TypeKeyDestroyed }
func (anchor) recordType() RecordType          { return TypeAnchor }
func (closed) recordType() RecordType          { return TypeClose }
func (aborted) recordType() RecordType         { return TypeAbort }

// redacted returns a copy of an entry without the secrets the redactor
// knows, at any depth. The entry of the caller is not changed.
func redacted(e Entry, redactor *logcapture.Redactor) (Entry, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, errors.Wrapf(err, "write a record %s", e.recordType())
	}
	// read back, it shares nothing with the entry of the caller
	out := reflect.New(reflect.TypeOf(e))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(out.Interface()); err != nil {
		return nil, errors.Wrapf(err, "write a record %s", e.recordType())
	}
	redactValue(out.Elem(), redactor)
	return out.Elem().Interface().(Entry), nil
}

// isValue reports an entry that is not a value. The records are told apart
// by their types, as StepFinish, and a pointer to one is none of them.
func isValue(e Entry) error {
	if e == nil || reflect.ValueOf(e).Kind() == reflect.Pointer {
		return errors.Errorf("a record is a value, not %T", e)
	}
	return nil
}

// number is a number of JSON whose value has no type of its own: it is a
// string to package reflect.
var number = reflect.TypeFor[json.Number]()

// redactValue replaces the secrets in every text of v, which can be set.
func redactValue(v reflect.Value, redactor *logcapture.Redactor) {
	switch v.Kind() {
	case reflect.String:
		if v.Type() != number {
			v.SetString(redactText(v.String(), redactor))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			// what is not exported, as in a time, is not from the caller
			if v.Type().Field(i).IsExported() {
				redactValue(v.Field(i), redactor)
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			redactValue(v.Index(i), redactor)
		}
	case reflect.Pointer:
		if !v.IsNil() {
			redactValue(v.Elem(), redactor)
		}
	case reflect.Interface:
		if !v.IsNil() {
			inner := reflect.New(v.Elem().Type()).Elem()
			inner.Set(v.Elem())
			redactValue(inner, redactor)
			v.Set(inner)
		}
	case reflect.Map:
		for _, key := range v.MapKeys() {
			name, value := reflect.New(key.Type()).Elem(), reflect.New(v.Type().Elem()).Elem()
			name.Set(key)
			value.Set(v.MapIndex(key))
			v.SetMapIndex(key, reflect.Value{})
			redactValue(name, redactor)
			redactValue(value, redactor)
			v.SetMapIndex(name, value)
		}
	}
}

// sha256Pattern is a SHA-256 in hex.
var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// redactText returns a text without the secrets in it. A digest stays
// whole: a PIN of a few digits can be in one by chance, and a digest with
// a part taken out proves nothing.
func redactText(s string, redactor *logcapture.Redactor) string {
	out := string(redactor.Redact([]byte(s)))
	if out != logcapture.Mark && sha256Pattern.MatchString(s) {
		return s
	}
	return out
}
