package evidence

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// text is a file for people: Markdown that is also read as it is.
type text struct {
	bytes.Buffer
}

// line adds a line.
func (t *text) line(format string, args ...any) {
	fmt.Fprintf(&t.Buffer, format+"\n", args...)
}

// item adds a line of a list with a name and a value. A value that is
// empty is left out.
func (t *text) item(name, value string) {
	if value != "" {
		t.line("- %s: %s", name, quote(value))
	}
}

// quote returns a value for a file for people. A value is from outside the
// program, the subject of a request for one: between backquotes nothing in
// it is a mark of Markdown, and a character that cannot be seen, such as
// the end of a line, which could begin a line that looks like one of the
// program, is written as an escape.
func quote(value string) string {
	var b strings.Builder
	b.WriteByte('`')
	for _, r := range value {
		switch {
		case r == '`' || r < 0x80 && !unicode.IsPrint(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	b.WriteByte('`')
	return b.String()
}

// when returns a time for a file for people.
func when(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// title is the type of a session in a heading.
func (t SessionType) title() string {
	if t == SessionSigning {
		return "Signing session"
	}
	return "Request session"
}

// report returns REPORT.md: the session for people, to print and sign.
func (s *Session) report(m *Manifest, seal Seal, strays []stray) []byte {
	t := &text{}
	t.line("# Key ceremony %s", quote(m.Name))
	t.line("")
	t.line("%s, %s.", m.Type.title(), m.Result)
	if m.Result == OutcomeAborted {
		t.line("")
		t.line("**The session was aborted.** Reason: %s", quote(m.Reason))
	}
	s.reportPlainKeys(t)
	reportStrays(t, strays)

	t.line("")
	t.line("| Value to keep | SHA-256 |")
	t.line("| --- | --- |")
	t.line("| Transcript head | %s |", quote(seal.TranscriptHead))
	t.line("| Manifest digest | %s |", quote(seal.ManifestDigest))
	t.line("")
	t.item("Opened", m.Opened)
	s.reportResumes(t)
	t.item("Closed", m.Closed)
	t.item("Plan digest", m.PlanDigest)
	t.line("- Transcript: %d records", m.Transcript.Records)
	t.item("Program", m.Tool.Version+", "+m.Tool.Go)
	t.item("SHA-256 of the program", m.Tool.SHA256)
	t.item("Machine", m.Host.Hostname+", "+m.Host.OS)
	t.item("User", m.Host.User)

	t.line("")
	t.line("## Participants")
	t.line("")
	for _, p := range m.Participants {
		t.item(quote(p.Role), p.Name)
	}
	if len(m.Participants) == 0 {
		t.line("None was entered.")
	}

	if len(m.Inputs) > 0 {
		t.line("")
		t.line("## Sessions this one continues")
		t.line("")
		for _, in := range m.Inputs {
			t.line("- %s", quote(in.Session))
			t.line("  - Manifest digest: %s", quote(in.ManifestSHA256))
		}
	}

	t.line("")
	t.line("## Steps")
	for _, st := range s.states() {
		s.reportStep(t, st)
	}

	s.reportKeys(t)
	s.reportChecks(t)

	t.line("")
	t.line("## Signatures")
	t.line("")
	t.line("The transcript head and the manifest digest above are the ones that")
	t.line("were shown when the session ended.")
	signers := m.Participants
	if len(signers) == 0 {
		signers = []Participant{{Role: "operator"}}
	}
	for _, p := range signers {
		t.line("")
		t.line("%s", strings.TrimSpace(quote(p.Role)+" "+nameOf(p)))
		t.line("")
		t.line("Date: ______________  Signature: ______________________________")
	}
	return t.Bytes()
}

// reportResumes lists when the program went on with the session after it
// stopped, with the program and the machine, and a record that was not
// written whole.
func (s *Session) reportResumes(t *text) {
	for _, r := range s.records {
		e, ok := r.data.(resumed)
		if !ok {
			continue
		}
		t.item("Resumed after the program stopped", when(r.time)+", by "+e.Tool.Version+" on "+e.Host.Hostname+" as "+e.Host.User)
		if e.Torn > 0 {
			t.line("  - A record of %d bytes was not written whole, and was taken out", e.Torn)
		}
	}
}

// nameOf returns the name of a participant for a file for people.
func nameOf(p Participant) string {
	if p.Name == "" {
		return ""
	}
	return quote(p.Name)
}

// reportStrays names the files that no record names. Only an aborted
// session has them: a session with one is not closed.
func reportStrays(t *text, strays []stray) {
	if len(strays) == 0 {
		return
	}
	t.line("")
	t.line("**These files are not of the session.** No record names them; they were in")
	t.line("the folder when it was sealed:")
	t.line("")
	for _, f := range strays {
		if f.privateKey {
			t.line("- %s, with a private key in plain", quote(f.path))
		} else {
			t.line("- %s", quote(f.path))
		}
	}
}

// reportPlainKeys says which files of the session have a private key.
func (s *Session) reportPlainKeys(t *text) {
	first := true
	for _, f := range s.written() {
		if !f.PrivateKey {
			continue
		}
		if first {
			t.line("")
			t.line("**This folder has private keys in plain.** Who can read it has these keys:")
			t.line("")
			first = false
		}
		t.line("- %s", quote(f.Path))
	}
}

// reportStep describes a step: what it made, and what was approved.
func (s *Session) reportStep(t *text, st StepResult) {
	t.line("")
	t.line("### %s: %s", quote(st.Step), st.Result)
	t.line("")
	if f, ok := s.finished(st.Step); ok {
		t.item("Subject", f.Subject)
		t.item("Serial number", f.Serial)
		if !f.NotAfter.IsZero() {
			t.line("- Valid: %s to %s", quote(when(f.NotBefore)), quote(when(f.NotAfter)))
		}
		if f.CRL != nil {
			t.item("CRL number", f.CRL.Number)
			t.line("- Certificates revoked: %d", f.CRL.Entries)
			t.line("- Date: %s, next update by %s", quote(when(f.CRL.ThisUpdate)), quote(when(f.CRL.NextUpdate)))
		}
		t.item("SHA-256", f.SHA256)
		t.item("Key", f.Key.URI)
		t.item("Key label", f.Key.Label)
		t.item("Provider", f.Key.Provider)
	}
	for _, r := range s.records {
		if r.step != st.Step {
			continue
		}
		switch e := r.data.(type) {
		case Approval:
			t.line("- Approved at %s: %s", quote(when(r.time)), quote(e.Operation))
			t.line("  - SHA-256 of the request: %s", quote(e.Request))
		case StepFail:
			t.line("- Failed at %s: %s", quote(when(r.time)), quote(e.Error))
		}
	}
	for _, r := range s.records {
		if f, ok := r.data.(fileWritten); ok && r.step == st.Step {
			t.line("- File %s", quote(f.Path))
			t.line("  - SHA-256: %s", quote(f.SHA256))
		}
	}
}

// reportKeys lists the keys that need attention: left over, destroyed.
func (s *Session) reportKeys(t *text) {
	list := func(heading string, keys []Key) {
		if len(keys) == 0 {
			return
		}
		t.line("")
		t.line("## %s", heading)
		t.line("")
		for _, key := range keys {
			t.line("- Key %s", quote(key.Label))
			t.line("  - Provider: %s", quote(key.Provider))
			t.line("  - ID: %s", quote(key.KeyID))
		}
	}
	list("Keys left over", s.leftOver())
	var destroyed []Key
	for _, r := range s.records {
		if e, ok := r.data.(KeyDestroyed); ok {
			destroyed = append(destroyed, e.Key)
		}
	}
	list("Keys destroyed", destroyed)
}

// reportChecks counts the checks, and lists the ones that failed.
func (s *Session) reportChecks(t *text) {
	t.line("")
	t.line("## Checks")
	t.line("")
	passed := 0
	for _, r := range s.records {
		e, ok := r.data.(Check)
		if !ok {
			continue
		}
		if e.Result == CheckPassed {
			passed++
			continue
		}
		where := ""
		if r.step != "" {
			where = " in " + quote(r.step)
		}
		t.line("- Failed%s: %s", where, quote(strings.TrimSpace(e.Name+" "+e.Details)))
	}
	t.line("- Passed: %d", passed)
}

// handOver writes HANDOVER.md of a signing session: what an administrator
// needs to give the CAs to the service that runs them. It is written once.
func (s *Session) handOver() error {
	if s.opts.Type != SessionSigning {
		return nil
	}
	written := s.written()
	if slices.ContainsFunc(written, func(f fileWritten) bool { return f.Path == HandoverFile }) {
		// by a call that failed later
		return nil
	}
	t := &text{}
	t.line("# Handover of %s", quote(s.opts.Name))
	t.line("")
	t.line("What the issuers of a service are configured with (authority.issuers of")
	t.line("trustyca: cert, key, ca_bundle, root_bundle). The labels of the issuers,")
	t.line("their addresses and their profiles are not decided by the ceremony.")
	t.line("")
	t.line("## CAs")
	for _, step := range s.opts.Steps {
		f, ok := s.finished(step)
		if !ok || !f.CA {
			continue
		}
		t.line("")
		t.line("### %s", quote(step))
		t.line("")
		t.item("Subject", f.Subject)
		for _, r := range s.records {
			if w, ok := r.data.(fileWritten); ok && r.step == step {
				t.item("File", w.Path)
			}
		}
		t.item("Key", f.Key.URI)
		t.item("Provider of the key", f.Key.Provider)
	}
	s.handOverCRLs(t)
	for _, list := range []struct{ heading, folder string }{
		{"Results", OutFolder},
		{"From other sessions", InFolder},
	} {
		t.line("")
		t.line("## %s", list.heading)
		t.line("")
		for _, w := range written {
			if _, ok := cutFolder(w.Path, list.folder); ok {
				t.line("- %s", quote(w.Path))
				t.line("  - SHA-256: %s", quote(w.SHA256))
			}
		}
	}
	return s.writeFile("", HandoverFile, t.Bytes())
}

// handOverCRLs lists the CRLs of the session, for the service that publishes
// them; nothing without one.
func (s *Session) handOverCRLs(t *text) {
	first := true
	for _, step := range s.opts.Steps {
		f, ok := s.finished(step)
		if !ok || f.CRL == nil {
			continue
		}
		if first {
			t.line("")
			t.line("## CRLs")
			t.line("")
			t.line("Each is the whole list of its CA. Import the CRLs of a CA in the order of")
			t.line("their numbers (trustyca ca crl import), and sign the next one before the")
			t.line("next update.")
			first = false
		}
		t.line("")
		t.line("### %s", quote(step))
		t.line("")
		t.item("CA", f.Subject)
		for _, r := range s.records {
			if w, ok := r.data.(fileWritten); ok && r.step == step {
				t.item("File", w.Path)
			}
		}
		t.item("Number", f.CRL.Number)
		t.line("- Certificates revoked: %d", f.CRL.Entries)
		t.item("Date", when(f.CRL.ThisUpdate))
		t.item("Next update by", when(f.CRL.NextUpdate))
	}
}
