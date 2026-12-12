// Package evidence keeps the record of a ceremony session: a folder with
// the plan as it was, the results, a transcript of what happened, the log
// of the libraries and, at the end, a manifest with the digest of every
// file (Documentation/design/ceremony.md, section 7).
//
// Create makes the folder of a new session and returns a Session, which
// everything goes through. Session.Record adds a record to the transcript:
// what a record can say is the types that are an Entry (Participant,
// Check, Approval, StepStart, KeyCreated and so on). A record is on the
// disk when Record returns, so the caller shows an action as done only
// after that. Session.WriteFile and Session.AddFile take the files of the
// results, and record the digest of each.
//
// The transcript (transcript.jsonl) is JSON, one record on a line. Each
// record has the SHA-256 of the line before it, and the first one the
// plan digest (Digest), so a record that is changed, removed or moved is
// found. At the start and at the end of every step, and at the close, a
// record of the type log.anchor has the length and the SHA-256 of
// xpki.log as it is then, which binds the log to the transcript.
//
// Session.Close and Session.Abort end a session and seal it: they write
// the manifest (manifest.json) and the report for people (REPORT.md), and
// return the two values the witnesses keep, the transcript head and the
// digest of the manifest (Seal). After that the Session takes nothing
// more. A seal that failed is tried again with the same call.
//
// No file of a session has a PIN. The plan comes without (ceremony.Report).
// The log goes through a logcapture.Capture, which replaces the secrets
// the redactor knows, and so does every text of a record; a SHA-256 stays
// as it is, since a few digits of one are a PIN by chance. What a library
// writes to the standard streams passes neither: these two files are
// searched, and written anew, before they are sealed. A private key is
// refused, but for one the plan asks for in plain (Session.AddPlainKey),
// and then the report says so first.
//
// Resume opens again the folder of a session that was not sealed when the
// program stopped: the chain of its transcript is checked, a last record
// that was not written whole is taken out, the plan and the log are
// compared with the transcript, and a session.resume record says that the
// session goes on. The records are given to the caller first
// (ResumeOptions.Check), and nothing is written when a check fails. The
// program that resumes a session is the one that opened it
// (ErrOtherTool).
//
// Verify checks sealed sessions: the plan, the transcript, the log, every
// file, the manifest and the report against one another; the requests and
// the certificates of the results and their chains; that the transcript
// is consistent with them; and the links to the sessions a signing session
// took its files from, when they are given too. The manifest and the
// report are compared with what this program writes of the records. The
// caller can give the function that reads the key of a result back from
// its provider (VerifyOptions.PublicKey).
//
// The package reads no provider and signs nothing.
//
// The package does not import Bubble Tea.
package evidence
