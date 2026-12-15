package evidence

import (
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
)

// Glance is what the list of the sessions of a plan shows of one: what it
// is, how far it came, and whether it can go on.
type Glance struct {
	// Dir is the folder of the session.
	Dir string
	// Type, Name and PlanDigest are what its first record says: the type
	// of the session, the name of its plan and the plan digest.
	Type       SessionType
	Name       string
	PlanDigest string
	// Steps are the IDs of its steps, and Done those that finished.
	Steps []string
	Done  []string
	// Inputs are the sealed sessions a signing session took from.
	Inputs []Input
	// Opened is the time of its first record, and Last its last record.
	Opened time.Time
	Last   Record
	// Ended is how the session ended, from its last record; empty while it
	// can go on. Sealed says that it has its manifest.
	Ended  Outcome
	Sealed bool
	// Torn says that the last line of the transcript was not written
	// whole: a resume takes it out.
	Torn bool
	// Tool is the program that opened the session, the only one that
	// resumes it (Resume, ErrOtherTool).
	Tool Tool
}

// Look reads the transcript of the folder of a session, and checks its
// chain, without changing anything: what a list of sessions shows. It is
// not a verification (Verify): the files of the session are not compared
// with the transcript.
func Look(dir string) (*Glance, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.WithMessage(err, "open the folder of the session")
	}
	defer func() { _ = root.Close() }()
	data, err := readRegular(root, TranscriptFile)
	if err != nil {
		return nil, errors.WithMessage(err, "read the transcript")
	}
	read, err := readTranscript(data)
	if err != nil {
		return nil, err
	}
	first := read.entries[0].data.(opened)
	g := &Glance{
		Dir:        dir,
		Type:       first.Session,
		Name:       first.Name,
		PlanDigest: first.PlanDigest,
		Steps:      slices.Clone(first.Steps),
		Opened:     read.entries[0].time,
		Last:       read.records[len(read.records)-1],
		Torn:       read.size < int64(len(data)),
		Tool:       first.Tool,
	}
	if _, err := root.Lstat(ManifestFile); err == nil {
		g.Sealed = true
	}
	for _, e := range read.entries {
		switch d := e.data.(type) {
		case Input:
			g.Inputs = append(g.Inputs, d)
		case StepFinish:
			if !slices.Contains(g.Done, e.step) {
				g.Done = append(g.Done, e.step)
			}
		case closed:
			g.Ended = OutcomeClosed
		case aborted:
			g.Ended = OutcomeAborted
		}
	}
	return g, nil
}

// LookAll looks at every folder of a session in a folder (Look), in the
// order of their names. A folder that is no session is left out; one whose
// transcript cannot be read is given with its error.
func LookAll(folder string) ([]*Glance, map[string]error, error) {
	list, err := os.ReadDir(folder)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "read the folder of the sessions")
	}
	var out []*Glance
	broken := map[string]error{}
	for _, d := range list {
		if !d.IsDir() {
			continue
		}
		dir := filepath.Join(folder, d.Name())
		if _, err := os.Lstat(filepath.Join(dir, TranscriptFile)); err != nil {
			continue
		}
		g, err := Look(dir)
		if err != nil {
			broken[dir] = err
			continue
		}
		out = append(out, g)
	}
	return out, broken, nil
}
