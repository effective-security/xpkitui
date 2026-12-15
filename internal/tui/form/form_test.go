package form

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// host is the model around a form in a test: it keeps what the form
// reports.
type host struct {
	form Model
	sent []tea.Msg
}

func (h host) Init() tea.Cmd {
	return h.form.Init()
}

func (h host) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg.(type) {
	case SubmittedMsg, CancelledMsg:
		h.sent = append(append([]tea.Msg(nil), h.sent...), msg)
		return h, nil
	}
	var cmd tea.Cmd
	h.form, cmd = h.form.Update(msg)
	return h, cmd
}

func (h host) View() tea.View {
	return tea.NewView(h.form.View())
}

// The size of the body of the smallest terminal.
const (
	bodyWidth  = 78
	bodyHeight = 19
)

// start returns a form that was started.
func start(t *testing.T, spec Spec) tea.Model {
	t.Helper()
	var m tea.Model = host{form: New(kit.NewTheme(false), spec, bodyWidth, bodyHeight)}
	return tuitest.Drive(t, m, tuitest.Run(m.Init())...)
}

// press types keys one after the other, each when the commands of the one
// before have returned: huh moves between fields with commands.
func press(t *testing.T, m tea.Model, names ...string) tea.Model {
	t.Helper()
	for _, name := range names {
		m = tuitest.Drive(t, m, tuitest.Key(name))
	}
	return m
}

// write types a text.
func write(t *testing.T, m tea.Model, text string) tea.Model {
	t.Helper()
	for _, msg := range tuitest.Text(text) {
		m = tuitest.Drive(t, m, msg)
	}
	return m
}

func text(m tea.Model) string {
	return tuitest.Plain(m.View().Content)
}

func form(m tea.Model) Model {
	return m.(host).form
}

func helps(m tea.Model) string {
	var out []string
	for _, b := range form(m).Keys() {
		out = append(out, b.Help().Key+" "+b.Help().Desc)
	}
	return strings.Join(out, ", ")
}

// sizes are the key sizes of an algorithm.
var sizes = map[string][]Option{
	"RSA":    {{Value: "2048"}, {Value: "3072"}, {Value: "4096"}},
	"ECDSA":  {{Value: "256"}, {Value: "384"}, {Value: "521"}},
	"ML-DSA": {{Value: "44"}, {Value: "65"}, {Value: "87"}},
}

func required(name string) func(string) error {
	return func(value string) error {
		if strings.TrimSpace(value) == "" {
			return errors.Newf("%s is required", name)
		}
		return nil
	}
}

// keySpec is a form with every kind of field on two pages.
func keySpec(dir string, redacted *[]string) Spec {
	return Spec{
		ID:     "key",
		Title:  "Generate a key",
		Action: "generate the key",
		Pages: []Page{
			{
				Title: "The key",
				Fields: []Field{
					{Key: "label", Title: "Label", Hint: "The name of the key on the token", Validate: required("A label")},
					{
						Key:   "algo",
						Title: "Algorithm",
						Kind:  Choice,
						Options: func(Values) []Option {
							return []Option{{Value: "RSA"}, {Value: "ECDSA"}, {Value: "ML-DSA", Label: "ML-DSA (FIPS 204)"}}
						},
					},
					{
						Key:     "size",
						Title:   "Size",
						Kind:    Choice,
						Options: func(v Values) []Option { return sizes[v["algo"]] },
					},
				},
			},
			{
				Title: "The token",
				Fields: []Field{
					{Key: "pin", Title: "PIN", Kind: Secret, Validate: required("A PIN")},
					{
						Key:      "config",
						Title:    "Token configuration",
						Kind:     File,
						Validate: required("A configuration"),
						Browse: func(Values) kit.BrowserOptions {
							return kit.BrowserOptions{Dir: dir, Title: "Pick a token configuration"}
						},
					},
					{
						Key:    "out",
						Title:  "Output folder",
						Kind:   Folder,
						Browse: func(Values) kit.BrowserOptions { return kit.BrowserOptions{Dir: dir} },
					},
				},
			},
		},
		Validate: func(v Values) error {
			if v["label"] == "taken" {
				return errors.New("a key with the label taken exists")
			}
			return nil
		},
		Writes: func(v Values) []string {
			if v["out"] == "" {
				return nil
			}
			return []string{filepath.Join(v["out"], v["label"]+".pem"), filepath.Join(v["out"], v["label"]+".key")}
		},
		Redact: func(secret string) { *redacted = append(*redacted, secret) },
	}
}

// folder makes a folder with a token configuration, an output folder and
// a file that a form would write.
func folder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "token.yaml"), []byte("manufacturer: SoftHSM\n"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "out"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "out", "root.key"), nil, 0o600))
	return dir
}

const pin = "4711-secret"

// fill types the form of keySpec up to its review page.
func fill(t *testing.T, m tea.Model, label string) tea.Model {
	t.Helper()
	m = write(t, m, label)
	m = press(t, m, "enter", "down", "down", "enter", "down", "enter")
	m = write(t, m, pin)
	m = press(t, m, "enter")
	// the browser lists the folder; token.yaml is its second entry
	m = press(t, m, "enter", "down", "enter", "tab")
	// the output folder: into out, and pick it
	m = press(t, m, "enter", "enter", "s", "tab")
	return m
}

func TestForm(t *testing.T) {
	t.Parallel()
	dir := folder(t)
	var redacted []string
	m := start(t, keySpec(dir, &redacted))
	plain := func(m tea.Model) string { return strings.ReplaceAll(text(m), dir, "/work") }

	tuitest.Golden(t, "page1", plain(m))
	assert.True(t, form(m).Typing(), "a line is typed")
	assert.Equal(t, "enter next, esc leave", helps(m))

	// a field is not left with a value that is wrong
	m = press(t, m, "enter")
	assert.Contains(t, text(m), "A label is required")
	assert.Contains(t, text(m), "page 1 of 2")

	m = write(t, m, "root")
	m = press(t, m, "enter")
	assert.False(t, form(m).Typing(), "a list takes no text")
	assert.Equal(t, "up/down choose, enter next, esc leave, shift+tab back", helps(m))

	// the options of the size follow the algorithm
	assert.Contains(t, text(m), "2048")
	m = press(t, m, "down", "down")
	assert.Contains(t, text(m), "> ML-DSA (FIPS 204)")
	assert.NotContains(t, text(m), "2048")
	assert.Contains(t, text(m), "44")
	m = press(t, m, "enter", "down")
	assert.Contains(t, text(m), "> 65")
	tuitest.Golden(t, "page1_filled", plain(m))

	// the second page: a PIN is typed and not drawn
	m = press(t, m, "enter")
	assert.Contains(t, text(m), "The token (page 2 of 2)")
	m = write(t, m, pin)
	assert.NotContains(t, m.View().Content, pin)
	assert.NotContains(t, m.View().Content, "4711")
	assert.Contains(t, text(m), strings.Repeat("*", len(pin)))

	// a file is picked in the browser
	m = press(t, m, "enter")
	assert.Equal(t, "enter browse, tab next, backspace clear, esc leave, shift+tab back", helps(m))
	m = press(t, m, "tab")
	assert.Contains(t, text(m), "A configuration is required", "a file that is needed is not skipped")
	m = press(t, m, "enter")
	assert.Contains(t, text(m), "Pick a token configuration")
	assert.Contains(t, helps(m), "enter open or pick")
	m = press(t, m, "down", "enter")
	assert.Contains(t, plain(m), "> /work/token.yaml")
	assert.NotContains(t, text(m), "A configuration is required")

	// a folder too; its browser has the title of the field
	m = press(t, m, "tab", "enter")
	assert.Contains(t, text(m), "Output folder")
	assert.Contains(t, helps(m), "s pick folder")
	m = press(t, m, "enter")
	assert.Contains(t, text(m), "Files (1)  preview only")
	assert.Contains(t, text(m), "root.key")
	m = press(t, m, "enter", "s")
	assert.Contains(t, plain(m), "> /work/out")
	tuitest.Golden(t, "page2_filled", plain(m))
	assert.NotContains(t, plain(m), pin)

	// the review page: every value, what is read and what is written
	m = press(t, m, "tab")
	tuitest.Golden(t, "review", plain(m))
	assert.NotContains(t, m.View().Content, pin)
	assert.Equal(t, "enter generate the key, esc back to the form", helps(m))
	assert.Empty(t, m.(host).sent, "nothing is reported before the review is confirmed")
	assert.Empty(t, redacted)

	m = press(t, m, "enter")
	require.Len(t, m.(host).sent, 1)
	assert.Equal(t, SubmittedMsg{
		ID: "key",
		Values: Values{
			"label":  "root",
			"algo":   "ML-DSA",
			"size":   "65",
			"pin":    pin,
			"config": filepath.Join(dir, "token.yaml"),
			"out":    filepath.Join(dir, "out"),
		},
	}, m.(host).sent[0])
	assert.Equal(t, []string{pin}, redacted, "the log is told the secret before the values leave the form")
	assert.Contains(t, text(m), "Confirmed.")
	assert.Empty(t, helps(m))

	// a second enter does not report again
	m = press(t, m, "enter", "esc")
	assert.Len(t, m.(host).sent, 1)
}

func TestBackFromReview(t *testing.T) {
	t.Parallel()
	dir := folder(t)
	var redacted []string
	m := fill(t, start(t, keySpec(dir, &redacted)), "taken")

	// the values are wrong together: the review says so and cannot be
	// confirmed
	assert.Contains(t, text(m), "a key with the label taken exists")
	assert.Equal(t, "esc back to the form", helps(m))
	m = press(t, m, "enter")
	assert.Empty(t, m.(host).sent)

	// back in the form the values are there
	m = press(t, m, "esc")
	assert.Contains(t, text(m), "The key (page 1 of 2)")
	assert.Contains(t, text(m), "> taken")
	assert.Contains(t, text(m), "> ML-DSA (FIPS 204)")
	m = press(t, m, "backspace", "backspace", "backspace", "backspace", "backspace")
	m = write(t, m, "root")
	m = press(t, m, "enter", "enter", "enter")
	assert.Contains(t, text(m), strings.Repeat("*", len(pin)), "the PIN is still there, and still not drawn")
	m = press(t, m, "enter", "tab", "tab")
	assert.Contains(t, text(m), "Generate a key: review")
	assert.Contains(t, text(m), "Press enter to generate the key, or esc to go back to the form.")

	// shift+tab goes back too
	m = press(t, m, "shift+tab")
	assert.Contains(t, text(m), "The key (page 1 of 2)")
	assert.Empty(t, redacted)
}

func TestLeave(t *testing.T) {
	t.Parallel()
	var redacted []string
	m := start(t, keySpec(t.TempDir(), &redacted))
	m = write(t, m, "root")
	m = press(t, m, "esc")
	assert.Equal(t, []tea.Msg{CancelledMsg{ID: "key"}}, m.(host).sent)
}

func TestMissingFile(t *testing.T) {
	t.Parallel()
	dir := folder(t)
	var redacted []string
	m := fill(t, start(t, keySpec(dir, &redacted)), "root")
	assert.Contains(t, text(m), "exists already", "a file that would be written is there")

	// the file is gone between the pick and the review
	m = press(t, m, "esc")
	require.NoError(t, os.Remove(filepath.Join(dir, "token.yaml")))
	m = press(t, m, "enter", "enter", "enter", "enter", "tab", "tab")
	assert.Contains(t, text(m), "is missing")
	assert.Contains(t, text(m), "A file or folder is missing.")
	assert.Equal(t, "esc back to the form", helps(m))
	m = press(t, m, "enter")
	assert.Empty(t, m.(host).sent)
}

func TestClipboardKeyAndUnsafeText(t *testing.T) {
	t.Parallel()
	var redacted []string
	m := start(t, keySpec(t.TempDir(), &redacted))

	// the key that reads the clipboard of the system reaches no field
	next, cmd := m.Update(tuitest.Key("ctrl+v"))
	assert.Nil(t, cmd)
	m = next

	// what cannot be drawn is not taken: typed, or pasted by the terminal
	m = tuitest.Drive(t, m, tea.KeyPressMsg{Code: 0x202e, Text: "\U0000202e"})
	m = tuitest.Drive(t, m, tea.PasteMsg{Content: "ro\x1b[2Jot\n\U0000202e"})
	assert.Contains(t, text(m), "> ro[2Jot")
	assert.NotContains(t, m.View().Content, "\x1b[2J")
	assert.NotContains(t, m.View().Content, "\U0000202e")
}

func TestHostileValues(t *testing.T) {
	t.Parallel()
	hostile := "evil\x1b[2J\U0000202e"
	spec := Spec{
		ID:    "hostile",
		Title: "Hostile",
		Pages: []Page{{
			Title: "One",
			Fields: []Field{
				{Key: "name", Title: "Name", Value: hostile},
				{
					Key:     "profile",
					Title:   "Profile",
					Kind:    Choice,
					Options: func(Values) []Option { return []Option{{Value: hostile}, {Value: "b", Label: hostile}} },
					Validate: func(value string) error {
						return errors.Newf("profile %s is not allowed", value)
					},
				},
				{Key: "file", Title: "File", Kind: File, Value: "/tmp/" + hostile},
			},
		}},
		Validate: func(Values) error { return errors.New("bad: " + hostile) },
	}
	m := start(t, spec)
	clean := func(m tea.Model) {
		t.Helper()
		assert.NotContains(t, m.View().Content, "\x1b[2J")
		assert.NotContains(t, m.View().Content, "\U0000202e")
	}
	clean(m)
	assert.Contains(t, text(m), "> evil[2J", "a value from a file is taken as if it was typed")

	// the reason of a validation quotes the value
	m = press(t, m, "enter", "enter")
	clean(m)
	assert.Contains(t, text(m), `profile evil\x1b[2J\u202e is not allowed`)
}

func TestOneField(t *testing.T) {
	t.Parallel()
	spec := Spec{
		ID:    "pin",
		Title: "Login",
		Pages: []Page{{Title: "Token", Fields: []Field{{Key: "pin", Title: "PIN", Kind: Secret}}}},
	}
	m := start(t, spec)
	assert.NotContains(t, text(m), "page 1", "one page has no number")
	assert.Equal(t, "enter review, esc leave", helps(m))

	// an empty secret is said to be empty, and nothing is redacted
	m = press(t, m, "enter")
	assert.Contains(t, text(m), "(empty)")
	assert.Contains(t, text(m), "Press enter to confirm")
	assert.Equal(t, "enter confirm, esc back to the form", helps(m))
	m = press(t, m, "enter")
	assert.Equal(t, []tea.Msg{SubmittedMsg{ID: "pin", Values: Values{"pin": ""}}}, m.(host).sent)
}

// TestReasonOnAFullPage: the reason a field cannot be left is drawn in the
// body when the page fills it. huh draws it below its fields, where the
// frame cut it, and tab and enter did nothing that could be seen.
func TestReasonOnAFullPage(t *testing.T) {
	t.Parallel()
	var fields []Field
	for i := range 6 {
		fields = append(fields, Field{
			Key:      fmt.Sprintf("f%d", i),
			Title:    fmt.Sprintf("Field %d", i),
			Hint:     "A hint that takes a line of the page.",
			Validate: required(fmt.Sprintf("Field %d", i)),
		})
	}
	spec := Spec{ID: "full", Title: "A full page", Pages: []Page{{Title: "Fields", Fields: fields}}}
	m := start(t, spec)
	lines := strings.Split(strings.TrimSuffix(text(m), "\n"), "\n")
	require.Len(t, lines, bodyHeight, "the page fills the body")
	assert.Empty(t, strings.TrimSpace(lines[headLines-1]), "no reason before a key")

	for _, name := range []string{"tab", "enter"} {
		m = press(t, m, name)
		lines = strings.Split(strings.TrimSuffix(text(m), "\n"), "\n")
		assert.LessOrEqual(t, len(lines), bodyHeight, name)
		assert.Equal(t, "Field 0 is required", strings.TrimSpace(lines[headLines-1]), name)
	}

	// the reason goes with a value that is right, and the next field has
	// none until it is left
	m = write(t, m, "x")
	m = press(t, m, "tab")
	lines = strings.Split(strings.TrimSuffix(text(m), "\n"), "\n")
	assert.Empty(t, strings.TrimSpace(lines[headLines-1]))
	m = press(t, m, "tab")
	lines = strings.Split(strings.TrimSuffix(text(m), "\n"), "\n")
	assert.Equal(t, "Field 1 is required", strings.TrimSpace(lines[headLines-1]))

	// a long reason is cut to the width
	long := Spec{ID: "long", Title: "Long", Pages: []Page{{Title: "Fields", Fields: []Field{{
		Key:      "a",
		Title:    "A",
		Validate: required(strings.Repeat("A very long name ", 10)),
	}}}}}
	m = press(t, start(t, long), "enter")
	lines = strings.Split(strings.TrimSuffix(text(m), "\n"), "\n")
	assert.LessOrEqual(t, len([]rune(lines[headLines-1])), bodyWidth)
	assert.True(t, strings.HasSuffix(lines[headLines-1], problemCut), lines[headLines-1])
	for _, r := range lines[headLines-1] {
		assert.Less(t, r, rune(0x80), "the reason is ASCII, as --ascii draws")
	}
}

func TestResize(t *testing.T) {
	t.Parallel()
	var redacted []string
	m := start(t, keySpec(t.TempDir(), &redacted))
	m = tuitest.Drive(t, m, tea.WindowSizeMsg{Width: 118, Height: 35})
	assert.Equal(t, 118, form(m).width)
	for line := range strings.SplitSeq(text(m), "\n") {
		assert.LessOrEqual(t, len([]rune(line)), 118, line)
	}

	// a smaller screen is drawn at once, not with the next key
	wide := text(m)
	m = tuitest.Drive(t, m, tea.WindowSizeMsg{Width: 60, Height: 19})
	assert.NotEqual(t, wide, text(m))
	lines := strings.Split(strings.TrimSuffix(text(m), "\n"), "\n")
	assert.LessOrEqual(t, len(lines), 19)
	for _, line := range lines {
		assert.LessOrEqual(t, len([]rune(line)), 60, line)
	}
}

func TestLongList(t *testing.T) {
	t.Parallel()
	var profiles []Option
	for _, name := range []string{"client", "peer", "server", "ROOT", "L1_CA", "L2_CA", "ocsp", "timestamp"} {
		profiles = append(profiles, Option{Value: name})
	}
	spec := Spec{
		ID:    "sign",
		Title: "Sign a request",
		Pages: []Page{{
			Title: "Profile",
			Fields: []Field{{
				Key:     "profile",
				Title:   "Profile",
				Kind:    Choice,
				Rows:    5,
				Options: func(Values) []Option { return profiles },
			}},
		}},
	}
	m := start(t, spec)
	assert.Contains(t, text(m), "> client")
	assert.Contains(t, text(m), "L1_CA")
	assert.NotContains(t, text(m), "L2_CA", "five options at once")

	// the list scrolls, and end is its last option
	m = press(t, m, "down", "down", "down", "down", "down")
	assert.Contains(t, text(m), "> L2_CA")
	m = press(t, m, "end")
	assert.Contains(t, text(m), "> timestamp")
	m = press(t, m, "home")
	assert.Contains(t, text(m), "> client")

	// a letter is no key of a list
	m = press(t, m, "j", "G", "/")
	assert.Contains(t, text(m), "> client")

	// every line of the review page fits the body
	m = press(t, m, "enter")
	for line := range strings.SplitSeq(text(m), "\n") {
		assert.LessOrEqual(t, len([]rune(line)), bodyWidth, line)
	}
}

// A review page that is longer than the body scrolls its values, and the
// lines that say what enter does stay on the screen.
func TestLongReview(t *testing.T) {
	t.Parallel()
	var fields []Field
	for i := range 30 {
		fields = append(fields, Field{Key: fmt.Sprintf("f%d", i), Title: fmt.Sprintf("Field %d", i), Value: fmt.Sprintf("value %d", i)})
	}
	spec := Spec{
		ID:     "long",
		Title:  "Long",
		Action: "go on",
		Pages:  []Page{{Title: "Many", Fields: fields}},
	}
	m := start(t, spec)
	assert.NotContains(t, helps(m), "scroll", "a page of huh scrolls by itself")
	for range 29 {
		m = press(t, m, "tab")
	}
	m = press(t, m, "enter")
	require.Contains(t, text(m), "Long: review")
	view := text(m)
	lines := strings.Split(strings.TrimSuffix(view, "\n"), "\n")
	assert.Len(t, lines, bodyHeight, "the page fills the body and no more")
	assert.Contains(t, view, "Field 0 ")
	assert.NotContains(t, view, "Field 29")
	assert.Contains(t, view, "up and down scroll")
	assert.Contains(t, view, "Press enter to go on")
	assert.Equal(t, "enter go on, esc back to the form, up/down scroll", helps(m))

	// the values scroll, and stop at both ends
	m = press(t, m, "down")
	assert.NotContains(t, text(m), "Field 0 ")
	assert.Contains(t, text(m), "Field 1 ")
	m = press(t, m, "pgdown", "pgdown", "pgdown", "pgdown")
	view = text(m)
	assert.Contains(t, view, "Field 29")
	assert.Contains(t, view, "of 30: up and down scroll")
	assert.Contains(t, view, "Press enter to go on")
	bottom := form(m).review.scroll
	m = press(t, m, "down")
	assert.Equal(t, bottom, form(m).review.scroll)
	m = press(t, m, "pgup", "pgup", "pgup", "pgup", "up")
	assert.Zero(t, form(m).review.scroll)
	assert.Contains(t, text(m), "Field 0 ")

	// enter still confirms
	m = press(t, m, "enter")
	require.Len(t, m.(host).sent, 1)

	// a page that fits does not scroll
	m = tuitest.Drive(t, start(t, spec), tea.WindowSizeMsg{Width: bodyWidth, Height: 60})
	for range 29 {
		m = press(t, m, "tab")
	}
	m = press(t, m, "enter")
	require.Contains(t, text(m), "Long: review")
	assert.NotContains(t, text(m), "up and down scroll")
	assert.NotContains(t, helps(m), "scroll")
	m = press(t, m, "down")
	assert.Zero(t, form(m).review.scroll)
}

func TestASCII(t *testing.T) {
	t.Parallel()
	dir := folder(t)
	var redacted []string
	var m tea.Model = host{form: New(kit.NewTheme(true), keySpec(dir, &redacted), bodyWidth, bodyHeight)}
	m = tuitest.Drive(t, m, tuitest.Run(m.Init())...)
	ascii := func(m tea.Model) {
		t.Helper()
		for _, r := range text(m) {
			require.Less(t, r, rune(0x80), "%q in:\n%s", r, text(m))
		}
	}
	ascii(m)
	assert.Contains(t, text(m), " | Label")
	m = press(t, m, "enter")
	ascii(m)
	m = fill(t, m, "root")
	assert.Contains(t, text(m), "Generate a key: review")
	ascii(m)
}

func TestStore(t *testing.T) {
	t.Parallel()
	s := newStore(Spec{Pages: []Page{{Fields: []Field{{Key: "a", Value: "1"}, {Key: "b"}}}}})
	assert.Equal(t, Values{"a": "1", "b": ""}, s.snapshot())

	// a change of a value is counted for the other fields, whose options
	// may depend on it
	s.set("a", "2")
	assert.Equal(t, 0, *s.changes["a"])
	assert.Equal(t, 1, *s.changes["b"])
	s.set("a", "2")
	assert.Equal(t, 1, *s.changes["b"], "the same value is no change")

	// a snapshot is a copy
	snapshot := s.snapshot()
	snapshot["a"] = "3"
	assert.Equal(t, "2", s.get("a"))
}
