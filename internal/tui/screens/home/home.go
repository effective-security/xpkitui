package home

import (
	"cmp"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// browserID names the browser of this workspace.
const browserID = "home"

// selection is a kind of file that is in use by the program.
type selection struct {
	kind state.Kind
	name string
	// ask is the title of the browser that picks it.
	ask string
	// folder says that a folder is picked, not a file.
	folder bool
	// wanted are the kinds of files that can be picked.
	wanted []filekind.Kind
}

// selections are the files in use, in the order they are shown.
var selections = []selection{
	{
		kind:   state.KindCrypto,
		name:   "Crypto configuration",
		ask:    "Pick a crypto configuration, or the configuration of one token",
		wanted: []filekind.Kind{filekind.Crypto, filekind.Token},
	},
	{
		kind:   state.KindCAConfig,
		name:   "CA configuration",
		ask:    "Pick a CA configuration",
		wanted: []filekind.Kind{filekind.CAConfig},
	},
	{
		kind:   state.KindCSRProfile,
		name:   "CSR profile folder",
		ask:    "Pick the folder with the CSR profiles",
		wanted: []filekind.Kind{filekind.CSRProfile},
		folder: true,
	},
	{
		kind:   state.KindPlan,
		name:   "Ceremony plan",
		ask:    "Pick a ceremony plan",
		wanted: []filekind.Kind{filekind.Plan},
	},
	{
		kind:   state.KindOutput,
		name:   "Output folder",
		ask:    "Pick the folder for the files that are written",
		folder: true,
	},
}

// lookAt is the value of Model.picking while a folder is looked at, with
// no selection asked for.
const lookAt = -1

// lookTitle is the title of the browser that looks at a folder.
const lookTitle = "Look at a folder. A configuration or a plan can be picked for use"

// lookKinds are the kinds of files that can be picked while a folder is
// looked at, and the selection each of them becomes.
var lookKinds = map[filekind.Kind]state.Kind{
	filekind.Crypto:   state.KindCrypto,
	filekind.Token:    state.KindCrypto,
	filekind.CAConfig: state.KindCAConfig,
	filekind.Plan:     state.KindPlan,
}

// entry is a kind of file with its name on the screen.
type entry struct {
	kind state.Kind
	name string
}

// recent are the kinds of files whose last uses are shown.
var recent = []entry{
	{state.KindCrypto, "Crypto configuration"},
	{state.KindCAConfig, "CA configuration"},
	{state.KindCSRProfile, "CSR profile"},
	{state.KindPlan, "Ceremony plan"},
	{state.KindSession, "Ceremony session"},
	{state.KindCertificate, "Certificate"},
	{state.KindRequest, "Certificate request"},
	{state.KindFolder, "Folder"},
}

// nameWidth is the width of the column with the names of the kinds.
const nameWidth = 22

// baseName is the name, on the screen, of the folder the run works in.
const baseName = "Working folder"

// maxRecent is the number of files shown for a kind.
const maxRecent = 3

var (
	upKey     = key.NewBinding(key.WithKeys("up"), key.WithHelp("up/down", "move"))
	downKey   = key.NewBinding(key.WithKeys("down"))
	changeKey = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "pick"))
	clearKey  = key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "clear"))
	lookKey   = key.NewBinding(key.WithKeys("o"), key.WithHelp("o", "browse"))
)

// Model is the Home workspace.
type Model struct {
	theme kit.Theme
	store *state.Store
	// missing has the remembered paths that do not exist. It is nil until
	// the files were looked at.
	missing map[string]bool
	// cursor is the selection the keys act on.
	cursor int
	// browser is on the screen while browsing is set. picking is the
	// index of the selection it picks a file for, or lookAt.
	browser  kit.Browser
	browsing bool
	picking  int
	// warned is set when the operator was told that the state is not
	// saved.
	warned bool
	// base is the folder the run works in: the one the program was given,
	// or the one that was looked at last. Every file is picked from it,
	// until the browser of a selection was left in another folder.
	base string
	// told is the number of times the working folder was told to the
	// other workspaces (kit.WorkDirMsg).
	told int
	// visited has, by the index of a selection, the folder the browser of
	// the selection was left in during this run.
	visited []string
	// last is the folder a browser of this run was left in last.
	last string
}

// checkedMsg is the result of looking at the remembered files.
type checkedMsg struct {
	missing map[string]bool
}

// savedMsg is the result of writing the state file.
type savedMsg struct {
	err error
}

// New returns the Home workspace over the remembered state.
func New(theme kit.Theme, store *state.Store) Model {
	return Model{theme: theme, store: store}
}

// Title is the name of the workspace.
func (m Model) Title() string {
	return "Home"
}

// Look returns the workspace with the browser open on a folder, and the
// cursor on the entry with the given name. It is how the program starts
// when it was given a path. The folder becomes the one the run works in:
// the files in use are picked from it.
func (m Model) Look(dir, focus string) Model {
	m.base, m.visited = dir, nil
	m.browser = kit.NewBrowser(m.theme, kit.BrowserOptions{
		ID:       browserID,
		Title:    lookTitle,
		Dir:      dir,
		Focus:    focus,
		ShowAll:  true,
		Describe: describer(slices.Collect(maps.Keys(lookKinds))),
	})
	m.browsing, m.picking = true, lookAt
	return m
}

// Init looks at the remembered files: one that is gone is marked.
func (m Model) Init() tea.Cmd {
	if m.browsing {
		return tea.Batch(m.check, m.browser.Init())
	}
	return m.check
}

// check reports which of the remembered files do not exist.
func (m Model) check() tea.Msg {
	missing := make(map[string]bool)
	look := func(path string) {
		if path == "" {
			return
		}
		if _, err := os.Stat(path); err != nil {
			missing[path] = true
		}
	}
	for _, s := range selections {
		look(m.store.Selected(s.kind))
	}
	for _, e := range recent {
		for _, path := range m.store.Recent(e.kind) {
			look(path)
		}
	}
	return checkedMsg{missing: missing}
}

// save writes the state file.
func (m Model) save() tea.Msg {
	return savedMsg{err: m.store.Save()}
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	switch msg := msg.(type) {
	case checkedMsg:
		m.missing = msg.missing
		return m, nil

	case savedMsg:
		if msg.err == nil || m.warned {
			return m, nil
		}
		// said once: the program works without remembering
		m.warned = true
		return m, kit.NotifyError(msg.err)

	case kit.PickedMsg:
		if msg.ID != browserID || !m.browsing {
			return m, nil
		}
		m.browsing = false
		var kind state.Kind
		m, kind = m.left()
		if m.picking == lookAt {
			var ok bool
			if kind, ok = lookKinds[filekind.Kind(msg.Info.ID)]; !ok {
				var told tea.Cmd
				m, told = m.workDir()
				return m, tea.Batch(m.save, told)
			}
			m.cursor = slices.IndexFunc(selections, func(s selection) bool { return s.kind == kind })
		}
		m.store.Select(kind, msg.Path)
		m.store.SetFolder(kind, m.browser.Dir())
		m = m.visit(m.cursor, m.browser.Dir())
		var told tea.Cmd
		m, told = m.workDir()
		return m, tea.Batch(m.save, m.check, told)

	case kit.BrowserClosedMsg:
		if msg.ID != browserID || !m.browsing {
			return m, nil
		}
		m.browsing = false
		m, _ = m.left()
		var told tea.Cmd
		m, told = m.workDir()
		return m, tea.Batch(m.save, told)
	}

	if m.browsing {
		var cmd tea.Cmd
		m.browser, cmd = m.browser.Update(msg)
		return m, cmd
	}

	if press, ok := msg.(tea.KeyPressMsg); ok {
		switch {
		case key.Matches(press, upKey):
			m.cursor = max(m.cursor-1, 0)
		case key.Matches(press, downKey):
			m.cursor = min(m.cursor+1, len(selections)-1)
		case key.Matches(press, changeKey):
			return m.browse()
		case key.Matches(press, lookKey):
			m = m.Look(cmp.Or(m.base, m.last, m.store.Folder(state.KindFolder)), "")
			return m, m.browser.Init()
		case key.Matches(press, clearKey):
			if s := selections[m.cursor]; m.store.Selected(s.kind) != "" {
				m.store.Deselect(s.kind)
				return m, m.save
			}
		}
	}
	return m, nil
}

// left remembers the folder the browser is in, so that the next browser
// for the same purpose starts there, and returns the kind the folder was
// remembered for. The folder that was looked at is the one the run works
// in from then on.
func (m Model) left() (Model, state.Kind) {
	dir := m.browser.Dir()
	m.last = dir
	if m.picking == lookAt {
		m.base, m.visited = dir, nil
		m.store.SetFolder(state.KindFolder, dir)
		return m, state.KindFolder
	}
	kind := selections[m.picking].kind
	m.store.SetFolder(kind, dir)
	return m.visit(m.picking, dir), kind
}

// workDir tells the other workspaces the folder the run works in, when a
// folder was looked at: their browsers start there too. The change gets
// the next number here, in the order of the keys, so that the root model
// knows the last one when the commands return in another order.
func (m Model) workDir() (Model, tea.Cmd) {
	if m.picking != lookAt || m.base == "" {
		return m, nil
	}
	m.told++
	return m, kit.SetWorkDir(m.base, m.told)
}

// visit notes the folder the browser of a selection was left in.
func (m Model) visit(index int, dir string) Model {
	// the list is shared with the copies of the model
	visited := make([]string, len(selections))
	copy(visited, m.visited)
	visited[index] = dir
	m.visited = visited
	return m
}

// startDir returns the folder the browser of a selection starts in: where
// it was left in this run, or the folder the run works in. Without one, it
// is the folder remembered for the selection, the folder of the file in
// use, or the folder another browser was left in.
func (m Model) startDir(index int) string {
	kind := selections[index].kind
	var visited, current string
	if index < len(m.visited) {
		visited = m.visited[index]
	}
	if path := m.store.Selected(kind); path != "" {
		current = filepath.Dir(path)
	}
	return cmp.Or(visited, m.base, m.store.Folder(kind), current, m.last, m.store.Folder(state.KindFolder))
}

// browse opens the browser for the selection under the cursor, with the
// cursor on the file in use when it is in the folder.
func (m Model) browse() (kit.Workspace, tea.Cmd) {
	s := selections[m.cursor]
	m.picking = m.cursor
	dir := m.startDir(m.cursor)
	var focus string
	if current := m.store.Selected(s.kind); current != "" && filepath.Dir(current) == dir {
		focus = filepath.Base(current)
	}
	opts := kit.BrowserOptions{
		ID:      browserID,
		Title:   s.ask,
		Dir:     dir,
		Focus:   focus,
		Folders: s.folder,
	}
	if len(s.wanted) > 0 {
		opts.Describe = describer(s.wanted)
	}
	m.browser = kit.NewBrowser(m.theme, opts)
	m.browsing = true
	return m, m.browser.Init()
}

// describer returns the function the browser looks at a file with: what
// the file is, and whether it is of a kind that is asked for.
func describer(wanted []filekind.Kind) func(path string) kit.FileInfo {
	return func(path string) kit.FileInfo {
		info := filekind.Describe(path)
		return kit.FileInfo{
			ID:      string(info.Kind),
			Kind:    info.Kind.String(),
			Summary: info.Summary,
			Wanted:  slices.Contains(wanted, info.Kind),
		}
	}
}

// Typing reports whether keys are text now: a field of the browser is
// typed in.
func (m Model) Typing() bool {
	return m.browsing && m.browser.Typing()
}

// Keys are the keys of the workspace.
func (m Model) Keys() []key.Binding {
	if m.browsing {
		return m.browser.Keys()
	}
	// the most important first: the footer shows what fits
	return []key.Binding{changeKey, lookKey, clearKey, upKey}
}

// View draws the workspace.
func (m Model) View(width, height int) string {
	if m.browsing {
		return m.browser.View(width, height)
	}

	var b strings.Builder
	b.WriteString("\n " + m.theme.Title.Render("Files in use") + "\n\n")
	remembered := false
	for i, s := range selections {
		path := m.store.Selected(s.kind)
		remembered = remembered || path != ""
		b.WriteString(m.line(i == m.cursor, s.name, path, width) + "\n")
	}
	if m.base != "" {
		// where the files are picked from
		b.WriteString("\n" + m.line(false, baseName, m.base, width) + "\n")
	}

	var used []string
	for _, e := range recent {
		name, shown := e.name, 0
		inUse := m.store.Selected(e.kind)
		for _, path := range m.store.Recent(e.kind) {
			if path == inUse {
				// listed above
				continue
			}
			if shown == maxRecent {
				break
			}
			used = append(used, m.line(false, name, path, width))
			name = ""
			shown++
		}
	}
	if len(used) > 0 {
		b.WriteString("\n " + m.theme.Title.Render("Used last") + "\n\n")
		b.WriteString(strings.Join(used, "\n") + "\n")
	}

	b.WriteString("\n ")
	if remembered || len(used) > 0 {
		b.WriteString(m.theme.Muted.Render("A remembered file is opened when you ask for it, not at the start."))
	} else {
		b.WriteString(m.theme.Title.Render("Get started") + "\n")
		for _, line := range []string{
			m.theme.Shortcut("2", "Providers     Connect a provider or try temporary keys with "+m.theme.Key.Render("m")+"."),
			m.theme.Shortcut("3", "Keys          List or generate keys on the open provider."),
			m.theme.Shortcut("4", "Inspect       Read certificates and requests offline."),
			m.theme.Shortcut("5", "CSR Profiles  Check a request profile or CA configuration."),
			m.theme.Shortcut("6", "Sign          Create a request or issue a certificate."),
			m.theme.Shortcut("7", "Ceremony      Create a plan and rehearse it in memory."),
		} {
			b.WriteString(line + "\n")
		}
		if m.base == "" {
			b.WriteString("\n")
		}
		b.WriteString(" Press " + m.theme.Key.Render("enter") + " to pick the highlighted item, or " + m.theme.Key.Render("o") + " to browse a folder.")
	}
	return b.String()
}

// line draws the name of a kind and a path, on a line of the given width.
// The path comes from the state file, which anyone with access to it can
// write.
func (m Model) line(cursor bool, name, path string, width int) string {
	const missing = "  [missing]"
	const padding = "   "
	indent := padding
	if cursor {
		indent = " " + m.theme.Title.Render(">") + " "
	}
	label := indent + m.theme.Label.Render(name) + strings.Repeat(" ", max(nameWidth-len(name), 1))
	room := width - len(padding) - max(nameWidth, len(name)+1) - 1
	switch {
	case path == "":
		return label + m.theme.Muted.Render("(none)")
	case m.missing[path]:
		return label + kit.FitPath(path, room-len(missing)) + "  " + m.theme.Warn.Render("[missing]")
	}
	return label + kit.FitPath(path, room)
}
