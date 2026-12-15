package kit

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// The limits of a listing. A folder with more entries is cut, and the
// listing says so.
const (
	// maxBrowserEntries is the number of entries of a folder that are
	// listed.
	maxBrowserEntries = 2000
	// maxBrowserDescribed bounds the content reads in one command.
	maxBrowserDescribed = 500
)

// The columns of a listing.
const (
	browserKindWidth    = 16
	browserMinNameWidth = 24
	browserMaxNameWidth = 44
	// browserHeadLines are the lines above the entries: title, folder,
	// and an empty one. One more line under the entries is the status.
	browserHeadLines = 3
)

// FileInfo is what is known about an entry of a folder besides its name.
type FileInfo struct {
	// ID is the kind as the caller names it. The browser does not use it;
	// it comes back with a pick.
	ID string
	// Kind is the name of what the entry is, as it is shown; "" when it
	// was not recognized.
	Kind string
	// Summary is one line about the content. It is sanitized when it is
	// drawn.
	Summary string
	// Wanted marks an entry that can be picked.
	Wanted bool
}

// BrowserOptions say what a browser is for.
type BrowserOptions struct {
	// ID names the browser. Its messages carry the ID, so that two
	// browsers do not take each other's.
	ID string
	// Title says what is picked.
	Title string
	// Dir is the folder to start in. When it is empty, the browser starts
	// in the working directory.
	Dir string
	// Focus is the name of the entry of Dir to put the cursor on.
	Focus string
	// Folders picks the current folder with s. Files are a read-only
	// preview, with Wanted files first.
	Folders bool
	// ShowAll keeps unrelated files in a general-purpose browser (Home
	// and Inspect). A file picker normally lists only Wanted files.
	ShowAll bool
	// Fixed is a browser that is not left: the first page of a workspace.
	// The key that closes a browser does nothing in it and is not listed.
	Fixed bool
	// Describe looks at an entry. It is called in a command, not in the
	// event loop, and may read the file. Without it no entry has a kind
	// and every file can be picked.
	Describe func(path string) FileInfo
}

// PickedMsg is sent when a file or folder was picked.
type PickedMsg struct {
	// ID is the ID of the browser.
	ID string
	// Path is the absolute path of what was picked.
	Path string
	// Info is what the browser knew about it.
	Info FileInfo
}

// BrowserClosedMsg is sent when a browser was left without a pick.
type BrowserClosedMsg struct {
	// ID is the ID of the browser.
	ID string
}

// browserEntry is one line of a listing.
type browserEntry struct {
	name string
	dir  bool
	info FileInfo
	// described is set when the content of the entry was looked at. In a
	// large folder only the first entries are; another one is looked at
	// when it is asked for.
	described bool
}

// browserDescribedMsg is what was found out about one entry, after enter
// was pressed on it.
type browserDescribedMsg struct {
	id   string
	seq  int
	name string
	info FileInfo
}

// browserLoadedMsg is the listing of a folder.
type browserLoadedMsg struct {
	id      string
	seq     int
	dir     string
	entries []browserEntry
	// more counts entries beyond the listing limit. In folder mode
	// files have a separate limit so they cannot crowd out folders.
	more       int
	preview    []browserEntry
	extraFiles int
	// continued keeps the current filter while more files are checked.
	continued bool
	// focus is the name of the entry to put the cursor on.
	focus string
	err   error
}

// browserGoFailedMsg says that the path that was typed leads nowhere.
type browserGoFailedMsg struct {
	id   string
	seq  int
	text string
}

// browserCompletedMsg is the completion of a path that is being typed.
type browserCompletedMsg struct {
	id string
	// typed is the text the completion was made for. When the text has
	// changed since, the completion is late and is dropped.
	typed string
	value string
}

// Browser lists a folder, moves through folders and picks a file or a
// folder. Next to a name it shows what the entry is.
type Browser struct {
	theme Theme
	opts  BrowserOptions

	dir        string
	entries    []browserEntry
	more       int
	preview    []browserEntry
	extraFiles int
	// shown and files index the navigation list and the read-only preview.
	shown       []int
	files       []int
	folders     int // number of folders at the start of shown
	hiddenCount int
	unchecked   int
	cursor      int

	filter    string
	filtering bool
	hidden    bool

	// path is the line a location is typed in, while going is set.
	path  textinput.Model
	going bool

	// seq numbers the loads: the listing of a folder that was left is
	// dropped.
	seq     int
	loading bool
	err     string
	hint    string
}

var (
	browserUp     = key.NewBinding(key.WithKeys("up"), key.WithHelp("up/down", "move"))
	browserDown   = key.NewBinding(key.WithKeys("down"))
	browserPgUp   = key.NewBinding(key.WithKeys("pgup"))
	browserPgDown = key.NewBinding(key.WithKeys("pgdown"))
	browserHome   = key.NewBinding(key.WithKeys("home"))
	browserEnd    = key.NewBinding(key.WithKeys("end"))
	browserOpen   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open or pick"))
	browserEnter  = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open"))
	browserInto   = key.NewBinding(key.WithKeys("right"))
	browserParent = key.NewBinding(key.WithKeys("left", "backspace"), key.WithHelp("left", "parent"))
	browserFilter = key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "filter"))
	browserMore   = key.NewBinding(key.WithKeys("m"), key.WithHelp("m", "check more files"))
	browserHidden = key.NewBinding(key.WithKeys("."), key.WithHelp(".", "hidden"))
	browserThis   = key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "pick folder"))
	browserGo     = key.NewBinding(key.WithKeys("g"), key.WithHelp("g", "go to"))
	browserClose  = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "close"))

	browserFilterDone  = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "keep the filter"))
	browserFilterClear = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "clear the filter"))
	browserFilterErase = key.NewBinding(key.WithKeys("backspace"))

	browserGoDone     = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "go"))
	browserGoComplete = key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "complete"))
	browserGoCancel   = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
)

// browserGoPrompt is in front of the location that is typed.
const browserGoPrompt = "Go to: "

// browserPage is the number of entries pgup and pgdown move by.
const browserPage = 10

// NewBrowser returns a browser. Init loads its first folder.
func NewBrowser(theme Theme, opts BrowserOptions) Browser {
	return Browser{theme: theme, opts: opts, dir: opts.Dir, loading: true, seq: 1}
}

// Init returns the command that lists the first folder.
func (b Browser) Init() tea.Cmd {
	return b.load(b.dir, b.opts.Focus)
}

// ID returns the ID of the browser: a workspace with more than one tells
// by it which one a message is for.
func (b Browser) ID() string {
	return b.opts.ID
}

// Dir returns the folder the browser is in.
func (b Browser) Dir() string {
	return b.dir
}

// load returns the command that lists a folder.
func (b Browser) load(dir, focus string) tea.Cmd {
	opts, seq := b.opts, b.seq
	return func() tea.Msg {
		return listFolder(opts, seq, dir, focus)
	}
}

// listFolder reads the navigation entries and, for a folder picker, a
// separate preview that never participates in selection.
func listFolder(opts BrowserOptions, seq int, dir, focus string) browserLoadedMsg {
	msg := browserLoadedMsg{id: opts.ID, seq: seq, focus: focus}
	if dir == "" {
		dir = "."
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		msg.dir, msg.err = dir, err
		return msg
	}
	msg.dir = abs
	list, err := os.ReadDir(abs)
	if err != nil {
		msg.err = err
		return msg
	}
	if !opts.Folders && len(list) > maxBrowserEntries {
		// an entry that is not shown is not looked at: a link is not
		// followed to a mount that may be slow
		msg.more = len(list) - maxBrowserEntries
		list = list[:maxBrowserEntries]
	}
	msg.entries = make([]browserEntry, 0, min(len(list), maxBrowserEntries))
	for _, e := range list {
		entry := browserEntry{
			name: e.Name(),
			dir:  browserDirectory(abs, e),
		}
		if opts.Folders && !entry.dir {
			if len(msg.preview) < maxBrowserEntries {
				msg.preview = append(msg.preview, entry)
			} else {
				msg.extraFiles++
			}
			continue
		}
		if len(msg.entries) == maxBrowserEntries {
			// only with folders: the folders after the limit are counted
			msg.more++
			continue
		}
		msg.entries = append(msg.entries, entry)
	}
	if opts.Folders {
		// An output folder needs only names. A profile folder also
		// identifies the profiles and puts them before other files.
		if opts.Describe != nil {
			describeBatch(abs, msg.preview, "", opts.Describe)
		}
		slices.SortStableFunc(msg.preview, func(a, b browserEntry) int {
			if a.info.Wanted != b.info.Wanted {
				if a.info.Wanted {
					return -1
				}
				return 1
			}
			return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name))
		})
	} else if opts.Describe != nil {
		describeBatch(abs, msg.entries, focus, opts.Describe)
	}
	if opts.Describe == nil || opts.Folders {
		for i := range msg.entries {
			msg.entries[i].described = true
			msg.entries[i].info.Wanted = !msg.entries[i].dir
		}
	}
	slices.SortStableFunc(msg.entries, func(a, b browserEntry) int {
		if a.dir != b.dir {
			if a.dir {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name))
	})
	return msg
}

// browserDirectory follows links to folders without statting ordinary files.
func browserDirectory(dir string, e os.DirEntry) bool {
	if e.Type()&os.ModeSymlink == 0 {
		return e.IsDir()
	}
	stat, err := os.Stat(filepath.Join(dir, e.Name()))
	return err == nil && stat.IsDir()
}

// describeBatch checks a bounded number of entries. A remembered or
// explicitly typed file gets priority even at the end of a large folder.
func describeBatch(dir string, entries []browserEntry, focus string, describe func(string) FileInfo) {
	left := maxBrowserDescribed
	check := func(e *browserEntry) {
		e.info = describe(filepath.Join(dir, e.name))
		e.described = true
		left--
	}
	if focus != "" {
		for i := range entries {
			if entries[i].name == focus {
				check(&entries[i])
				break
			}
		}
	}
	for i := range entries {
		if left == 0 {
			break
		}
		if !entries[i].described {
			check(&entries[i])
		}
	}
}

// Update handles a message.
func (b Browser) Update(msg tea.Msg) (Browser, tea.Cmd) {
	switch msg := msg.(type) {
	case browserLoadedMsg:
		if msg.id != b.opts.ID || msg.seq != b.seq {
			return b, nil
		}
		b.loading, b.going = false, false
		b.dir, b.entries, b.more = msg.dir, msg.entries, msg.more
		b.preview, b.extraFiles = msg.preview, msg.extraFiles
		b.err = ""
		if msg.err != nil {
			b.err = msg.err.Error()
		}
		if !msg.continued {
			b.filter, b.filtering = "", false
		}
		if !b.opts.Folders && strings.HasPrefix(msg.focus, ".") {
			b.hidden = true
		}
		b.refresh(msg.focus)
		return b, nil

	case browserDescribedMsg:
		if msg.id != b.opts.ID || msg.seq != b.seq {
			return b, nil
		}
		b.loading = false
		index := slices.IndexFunc(b.entries, func(e browserEntry) bool { return e.name == msg.name })
		if index < 0 {
			return b, nil
		}
		// the listing is shared with the copies of the browser
		b.entries = slices.Clone(b.entries)
		b.entries[index].info, b.entries[index].described = msg.info, true
		return b.enter(b.entries[index])

	case browserGoFailedMsg:
		if msg.id != b.opts.ID || msg.seq != b.seq {
			return b, nil
		}
		// the line stays, to be corrected
		b.loading = false
		b.hint = msg.text
		return b, nil

	case browserCompletedMsg:
		if msg.id == b.opts.ID && b.going && msg.typed == b.path.Value() {
			b.path.SetValue(msg.value)
			b.path.CursorEnd()
		}
		return b, nil

	case tea.KeyPressMsg:
		b.hint = ""
		switch {
		case b.going:
			return b.updateGo(msg)
		case b.filtering:
			return b.updateFilter(msg), nil
		}
		return b.updateKey(msg)

	case tea.PasteMsg:
		// a location can be pasted
		if b.going && !b.loading {
			return b.typed(msg)
		}
	}
	return b, nil
}

// typed gives a message to the line a location is typed in. A character
// that cannot be drawn is not taken.
func (b Browser) typed(msg tea.Msg) (Browser, tea.Cmd) {
	var cmd tea.Cmd
	b.path, cmd = b.path.Update(msg)
	if value := b.path.Value(); value != Typed(value) {
		b.path.SetValue(Typed(value))
		b.path.CursorEnd()
	}
	return b, cmd
}

// startGo opens the line a location is typed in, with the folder the
// browser is in as its text.
func (b Browser) startGo() (Browser, tea.Cmd) {
	b.path = textinput.New()
	b.path.Prompt = browserGoPrompt
	// ctrl+v of the text input reads the clipboard with a program of the
	// system (xclip, wl-paste). The program runs none: text is pasted
	// through the terminal, which sends a tea.PasteMsg.
	b.path.KeyMap.Paste = key.NewBinding()
	styles := b.path.Styles()
	styles.Cursor.Blink = false
	b.path.SetStyles(styles)
	value := b.dir
	if !strings.HasSuffix(value, string(filepath.Separator)) {
		value += string(filepath.Separator)
	}
	b.path.SetValue(value)
	b.path.CursorEnd()
	b.going = true
	return b, b.path.Focus()
}

func (b Browser) updateGo(msg tea.KeyPressMsg) (Browser, tea.Cmd) {
	switch {
	case key.Matches(msg, browserGoCancel):
		b.going = false
		return b, nil
	case b.loading:
		// the location is being looked for
		return b, nil
	case key.Matches(msg, browserGoDone):
		typed := strings.TrimSpace(b.path.Value())
		if typed == "" {
			b.going = false
			return b, nil
		}
		b.seq++
		b.loading = true
		opts, seq, dir := b.opts, b.seq, b.dir
		return b, func() tea.Msg { return goTo(opts, seq, dir, typed) }
	case key.Matches(msg, browserGoComplete):
		opts, dir, typed := b.opts, b.dir, b.path.Value()
		return b, func() tea.Msg {
			return browserCompletedMsg{id: opts.ID, typed: typed, value: completePath(dir, typed, opts)}
		}
	}
	return b.typed(msg)
}

// resolvePath returns the location that was typed as an absolute path: a
// path that starts with ~ is in the home folder, and one that is not
// absolute is in dir.
func resolvePath(dir, typed string) string {
	sep := string(filepath.Separator)
	if typed == "~" || strings.HasPrefix(typed, "~"+sep) {
		if home, err := os.UserHomeDir(); err == nil {
			typed = filepath.Join(home, strings.TrimPrefix(typed, CutMark))
		}
	}
	if !filepath.IsAbs(typed) {
		typed = filepath.Join(dir, typed)
	}
	return filepath.Clean(typed)
}

// goTo lists the folder that was typed, or the folder of the file that was
// typed, with the cursor on the file.
func goTo(opts BrowserOptions, seq int, dir, typed string) tea.Msg {
	path := resolvePath(dir, typed)
	stat, err := os.Stat(path)
	switch {
	case err != nil:
		return browserGoFailedMsg{id: opts.ID, seq: seq, text: "There is no such file or folder: " + typed}
	case stat.IsDir():
		return listFolder(opts, seq, path, "")
	}
	msg := listFolder(opts, seq, filepath.Dir(path), filepath.Base(path))
	if !opts.Folders && !opts.ShowAll && msg.err == nil {
		if !slices.ContainsFunc(msg.entries, func(e browserEntry) bool {
			return e.name == msg.focus && e.info.Wanted
		}) {
			return browserGoFailedMsg{id: opts.ID, seq: seq, text: "That file is not available in this picker."}
		}
	}
	return msg
}

// completePath completes the last name of a location that is being typed,
// as far as the entries of its folder agree. A folder that is the only
// match gets its separator. What cannot be completed comes back unchanged.
func completePath(dir, typed string, opts BrowserOptions) string {
	sep := string(filepath.Separator)
	head, name := typed, ""
	if i := strings.LastIndex(typed, sep); i >= 0 {
		head, name = typed[:i+1], typed[i+1:]
	} else if typed != "~" {
		head, name = "", typed
	}
	if name == "" && head == "" || typed == "~" {
		return typed
	}
	folder := dir
	if head != "" {
		folder = resolvePath(dir, head)
	}
	list, err := os.ReadDir(folder)
	if err != nil {
		return typed
	}
	var matches []string
	checked := 0
	for _, e := range list {
		if !strings.HasPrefix(e.Name(), name) || name == "" && strings.HasPrefix(e.Name(), ".") {
			continue
		}
		switch {
		case opts.Folders:
			if !browserDirectory(folder, e) {
				continue
			}
		case !opts.ShowAll && opts.Describe != nil && !browserDirectory(folder, e):
			if checked == maxBrowserDescribed {
				return typed // too many candidates to complete safely
			}
			checked++
			if !opts.Describe(filepath.Join(folder, e.Name())).Wanted {
				continue
			}
		}
		matches = append(matches, e.Name())
	}
	if len(matches) == 0 {
		return typed
	}
	common := matches[0]
	for _, m := range matches[1:] {
		for !strings.HasPrefix(m, common) {
			common = common[:len(common)-1]
		}
	}
	if len(matches) == 1 {
		if stat, err := os.Stat(filepath.Join(folder, common)); err == nil && stat.IsDir() {
			common += sep
		}
	}
	return head + common
}

func (b Browser) updateFilter(msg tea.KeyPressMsg) Browser {
	switch {
	case key.Matches(msg, browserFilterDone):
		b.filtering = false
	case key.Matches(msg, browserFilterClear):
		b.filtering, b.filter = false, ""
		b.refresh("")
	case key.Matches(msg, browserFilterErase):
		if r := []rune(b.filter); len(r) > 0 {
			b.filter = string(r[:len(r)-1])
			b.refresh("")
		}
	case key.Matches(msg, browserUp):
		b.cursor = max(b.cursor-1, 0)
	case key.Matches(msg, browserDown):
		b.cursor = max(min(b.cursor+1, len(b.shown)-1), 0)
	case msg.Text != "":
		b.filter += msg.Text
		b.refresh("")
	}
	return b
}

func (b Browser) updateKey(msg tea.KeyPressMsg) (Browser, tea.Cmd) {
	last := len(b.shown) - 1
	switch {
	case key.Matches(msg, browserClose):
		if b.opts.Fixed {
			return b, nil
		}
		id := b.opts.ID
		return b, func() tea.Msg { return BrowserClosedMsg{ID: id} }
	case b.loading:
		// a key typed ahead does not act on the folder that is being left
		return b, nil
	case key.Matches(msg, browserUp):
		b.cursor = max(b.cursor-1, 0)
	case key.Matches(msg, browserDown):
		b.cursor = max(min(b.cursor+1, last), 0)
	case key.Matches(msg, browserPgUp):
		b.cursor = max(b.cursor-browserPage, 0)
	case key.Matches(msg, browserPgDown):
		b.cursor = max(min(b.cursor+browserPage, last), 0)
	case key.Matches(msg, browserHome):
		b.cursor = 0
	case key.Matches(msg, browserEnd):
		b.cursor = max(last, 0)
	case key.Matches(msg, browserFilter):
		b.filtering = true
	case key.Matches(msg, browserGo):
		return b.startGo()
	case key.Matches(msg, browserMore) && b.unchecked > 0:
		b.seq++
		b.loading = true
		return b, func() tea.Msg {
			entries := slices.Clone(b.entries)
			describeBatch(b.dir, entries, "", b.opts.Describe)
			return browserLoadedMsg{
				id:        b.opts.ID,
				seq:       b.seq,
				dir:       b.dir,
				entries:   entries,
				more:      b.more,
				focus:     b.selectedName(),
				continued: true,
			}
		}
	case key.Matches(msg, browserHidden):
		b.hidden = !b.hidden
		b.refresh(b.selectedName())
	case key.Matches(msg, browserParent):
		parent := filepath.Dir(b.dir)
		if parent == b.dir {
			return b, nil
		}
		return b.open(parent, filepath.Base(b.dir))
	case key.Matches(msg, browserThis) && b.opts.Folders && b.err == "":
		return b, b.pick(b.dir, FileInfo{Wanted: true})
	case key.Matches(msg, browserInto):
		if e, ok := b.selected(); ok && e.dir {
			return b.open(filepath.Join(b.dir, e.name), "")
		}
	case key.Matches(msg, browserOpen):
		if e, ok := b.selected(); ok {
			return b.enter(e)
		}
	}
	return b, nil
}

// enter is what the enter key does on an entry: it picks one that can be
// picked and opens a folder.
func (b Browser) enter(e browserEntry) (Browser, tea.Cmd) {
	path := filepath.Join(b.dir, e.name)
	switch {
	case !e.described:
		// a large folder: this entry was not looked at with the others
		b.loading = true
		id, seq, describe := b.opts.ID, b.seq, b.opts.Describe
		return b, func() tea.Msg {
			return browserDescribedMsg{id: id, seq: seq, name: e.name, info: describe(path)}
		}
	case e.info.Wanted && !b.opts.Folders:
		return b, b.pick(path, e.info)
	case e.dir:
		return b.open(path, "")
	default:
		b.hint = "This file is not what is asked for. The entries with * are."
	}
	return b, nil
}

// open starts the load of another folder.
func (b Browser) open(dir, focus string) (Browser, tea.Cmd) {
	b.seq++
	b.loading = true
	return b, b.load(dir, focus)
}

func (b Browser) pick(path string, info FileInfo) tea.Cmd {
	id := b.opts.ID
	return func() tea.Msg { return PickedMsg{ID: id, Path: path, Info: info} }
}

// refresh computes the entries that are shown and puts the cursor on the
// entry with the given name, or on the first one.
func (b *Browser) refresh(focus string) {
	filter := strings.ToLower(b.filter)
	b.hiddenCount, b.unchecked, b.folders, b.cursor = 0, 0, 0, 0
	visible := func(name string) bool {
		if !b.hidden && strings.HasPrefix(name, ".") {
			b.hiddenCount++
			return false
		}
		return filter == "" || strings.Contains(strings.ToLower(name), filter)
	}
	b.shown, b.files = nil, nil
	for i, e := range b.entries {
		if !b.opts.Folders && !b.opts.ShowAll && !e.described {
			b.unchecked++
		}
		if !e.dir && !b.opts.ShowAll && !e.info.Wanted {
			continue
		}
		if !visible(e.name) {
			continue
		}
		if e.dir {
			b.folders++
		}
		if e.name == focus {
			b.cursor = len(b.shown)
		}
		b.shown = append(b.shown, i)
	}
	for i, e := range b.preview {
		if visible(e.name) {
			b.files = append(b.files, i)
		}
	}
}

func (b Browser) selected() (browserEntry, bool) {
	if b.cursor < 0 || b.cursor >= len(b.shown) {
		return browserEntry{}, false
	}
	return b.entries[b.shown[b.cursor]], true
}

// Selected returns the path of the entry the cursor is on and what the
// browser knows about it, for a pane that shows more of it; false when
// the folder has no entry, and while a folder is read.
func (b Browser) Selected() (path string, info FileInfo, ok bool) {
	e, ok := b.selected()
	if !ok || b.loading {
		return "", FileInfo{}, false
	}
	return filepath.Join(b.dir, e.name), e.info, true
}

func (b Browser) selectedName() string {
	e, _ := b.selected()
	return e.name
}

// Keys are the keys of the browser in its current state.
func (b Browser) Keys() []key.Binding {
	switch {
	case b.going:
		return []key.Binding{browserGoDone, browserGoComplete, browserGoCancel}
	case b.filtering:
		return []key.Binding{browserFilterDone, browserFilterClear}
	}
	// the most important first: the footer shows what fits
	keys := []key.Binding{browserOpen, browserGo}
	if b.opts.Folders {
		keys = []key.Binding{browserThis, browserGo, browserEnter}
	}
	if b.unchecked > 0 {
		keys = append(keys, browserMore)
	}
	if !b.opts.Fixed {
		keys = append(keys, browserClose)
	}
	return append(keys, browserParent, browserFilter, browserHidden, browserUp)
}

// Typing reports whether keys are text now: a filter or a location is
// typed.
func (b Browser) Typing() bool {
	return b.filtering || b.going
}

// View draws the browser into the given size.
func (b Browser) View(width, height int) string {
	if height <= 0 || width <= 0 {
		return ""
	}
	lines := make([]string, 0, height)
	lines = append(lines, " "+b.theme.Title.Render(SanitizeLine(b.opts.Title)))

	folder := " " + FitPath(b.dir, max(width-2, 0))
	if b.going {
		line := b.path
		line.SetWidth(max(width-2-len(browserGoPrompt)-1, 1))
		folder = " " + line.View()
	} else if b.filter != "" || b.filtering {
		suffix := "   filter: " + SanitizeLine(b.filter)
		if b.filtering {
			suffix += "_"
		}
		folder = " " + FitPath(b.dir, max(width-2-lipgloss.Width(suffix), 0)) + b.theme.Label.Render(suffix)
	}
	lines = append(lines, folder, "")

	rows := max(height-browserHeadLines-1, 0)
	nameWidth := min(max((width-browserKindWidth-6)/2, browserMinNameWidth), browserMaxNameWidth)
	if b.opts.ShowAll && !b.opts.Folders || rows < 4 {
		lines = b.navigation(lines, 0, len(b.shown), rows, nameWidth, width)
	} else if !b.loading && b.err == "" {
		lines = b.sections(lines, rows, nameWidth, width)
	}
	for len(lines) < height-1 {
		lines = append(lines, "")
	}
	lines = append(lines, " "+b.status())
	lines = lines[:height]
	for i, line := range lines {
		lines[i] = ansi.Truncate(line, width, CutMark)
	}
	return strings.Join(lines, "\n")
}

// sections keeps both lists visible, giving unused space to the longer
// one. The cursor crosses the boundary only when files can be picked.
func (b Browser) sections(lines []string, rows, nameWidth, width int) []string {
	files := len(b.shown) - b.folders
	if b.opts.Folders {
		files = len(b.files)
	}
	if b.folders == 0 && files == 0 {
		switch {
		case b.filter != "":
			return append(lines, " No matching names")
		case b.opts.Folders && b.hiddenCount == 0:
			return append(lines, " Empty folder")
		case b.opts.Folders:
			return append(lines, " Only hidden entries. Press . to show them.")
		default:
			return append(lines, " No matching files")
		}
	}
	available := rows - 2 // section headings
	if files == 0 && b.opts.Folders {
		available++
	}
	folderRows := min(b.folders, max(available/2, available-files))
	if b.folders > 0 {
		lines = append(lines, " "+b.theme.Label.Render(fmt.Sprintf("Folders (%d)", b.folders)))
		lines = b.navigation(lines, 0, b.folders, folderRows, nameWidth, width)
	} else {
		available++
	}
	if files == 0 && b.opts.Folders {
		return lines
	}
	fileRows := available - folderRows
	title := fmt.Sprintf("Files (%d)", files)
	if b.opts.Folders {
		if files > fileRows {
			title = fmt.Sprintf("Files (%d of %d)", fileRows, files)
		}
		title += "  preview only"
	}
	lines = append(lines, " "+b.theme.Label.Render(title))
	if !b.opts.Folders {
		return b.navigation(lines, b.folders, files, fileRows, nameWidth, width)
	}
	for _, index := range b.files[:min(fileRows, files)] {
		e := b.preview[index]
		e.info.Wanted = false
		lines = append(lines, b.row(e, false, nameWidth, width))
	}
	return lines
}

// navigation draws a window of selectable rows around the cursor.
func (b Browser) navigation(lines []string, start, count, rows, nameWidth, width int) []string {
	top := max(start, min(b.cursor-rows/2, start+count-rows))
	for i := top; i < min(start+count, top+rows); i++ {
		lines = append(lines, b.row(b.entries[b.shown[i]], i == b.cursor, nameWidth, width))
	}
	return lines
}

// row draws an entry: the cursor, the mark of an entry that can be picked,
// the name, the kind and the summary.
func (b Browser) row(e browserEntry, selected bool, nameWidth, width int) string {
	cursor, mark := " ", " "
	if selected {
		cursor = ">"
	}
	if e.info.Wanted {
		mark = "*"
	}
	name := SanitizeLine(e.name)
	if e.dir {
		name += "/"
	}
	if b.opts.Folders && e.info.Kind == "" && e.info.Summary == "" {
		nameWidth = max(width-5, 1)
	}
	name = fit(ansi.Truncate(name, nameWidth, CutMark), nameWidth)
	kind := fit(ansi.Truncate(SanitizeLine(e.info.Kind), browserKindWidth, ""), browserKindWidth)
	room := max(width-4-nameWidth-1-browserKindWidth-2, 0)
	summary := ansi.Truncate(SanitizeLine(e.info.Summary), room, CutMark)

	text := ansi.Truncate(" "+cursor+mark+" "+name+" "+kind+" "+summary, width, "")
	switch {
	case selected:
		return b.theme.Title.Render(text)
	case b.dimmed(e):
		return b.theme.Muted.Render(text)
	}
	return text
}

// dimmed reports whether an entry is drawn with less weight: one that
// cannot be picked and leads nowhere.
func (b Browser) dimmed(e browserEntry) bool {
	return !e.info.Wanted && !e.dir
}

func (b Browser) status() string {
	switch {
	case b.hint != "":
		// a hint can have text in it that was typed
		return b.theme.Warn.Render(SanitizeLine(b.hint))
	case b.loading:
		return b.theme.Muted.Render("Reading the folder...")
	case b.err != "":
		return b.theme.Error.Render(SanitizeLine(b.err))
	}
	var status string
	switch {
	case b.opts.Folders:
		status = fmt.Sprintf("%s, %s", entryCount(len(b.entries)+b.more, "folder"), entryCount(len(b.preview)+b.extraFiles, "file"))
		if b.filter != "" {
			status += " total"
		}
	case b.unchecked > 0:
		status = fmt.Sprintf("%d unchecked, m to check more", b.unchecked)
	case b.filter != "" && b.opts.ShowAll:
		status = fmt.Sprintf("%d of %d entries", len(b.shown), len(b.entries)-b.hiddenCount)
	case len(b.shown) == 1:
		status = "1 entry"
	default:
		status = fmt.Sprintf("%d entries", len(b.shown))
	}
	if b.hiddenCount > 0 {
		if b.opts.Folders {
			status += fmt.Sprintf(" (%d hidden)", b.hiddenCount)
		} else {
			status += fmt.Sprintf(", %d hidden", b.hiddenCount)
		}
	}
	if n := b.more + b.extraFiles; n > 0 {
		status += fmt.Sprintf(", %d more are not listed", n)
	}
	return b.theme.Muted.Render(status)
}

func entryCount(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
