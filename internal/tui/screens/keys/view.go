package keys

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The sizes of the screen.
const (
	// nameWidth is the width of the column with the names of the values.
	nameWidth = 12
	// headLines are the lines above the table of the list, and footLines
	// the lines under it.
	headLines = 4
	footLines = 3
	// busyLines are the lines that say what runs.
	busyLines = 2
	// pageHead and pageFoot are the lines above and under a description
	// or a result.
	pageHead = 3
	pageFoot = 2
)

// notRead is drawn in place of what is read when it is asked for.
const notRead = "not read"

// View draws the workspace.
func (m Model) View(width, height int) string {
	var lines []string
	switch m.stage {
	case stageFilter, stageGenerate:
		return m.form.View()
	case stageDetail, stageResult:
		lines = m.pageView(width, height)
	case stageDestroy:
		lines = m.destroyView(width)
	default:
		lines = m.listView(width, height)
	}
	if m.busy != "" {
		lines = append(lines, "", " "+m.theme.Progress(m.busy))
	}
	return strings.Join(lines, "\n")
}

// tableHeight is the number of lines the table of the list has in a body
// of the given height.
func (m Model) tableHeight(height int) int {
	rest := height - headLines - footLines
	if m.busy != "" {
		rest -= busyLines
	}
	return max(rest, 2)
}

// window is the number of lines of a description or a result that a body
// of the given height shows.
func (m Model) window(height int) int {
	rest := height - pageHead - pageFoot
	if m.busy != "" {
		rest -= busyLines
	}
	return max(rest, 1)
}

// keyType is the type of a key with its size: "ML-DSA 65".
func keyType(k cryptoprov.KeyInfo) string {
	if k.Size == 0 {
		return k.Type
	}
	return strings.TrimSpace(k.Type + " " + strconv.Itoa(k.Size))
}

// listView is a page of the keys, with the filter above it.
func (m Model) listView(width, height int) []string {
	info, ok := m.info()
	if !ok {
		return m.theme.NeedProvider(title)
	}

	head := " " + m.theme.Label.Render("Provider") + " " + kit.SanitizeLine(providerName(info.Ref)) + " (" + string(info.Type) + ")"
	if len(m.infos) > 1 {
		head += " " + strconv.Itoa(m.current+1) + "/" + strconv.Itoa(len(m.infos))
	}
	if m.token.Label != "" || m.token.Serial != "" {
		head += "   " + m.theme.Label.Render("Token") + " " + kit.SanitizeLine(tokenName(m.token))
	}
	filter := " " + m.theme.Label.Render("Filter") + " " + kit.SanitizeLine(m.filter.Summary())
	if m.stage == stagePrefix {
		filter = " " + m.theme.Label.Render("Label starts with") + " " + kit.SanitizeLine(m.typed) + "_"
	}
	// the texts have their styles: they are cut, not sanitized again
	lines := []string{"", ansi.Truncate(head, max(width, 0), ""), ansi.Truncate(filter, max(width, 0), ""), ""}

	switch {
	case m.problem != "":
		lines = append(lines, " "+m.theme.Error.Render("The keys were not listed."))
		lines = append(lines, m.theme.ValueLines("Reason", m.problem, nameWidth, width)...)
		return append(lines, "", " "+m.theme.Key.Render("r")+" lists them again.")
	case !m.loaded:
		return append(lines, m.theme.HintLines("The keys are not listed yet. "+m.theme.Key.Render("r")+" lists them.", width)...)
	}

	table := kit.Table{
		Theme: m.theme,
		Columns: []kit.Column{
			{Title: "ID", Width: 20},
			{Title: "Label", Max: 48},
			{Title: "Type", Width: 7},
			{Title: "Size", Width: 5},
			{Title: "Usage", Width: 12},
			{Title: "State", Width: 16},
		},
		Cursor: m.cursor,
	}
	for _, k := range m.keys {
		size := ""
		if k.Size != 0 {
			size = strconv.Itoa(k.Size)
		}
		table.Rows = append(table.Rows, []string{
			k.ID,
			k.Label,
			k.Type,
			size,
			k.Usage.String(),
			string(k.State),
		})
	}
	rows := m.tableHeight(height)
	body := strings.Split(table.View(width, rows), "\n")
	for len(body) < rows {
		body = append(body, "")
	}
	lines = append(lines, body...)

	lines = append(lines, "")
	if k, ok := m.selected(); ok {
		lines = append(lines, m.theme.ValueLine("ID", k.ID, 4, width))
	} else {
		empty := " " + m.theme.Muted.Render("No key passes the filter.")
		if m.stage == stageList && m.busy == "" {
			empty += "  " + m.theme.Key.Render("f") + " change filter    " + m.theme.Key.Render("g") + " generate key"
		}
		lines = append(lines, empty)
	}
	status := m.theme.Muted.Render("Page " + strconv.Itoa(m.page+1) + ", " + strconv.Itoa(len(m.keys)) + " keys.")
	if m.next != "" {
		status += " " + m.theme.Key.Render("n") + " reads the next page."
	}
	return append(lines, " "+status)
}

// lines are the lines of the description of a key or of the result of a
// generation, for a body of the given width.
func (m Model) lines(width int) []string {
	switch {
	case m.stage == stageResult && m.result != nil:
		return m.resultLines(width)
	case m.detail != nil:
		return m.detailLines(width)
	}
	return nil
}

// pageView is a description or a result: a text that scrolls under its
// title.
func (m Model) pageView(width, height int) []string {
	head := "Key " + kit.SanitizeLine(m.detailName())
	if m.stage == stageResult {
		head = "The key was generated"
	}
	all := m.lines(width)
	shown, top := kit.Scroll(all, m.scroll, m.window(height))
	lines := []string{"", " " + m.theme.Title.Render(head), ""}
	lines = append(lines, shown...)
	foot := ""
	if len(shown) < len(all) {
		foot = "Lines " + strconv.Itoa(top+1) + " to " + strconv.Itoa(top+len(shown)) + " of " + strconv.Itoa(len(all)) + ". up and down scroll."
	}
	return append(lines, "", " "+m.theme.Muted.Render(foot))
}

// detailName is the name of the key that is described.
func (m Model) detailName() string {
	if m.detail == nil {
		return ""
	}
	return ops.Confirmation(&m.detail.Key)
}

// pairs draws a set of names with values, sorted by name.
func pairs(set map[string]string) string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(set)) {
		out = append(out, name+"="+set[name])
	}
	return strings.Join(out, "\n")
}

// detailLines describes a key: what the provider told about it.
func (m Model) detailLines(width int) []string {
	k := m.detail.Key
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, nameWidth, width)
	}
	var lines []string
	lines = append(lines, value("ID", k.ID)...)
	if k.Name != "" {
		lines = append(lines, value("Name", k.Name)...)
	}
	lines = append(lines, value("Label", k.Label)...)
	lines = append(lines, value("Type", keyType(k))...)
	lines = append(lines, value("Usage", k.Usage.String())...)
	lines = append(lines, value("State", string(k.State))...)
	if k.Class != "" {
		lines = append(lines, value("Class", k.Class)...)
	}
	if k.CreationTime != nil {
		lines = append(lines, value("Created", k.CreationTime.UTC().Format(time.RFC3339))...)
	}
	if k.CurrentVersionID != "" {
		lines = append(lines, value("Version", k.CurrentVersionID)...)
	}
	if name := tokenName(m.detail.Token); m.detail.Token.Label != "" || m.detail.Token.Serial != "" {
		lines = append(lines, value("Token", name)...)
	}
	if m.detail.URI != "" {
		lines = append(lines, value("URI", m.detail.URI)...)
	}
	if len(k.Meta) > 0 {
		lines = append(lines, value("Meta", pairs(k.Meta))...)
	}
	if m.tags {
		lines = append(lines, value("Tags", pairs(k.Tags))...)
	} else {
		lines = append(lines, m.theme.ValueLine("Tags", notRead+":", nameWidth, width)+" "+m.theme.Key.Render("t")+" reads them")
	}
	if m.public {
		lines = append(lines, value("Public key", strings.TrimSpace(k.PublicKey))...)
	} else {
		lines = append(lines, m.theme.ValueLine("Public key", notRead+":", nameWidth, width)+" "+m.theme.Key.Render("p")+" reads it")
	}
	return lines
}

// resultLines describes the key that was generated.
func (m Model) resultLines(width int) []string {
	r := m.result
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, nameWidth, width)
	}
	var lines []string
	if m.failure != "" {
		lines = append(lines, " "+m.theme.Error.Render("The key exists, and what followed failed."))
		lines = append(lines, value("Reason", m.failure)...)
		lines = append(lines, "")
	}
	lines = append(lines, value("Key ID", r.KeyID)...)
	lines = append(lines, value("Label", r.Label)...)
	if r.Plain {
		lines = append(lines, value("Kept in", "a file, in plain: no token has the key")...)
	} else {
		lines = append(lines, value("Kept in", providerName(r.Provider))...)
	}
	if r.URI != "" {
		lines = append(lines, value("URI", r.URI)...)
	}
	if r.Output != "" {
		what := "the URI of the key"
		if r.Plain {
			what = "the private key, in plain"
		}
		lines = append(lines, value("Written", r.Output)...)
		lines = append(lines, value("", what+"; only the owner of the file reads it")...)
	}
	if r.Public != "" {
		lines = append(lines, value("Public key", strings.TrimSpace(r.Public))...)
	}
	return lines
}

// destroyView asks for the label of the key that is destroyed.
func (m Model) destroyView(width int) []string {
	k := m.victim
	what := "label"
	if k.Label == "" {
		what = "ID"
	}
	lines := []string{"", " " + m.theme.Error.Render("Destroy this key?"), ""}
	lines = append(lines, m.theme.ValueLines("ID", k.ID, nameWidth, width)...)
	lines = append(lines, m.theme.ValueLines("Label", k.Label, nameWidth, width)...)
	lines = append(lines, m.theme.ValueLines("Type", keyType(k), nameWidth, width)...)
	if info, ok := m.info(); ok {
		lines = append(lines, m.theme.ValueLines("Provider", providerName(info.Ref), nameWidth, width)...)
	}
	lines = append(lines, "")
	lines = append(lines, m.theme.HintLines("A key that is destroyed cannot be brought back, and nothing it signed can be signed again. Type the "+what+" of the key to destroy it.", width)...)
	return append(lines, "", " > "+kit.SanitizeLine(m.typed)+"_")
}
