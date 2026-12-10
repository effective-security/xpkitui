package providers

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/findings"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// opValidate is the title of the operation that checks a configuration.
const opValidate = "Validate the configuration"

// The texts of the check.
const (
	validateTitle = "Validation"
	// labelWidth is the column of the values of the review and of the
	// check, and contentIndent what the content of a file is indented by.
	labelWidth    = 22
	contentIndent = "     "
	// pageLines is what a page key scrolls by.
	pageLines = 10
)

var (
	validateKey = key.NewBinding(key.WithKeys("v"), key.WithHelp("v", "validate"))
	againKey    = key.NewBinding(key.WithKeys("v"), key.WithHelp("v", "validate again"))
	doneKey     = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back"))
)

// validatedMsg is the result of checking a configuration.
type validatedMsg struct {
	seq    int
	result *pkiconf.Validation
	err    error
	// shown says that the footer has the error already.
	shown bool
}

// source returns what the workspace opens, or has open: the configuration
// and the token configurations added to it.
func (m Model) source() provider.Source {
	config := m.store.Selected(state.KindCrypto)
	if m.session.open {
		config = m.session.config
	}
	return provider.Source{
		Config:     config,
		Additional: slices.Clone(m.additional),
	}
}

// validate starts the check of the configuration: its files, and what the
// providers answer when they are open. The providers may wait for a
// device: it is an operation.
func (m Model) validate() (kit.Workspace, tea.Cmd) {
	src := m.source()
	if src.Config == "" {
		return m, nil
	}
	manager, opts := m.manager, pkiconf.Options{Redact: m.redact}
	m.seq++
	seq := m.seq
	// the list says what runs
	m.stage, m.validation, m.scroll, m.busy = stageList, nil, 0, opValidate
	return m, kit.StartOperation(kit.Operation{
		Title: opValidate,
		Run: func(ctx context.Context) tea.Msg {
			result, err := pkiconf.Validate(ctx, src, manager.Session(), opts)
			return validatedMsg{seq: seq, result: result, err: err}
		},
		Failed: func(err error) tea.Msg {
			return validatedMsg{seq: seq, err: err, shown: true}
		},
	})
}

// validated takes the result of a check and shows it.
func (m Model) validated(msg validatedMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	switch {
	case msg.shown:
		return m, nil
	case msg.err != nil:
		return m, kit.NotifyError(msg.err)
	}
	m.stage, m.validation, m.scroll = stageFindings, msg.result, 0
	return m, nil
}

// findingsKey handles a key of the result of a check.
func (m Model) findingsKey(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	switch {
	case key.Matches(press, doneKey):
		m.stage, m.validation, m.scroll = stageList, nil, 0
		return m, nil
	case key.Matches(press, againKey):
		return m.validate()
	}
	m.scroll = scrolled(m.scroll, press, len(m.validationLines(m.width)), m.height)
	return m, nil
}

// scrolled returns the first line that is shown after a key, for a text
// of the given number of lines in a window of the given height.
func scrolled(top int, press tea.KeyPressMsg, lines, height int) int {
	switch press.String() {
	case "up":
		top--
	case "down":
		top++
	case "pgup":
		top -= pageLines
	case "pgdown":
		top += pageLines
	}
	return max(min(top, lines-height), 0)
}

// place is the file of a finding and its line; a finding about the
// in-memory provider has no file.
func place(f pkiconf.Finding) string {
	if f.File == provider.InMemory {
		return ""
	}
	return findings.Place(f)
}

// validationLines are the lines of the result of a check: the three
// levels, each with what it found.
func (m Model) validationLines(width int) []string {
	lines := []string{
		"",
		" " + m.theme.Title.Render(validateTitle),
		"",
	}
	v := m.validation
	if v == nil {
		return lines
	}
	config := v.Source.Config
	if config == provider.InMemory {
		config = memoryText
	}
	lines = append(lines, m.theme.ValueLine("Configuration", config, labelWidth, width))
	name := "Added tokens"
	for _, path := range v.Source.Additional {
		lines = append(lines, m.theme.ValueLine(name, path, labelWidth, width))
		name = ""
	}
	for _, report := range v.Reports {
		for _, token := range report.Tokens {
			if token.Location == v.Source.Config || token.Location == provider.InMemory ||
				slices.Contains(v.Source.Additional, token.Location) {
				continue
			}
			// a token configuration the crypto configuration names
			lines = append(lines, m.theme.ValueLine("Names", token.Location, labelWidth, width))
		}
	}
	lines = append(lines, "")

	level := func(l pkiconf.Level, title, clean string) {
		list := v.Findings.At(l)
		result := findings.Summary(m.theme, list)
		if len(list) == 0 && clean != "" {
			result = clean
		}
		lines = append(lines, " "+m.theme.Title.Render(title)+strings.Repeat(" ", max(labelWidth+2-len(title), 1))+result)
		lines = append(lines, findings.Lines(m.theme, list, width, place)...)
	}
	noFile := ""
	if len(v.Reports) == 0 {
		noFile = m.theme.Muted.Render("nothing to read: the provider in memory has no file")
	}
	level(pkiconf.LevelSyntax, "Syntax", noFile)
	level(pkiconf.LevelStatic, "Static rules", noFile)
	if v.Live == nil {
		lines = append(lines, " "+m.theme.Title.Render("Live")+strings.Repeat(" ", labelWidth-2)+
			m.theme.Muted.Render("not run: "+v.NotLive))
		lines = append(lines, "")
		lines = append(lines, m.theme.HintLines("The live level asks the providers for their tokens and for a page of their keys. Open the configuration, then validate again.", width)...)
		return lines
	}
	level(pkiconf.LevelLive, "Live", "")
	lines = append(lines, "")

	table := kit.Table{
		Theme: m.theme,
		Columns: []kit.Column{
			{Title: "Provider", Max: providerWidth},
			{Title: "Type", Width: 7},
			{Title: "Region", Width: 14},
			{Title: "Tokens", Width: 6},
			{Title: "Keys on the first page", Width: 24},
		},
		Cursor: -1,
	}
	for _, p := range v.Live.Providers {
		tokens, keys := "-", "-"
		if p.Info.HasTokens {
			tokens = strconv.Itoa(len(p.Tokens))
		}
		if p.ListsKeys {
			keys = strconv.Itoa(p.Keys)
			if p.More {
				keys += ", and more"
			}
		}
		table.Rows = append(table.Rows, []string{
			providerName(p.Info.Ref.Manufacturer, p.Info.Ref.Model),
			string(p.Info.Type),
			p.Info.Region,
			tokens,
			keys,
		})
	}
	lines = append(lines, strings.Split(table.View(width, len(table.Rows)+1), "\n")...)
	lines = append(lines, "")
	lines = append(lines, m.theme.HintLines(fmt.Sprintf("The providers were loaded and logged in to, and each was asked for its tokens and for up to %d keys. Nothing was changed.", pkiconf.LivePageSize), width)...)
	return lines
}
