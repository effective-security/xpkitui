package profiles

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// TestVariables changes the environment: it is not parallel. A file with
// variables is checked with their values, which the page says, and its text
// stays as it is.
func TestVariables(t *testing.T) {
	f := newFixture(t)
	f.write("variables.yaml", "common_name: ${XPKITUI_TEST_CN}\nnames:\n  - c: US\n    o: Acme\nkey:\n  algo: ECDSA\n  size: ${XPKITUI_TEST_SIZE}\n")
	w := f.opened("variables.yaml")
	m := w.(Model)
	assert.Len(t, m.checked.findings.Of(pkiconf.RuleVariable), 2)
	assert.Empty(t, m.variables())

	t.Setenv("XPKITUI_TEST_CN", "server.example.com")
	t.Setenv("XPKITUI_TEST_SIZE", "256")
	w, _ = f.press(w, "r")
	m = w.(Model)
	assert.Empty(t, m.checked.findings, "%v", m.checked.findings)
	view := f.view(w)
	assert.Contains(t, view, "with XPKITUI_TEST_CN=server.example.com, XPKITUI_TEST_SIZE=256")
	assert.Contains(t, view, "common_name: ${XPKITUI_TEST_CN}")
	assert.Equal(t, 256, m.checked.csr.Request.KeyRequest.Size())
}

// TestVariablesStay changes the environment: it is not parallel. The form
// shows the values, and writes only what was changed: a variable of another
// field stays in the file.
func TestVariablesStay(t *testing.T) {
	t.Setenv("XPKITUI_TEST_ORG", "Acme")
	f := newFixture(t)
	const content = "common_name: server.example.com\nnames:\n  - c: US\n    o: ${XPKITUI_TEST_ORG}\nkey:\n  algo: ECDSA\n  size: 256\n"
	f.write("variables.yaml", content)
	w := f.opened("variables.yaml")
	w, _ = f.press(w, "e")
	assert.Contains(t, f.view(w), "Acme")
	w = f.typed(w, ".test")
	w, texts := f.confirm(w)
	assert.Empty(t, texts)
	assert.Equal(t, strings.Replace(content, "example.com", "example.com.test", 1), string(w.(Model).content))
}
