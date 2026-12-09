package certs

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
)

// The providers of the tests of the forms.
var (
	tokenRef  = provider.Ref{Manufacturer: "Acme", Model: "hsm"}
	twoStores = []provider.Info{
		{
			Ref:  provider.Ref{Manufacturer: "inmem"},
			Type: cryptoprov.ProviderTypeInMemory,
		},
		{
			Ref:  tokenRef,
			Type: cryptoprov.ProviderTypePKCS11,
		},
	}
)

func TestRequestsOfForms(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	values := form.Values{
		fieldCSRProfile: "/etc/profile.yaml",
		fieldKeyLabel:   "ca*",
		fieldWhere:      "1",
		fieldSAN:        " a.example.org, ,10.0.0.1 ,",
		fieldRequest:    "/in/request.csr",
		fieldCACert:     "/ca/ca.pem",
		fieldCAKey:      "/ca/ca.key",
		fieldCAConfig:   "/etc/ca.yaml",
		fieldProfile:    "server",
		fieldAIA:        " http://ca/:ISSUER_ID ",
		fieldOCSP:       "http://ocsp",
		fieldCRL:        "http://crl",
		fieldPemInfo:    choiceYes,
		fieldFolder:     dir,
		fieldName:       "out",
		fieldForce:      choiceYes,
	}
	out := filepath.Join(dir, "out")
	names := []string{"a.example.org", "10.0.0.1"}

	csr, err := csrRequest(values, twoStores)
	require.NoError(t, err)
	assert.Equal(t, ops.CreateCSRRequest{
		Provider:   tokenRef,
		CSRProfile: "/etc/profile.yaml",
		KeyLabel:   "ca*",
		SAN:        names,
		Output:     out,
		Force:      true,
	}, csr)

	root, err := rootRequest(values, twoStores)
	require.NoError(t, err)
	assert.Equal(t, ops.CreateRootRequest{
		Provider:   tokenRef,
		CSRProfile: "/etc/profile.yaml",
		KeyLabel:   "ca*",
		SAN:        names,
		CAConfig:   "/etc/ca.yaml",
		Profile:    "server",
		PemInfo:    true,
		Output:     out,
		Force:      true,
	}, root)

	sign, err := signRequest(values)
	require.NoError(t, err)
	assert.Equal(t, ops.SignCSRRequest{
		CSR:      "/in/request.csr",
		CACert:   "/ca/ca.pem",
		CAKey:    "/ca/ca.key",
		CAConfig: "/etc/ca.yaml",
		Profile:  "server",
		SAN:      names,
		AiaURL:   "http://ca/:ISSUER_ID",
		OcspURL:  "http://ocsp",
		CrlURL:   "http://crl",
		PemInfo:  true,
		Output:   out,
		Force:    true,
	}, sign)

	// the signature that follows a request signs the file that was
	// written, with the names the request has
	follow, err := followRequest(values)
	require.NoError(t, err)
	assert.Equal(t, ops.SignCSRRequest{
		CSR:      out + ops.ExtRequest,
		CACert:   "/ca/ca.pem",
		CAKey:    "/ca/ca.key",
		CAConfig: "/etc/ca.yaml",
		Profile:  "server",
		PemInfo:  true,
		Output:   out,
		Force:    true,
	}, follow)

	assert.Equal(t, []string{out + ops.ExtKey, out + ops.ExtCertificate}, written(values, ops.ExtKey, ops.ExtCertificate))

	t.Run("a key in a file", func(t *testing.T) {
		t.Parallel()
		plain := form.Values{
			fieldWhere:  wherePlain,
			fieldFolder: dir,
			fieldName:   "out",
		}
		req, err := csrRequest(plain, nil)
		require.NoError(t, err)
		assert.True(t, req.Plain)
		assert.Equal(t, provider.Ref{}, req.Provider)
		assert.Nil(t, req.SAN)
		assert.False(t, req.Force)
	})

	t.Run("a store that is not one of the list", func(t *testing.T) {
		t.Parallel()
		for _, where := range []string{"", "2", "-1", "one"} {
			other := form.Values{
				fieldWhere:  where,
				fieldFolder: dir,
				fieldName:   "out",
			}
			_, err := csrRequest(other, twoStores)
			require.ErrorContains(t, err, "the key store is not one of the list", where)
			_, err = rootRequest(other, twoStores)
			require.ErrorContains(t, err, "the key store is not one of the list", where)
		}
	})

	t.Run("no place for the files", func(t *testing.T) {
		t.Parallel()
		for _, missing := range []string{fieldFolder, fieldName} {
			other := form.Values{
				fieldWhere:  wherePlain,
				fieldFolder: dir,
				fieldName:   "out",
			}
			delete(other, missing)
			_, err := csrRequest(other, nil)
			require.ErrorIs(t, err, ops.ErrOutputRequired, missing)
			_, err = rootRequest(other, nil)
			require.ErrorIs(t, err, ops.ErrOutputRequired, missing)
			_, err = signRequest(other)
			require.ErrorIs(t, err, ops.ErrOutputRequired, missing)
			_, err = followRequest(other)
			require.ErrorIs(t, err, ops.ErrOutputRequired, missing)
			assert.Nil(t, written(other, ops.ExtKey), missing)
		}
	})
}

func TestProfileOptions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	assert.Equal(t, []form.Option{
		{Value: "root", Label: "root (CA): the root of the test hierarchy"},
		{Value: "server", Label: "server: a TLS server"},
	}, profileOptions(f.path(caConfigFile)))

	// without a file that has profiles, the choice says why it is empty
	assert.Equal(t, []form.Option{{Value: "", Label: noConfig}}, profileOptions(""))

	// a file that is not used says why, since the form does not get to
	// the review that would: the reason, without the path of the field
	// above
	reason := func(path string) string {
		options := profileOptions(path)
		require.Len(t, options, 1)
		assert.Empty(t, options[0].Value)
		assert.NotContains(t, options[0].Label, f.dir)
		require.True(t, strings.HasPrefix(options[0].Label, notRead), options[0].Label)
		return strings.TrimPrefix(options[0].Label, notRead)
	}
	assert.Contains(t, reason(f.path("missing.yaml")), "no such file")
	f.write("empty.yaml", "profiles: {}\n")
	assert.Contains(t, reason(f.path("empty.yaml")), "profiles")
	assert.NotEmpty(t, reason(f.path(rootProfile)))
	f.write("outside.yaml", "profiles:\n  leaf:\n    description: file:///no/such/file\n    expiry: 1h\n    usages:\n      - signing\n")
	assert.Equal(t, `the value "file:///no/such/file" is taken from another place than this file, which was not reviewed with it`,
		reason(f.path("outside.yaml")))

	f.write("plain.yaml", "profiles:\n  leaf:\n    expiry: 1h\n    usages:\n      - signing\n")
	assert.Equal(t, []form.Option{{Value: "leaf", Label: "leaf"}}, profileOptions(f.path("plain.yaml")))
}

func TestNames(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "inmem", storeName(twoStores[0]))
	assert.Equal(t, "Acme/hsm (pkcs11)", storeName(twoStores[1]))
	assert.Equal(t, "Acme", storeName(provider.Info{Ref: provider.Ref{Manufacturer: "Acme"}}))

	assert.Nil(t, splitNames(""))
	assert.Nil(t, splitNames(" , ,"))
	assert.Equal(t, []string{"a", "b c"}, splitNames("a, b c ,"))

	assert.Equal(t, "no", caText(false, 3))
	assert.Equal(t, "yes, with CAs below it", caText(true, noLimit))
	assert.Equal(t, "yes, with no CA below it", caText(true, 0))
	assert.Equal(t, "yes, with 2 CA below it", caText(true, 2))
}

// TestFormsRefuse leaves fields of the forms with values that a request
// cannot have: the form says what is wrong and stays.
func TestFormsRefuse(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()

	// a key without a label
	w = f.request(w, leafProfile, "", 0, "")
	require.Equal(t, stageForm, stageOf(w))
	assert.Contains(t, f.view(w), "a key needs a label")
	assert.True(t, w.(kit.Typist).Typing())
	assert.Contains(t, helps(w.Keys()), "esc leave")
	w, _ = f.press(w, "esc")
	require.Equal(t, stageMenu, stageOf(w))

	// files without a name, and with a name that has a folder
	w = f.request(w, leafProfile, "server", 0, "")
	assert.Contains(t, f.view(w), "the files need a name")
	w = f.line(w, filepath.Join("sub", "server"))
	assert.Contains(t, f.view(w), "a name, without a folder")
	w, _ = f.press(w, "esc")

	// a root with the certificate of a CA: the one that was used last
	f.write("ca.pem", "")
	f.store.Use(state.KindCertificate, f.path("ca.pem"))
	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	require.Equal(t, stageForm, stageOf(w))
	assert.Contains(t, f.view(w), "a certificate that signs itself has no CA")
	// the review page says it; esc goes back to the fields, and leaves
	w, _ = f.press(w, "esc", "esc")
	require.Equal(t, stageMenu, stageOf(w))

	// a signature without a request, and a certificate without the key
	// of its CA
	w, _ = f.press(w, "home", "down", "enter")
	require.Equal(t, stageForm, stageOf(w))
	w, _ = f.press(w, "tab", "tab", "tab", "tab")
	w = f.choose(w, profileServer)
	w, _ = f.press(w, "enter", "enter", "enter", "enter")
	w = f.choose(w, 0)
	w = f.output(w, "server")
	require.Equal(t, stageForm, stageOf(w))
	assert.Contains(t, f.view(w), "is required")

	// messages of other forms and prompts are not for this one
	w, _ = screentest.Drive(t, w,
		form.SubmittedMsg{ID: "keys/generate"},
		form.CancelledMsg{ID: "keys/generate"},
		form.SubmittedMsg{ID: requestID},
		kit.PromptCancelledMsg{},
		kit.PromptCancelledMsg{ID: promptPrefix + "1"},
		kit.PromptMsg{ID: promptPrefix + "1", Text: ops.ApprovalWord},
		savedMsg{},
	)
	require.Equal(t, stageForm, stageOf(w))
}
