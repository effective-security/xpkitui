package keys

import (
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
)

func TestFilterRequest(t *testing.T) {
	t.Parallel()
	tokens := []cryptoprov.TokenInfo{
		{Label: "ceremony", Serial: "0001"},
		{Label: "backup", Serial: "0002"},
	}

	req, err := filterRequest(form.Values{}, tokens)
	require.NoError(t, err)
	assert.Equal(t, ops.ListKeysRequest{}, req, "an empty form is the listing of hsm-tool without flags")

	req, err = filterRequest(form.Values{
		fieldPrefix: "ca_",
		fieldLabel:  "ca_root",
		fieldTypes:  certutil.KeyTypeMLDSA,
		fieldUsage:  usageSign,
		fieldStates: string(cryptoprov.KeyStateDisabled),
		fieldTags:   " env = prod , owner=pki,, empty= ",
		fieldLimit:  " 25 ",
		fieldToken:  "1",
	}, tokens)
	require.NoError(t, err)
	assert.Equal(t, ops.ListKeysRequest{
		Token:  ops.TokenRef{Label: "backup", Serial: "0002"},
		Prefix: "ca_",
		Label:  "ca_root",
		Usage:  usageSign,
		Types:  []string{certutil.KeyTypeMLDSA},
		Tags: map[string]string{
			"env":   "prod",
			"owner": "pki",
			"empty": "",
		},
		States:   []string{string(cryptoprov.KeyStateDisabled)},
		PageSize: 25,
	}, req)
	require.NoError(t, req.Validate())

	req, err = filterRequest(form.Values{fieldTypes: typesAll, fieldStates: ops.StateAll}, nil)
	require.NoError(t, err)
	assert.True(t, req.AllTypes)
	assert.Empty(t, req.Types)
	assert.Equal(t, []string{ops.StateAll}, req.States)

	for name, tc := range map[string]struct {
		values form.Values
		want   string
	}{
		"a tag without a value":  {form.Values{fieldTags: "env"}, `a tag is written name=value: "env"`},
		"a tag without a name":   {form.Values{fieldTags: "a=b, =c"}, `a tag is written name=value: "=c"`},
		"a limit that is text":   {form.Values{fieldLimit: "many"}, `the number of keys on a page is not a number above zero: "many"`},
		"a limit of zero":        {form.Values{fieldLimit: "0"}, `the number of keys on a page is not a number above zero: "0"`},
		"a limit below zero":     {form.Values{fieldLimit: "-3"}, `the number of keys on a page is not a number above zero: "-3"`},
		"a token that is text":   {form.Values{fieldToken: "second"}, `the token is not one of the list: "second"`},
		"a token after the last": {form.Values{fieldToken: "2"}, `the token is not one of the list: "2"`},
		"a token before the 1st": {form.Values{fieldToken: "-1"}, `the token is not one of the list: "-1"`},
	} {
		_, err := filterRequest(tc.values, tokens)
		require.Error(t, err, name)
		assert.Equal(t, tc.want, err.Error(), name)
	}
}

func TestGenerateRequest(t *testing.T) {
	t.Parallel()
	ref := provider.Ref{Manufacturer: "SoftHSM", Model: "ceremony"}

	req, err := generateRequest(form.Values{
		fieldName:    "ca_root",
		fieldAlgo:    certutil.KeyTypeECDSA,
		fieldSize:    "384",
		fieldPurpose: purposeSign,
		fieldFolder:  "/work",
		fieldFile:    "root.uri",
		fieldForce:   forceYes,
	}, ref)
	require.NoError(t, err)
	assert.Equal(t, ops.GenerateKeyRequest{
		Provider: ref,
		Label:    "ca_root",
		Algo:     certutil.KeyTypeECDSA,
		Size:     384,
		Purpose:  csr.SigningKey,
		Output:   filepath.Join("/work", "root.uri"),
		Force:    true,
	}, req)

	// a folder alone names no file
	req, err = generateRequest(form.Values{
		fieldName:    "wrap",
		fieldAlgo:    certutil.KeyTypeRSA,
		fieldSize:    "3072",
		fieldPurpose: purposeCrypt,
		fieldWhere:   wherePlain,
		fieldFolder:  "/work",
	}, ref)
	require.NoError(t, err)
	assert.True(t, req.Plain)
	assert.Equal(t, csr.EncryptionKey, req.Purpose)
	assert.Empty(t, req.Output)
	assert.False(t, req.Force)

	for name, tc := range map[string]struct {
		values form.Values
		want   string
	}{
		"no size":           {form.Values{fieldPurpose: purposeSign}, `the size of the key is not a number: ""`},
		"a size of text":    {form.Values{fieldSize: "big", fieldPurpose: purposeSign}, `the size of the key is not a number: "big"`},
		"no purpose":        {form.Values{fieldSize: "256"}, "purpose"},
		"a file, no folder": {form.Values{fieldSize: "256", fieldPurpose: purposeSign, fieldFile: "k.pem"}, "the output file needs a folder"},
	} {
		_, err := generateRequest(tc.values, ref)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
	}
}

func TestNames(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "2048 bits", sizeName(certutil.KeyTypeRSA, 2048))
	assert.Equal(t, "P-384", sizeName(certutil.KeyTypeECDSA, 384))
	assert.Equal(t, "ML-DSA-87", sizeName(certutil.KeyTypeMLDSA, 87))
	assert.Equal(t, "128", sizeName("AES", 128))

	assert.Equal(t, "ceremony (serial 0001)", tokenName(cryptoprov.TokenInfo{Label: "ceremony", Serial: "0001"}))
	assert.Equal(t, "ceremony", tokenName(cryptoprov.TokenInfo{Label: "ceremony", SlotID: 4}))
	assert.Equal(t, "slot 4 (serial 0001)", tokenName(cryptoprov.TokenInfo{SlotID: 4, Serial: "0001"}))
	assert.Equal(t, "slot 0", tokenName(cryptoprov.TokenInfo{}))

	assert.Equal(t, "SoftHSM/ceremony", providerName(provider.Ref{Manufacturer: "SoftHSM", Model: "ceremony"}))
	assert.Equal(t, "inmem", providerName(provider.Ref{Manufacturer: "inmem"}))

	assert.Equal(t, "a=1\nb=\nc=3", pairs(map[string]string{"c": "3", "a": "1", "b": ""}))
	assert.Empty(t, pairs(nil))
}

// TestSubmittedElsewhere checks what the workspace does with the values of
// a form that is not on its screen, and with values its form did not
// check.
func TestSubmittedElsewhere(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	w := f.workspace()
	before := w.(Model).seq

	// the forms are not open
	for _, id := range []string{filterID, generateID, "providers/pin"} {
		next, out := screentest.Drive(t, w, form.SubmittedMsg{ID: id, Values: form.Values{fieldSize: "256"}}, form.CancelledMsg{ID: id})
		assert.Empty(t, out, id)
		assert.Equal(t, before, next.(Model).seq, id)
		assert.Equal(t, stageList, stageOf(next), id)
	}

	// the form of another workspace ends while a form of this one is open
	open, _ := f.press(w, "f")
	next, out := screentest.Drive(t, open, form.CancelledMsg{ID: generateID}, form.SubmittedMsg{ID: generateID})
	assert.Empty(t, out)
	assert.Equal(t, stageFilter, stageOf(next))

	// values that the form would have refused start nothing
	next, out = screentest.Drive(t, open, form.SubmittedMsg{ID: filterID, Values: form.Values{fieldLimit: "many"}})
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	assert.Equal(t, stageList, stageOf(next))
	assert.Equal(t, before, next.(Model).seq)

	open, _ = f.press(w, "g")
	next, out = screentest.Drive(t, open, form.SubmittedMsg{ID: generateID, Values: form.Values{fieldSize: "big"}})
	notices, failed = screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	assert.Equal(t, stageList, stageOf(next))
	assert.Equal(t, before, next.(Model).seq)

	// nothing is described when no key is
	assert.Nil(t, w.(Model).lines(viewWidth))
	assert.Empty(t, w.(Model).detailName())
}
