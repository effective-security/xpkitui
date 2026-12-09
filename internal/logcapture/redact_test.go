package logcapture

import (
	"bytes"
	"encoding/json"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedactor(t *testing.T) {
	t.Parallel()
	var r Redactor

	line := []byte(`{"msg":"login with 4321-the-pin"}`)
	assert.Equal(t, string(line), string(r.Redact(line)), "nothing is registered")

	assert.False(t, r.Add(""), "an empty secret is not registered")
	assert.False(t, r.Add("123"), "a short text is in every line")
	assert.Equal(t, string(line), string(r.Redact(line)))

	assert.True(t, r.Add("4321-the-pin"))
	assert.True(t, r.Add("4321-the-pin"), "a secret can be registered twice")
	assert.JSONEq(t, `{"msg":"login with <redacted>"}`, string(r.Redact(line)))
	assert.Equal(t, "<redacted> and <redacted>", string(r.Redact([]byte("4321-the-pin and 4321-the-pin"))))
	assert.Equal(t, "no secret here", string(r.Redact([]byte("no secret here"))))
}

func TestRedactorEscaped(t *testing.T) {
	t.Parallel()
	// a secret with characters a JSON encoder writes differently
	const secret = `pa"ss\word<1>&`
	var r Redactor
	require.True(t, r.Add(secret))

	// as encoding/json writes it, with the escapes for HTML
	withHTML, err := json.Marshal(map[string]string{"pin": secret})
	require.NoError(t, err)
	assert.JSONEq(t, `{"pin":"<redacted>"}`, string(r.Redact(withHTML)))

	// and without them
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	require.NoError(t, enc.Encode(map[string]string{"pin": secret}))
	assert.JSONEq(t, `{"pin":"<redacted>"}`, string(r.Redact(b.Bytes())))

	// and as it is, in a line that is not JSON
	assert.Equal(t, "C_Login pin=<redacted>", string(r.Redact([]byte("C_Login pin="+secret))))
}

func TestRedactorLongestFirst(t *testing.T) {
	t.Parallel()
	var r Redactor
	require.True(t, r.Add("1234"))
	require.True(t, r.Add("12345678"))
	assert.Equal(t, "pin <redacted>.", string(r.Redact([]byte("pin 12345678."))), "the longer secret is replaced as a whole")
	assert.Equal(t, "pin <redacted>.", string(r.Redact([]byte("pin 1234."))))
}

func TestRedactorConcurrent(t *testing.T) {
	t.Parallel()
	var r Redactor
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			r.Add("secret-" + string(rune('a'+i)))
			for range 100 {
				r.Redact([]byte("a line with secret-a and secret-h"))
			}
		})
	}
	wg.Wait()
	assert.Equal(t, "<redacted> <redacted>", string(r.Redact([]byte("secret-a secret-h"))))
}
