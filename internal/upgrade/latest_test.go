package upgrade

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// latestPath is the path the API answers the latest release on.
const latestPath = "/repos/" + Repository + "/releases/latest"

// latestJSON is an answer of the API, with fields the program does not
// read.
const latestJSON = `{
  "url": "https://api.github.com/repos/effective-security/xpkitui/releases/1",
  "html_url": "https://github.com/effective-security/xpkitui/releases/tag/v0.1.40",
  "tag_name": "v0.1.40",
  "name": "xpkitui v0.1.40",
  "draft": false,
  "prerelease": false,
  "published_at": "2026-12-20T10:11:12Z",
  "assets": []
}`

// api is a server of the GitHub API that answers the latest release with
// status and body, and counts the requests.
func api(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.URL.Path != latestPath {
			http.NotFound(w, r)
			return
		}
		assert.Equal(t, mediaType, r.Header.Get(headerAccept))
		assert.Equal(t, apiVersion, r.Header.Get(headerAPIVersion))
		assert.Equal(t, userAgent, r.Header.Get(headerUserAgent))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &count
}

func TestLatest(t *testing.T) {
	t.Parallel()
	srv, count := api(t, http.StatusOK, latestJSON)
	c := NewClient(ClientOptions{API: srv.URL + "/"})
	assert.Zero(t, count.Load(), "a client sends nothing until it is asked")

	r, err := c.Latest(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "v0.1.40", r.Version)
	assert.Equal(t, time.Date(2026, 12, 20, 10, 11, 12, 0, time.UTC), r.Published)
	assert.Equal(t, "https://github.com/effective-security/xpkitui/releases/tag/v0.1.40", r.Page())
	assert.EqualValues(t, 1, count.Load())
}

func TestLatestRefused(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status int
		body   string
		want   error
		text   string
	}{
		{"no release", http.StatusNotFound, `{"message":"Not Found"}`, ErrNoRelease, "no release"},
		{"rate limit", http.StatusForbidden, `{"message":"API rate limit exceeded"}`, ErrRefused, "403 Forbidden: the limit of requests"},
		{"too many", http.StatusTooManyRequests, "", ErrRefused, "429 Too Many Requests"},
		{"server", http.StatusBadGateway, "\x1b[31mbad", ErrRefused, "502 Bad Gateway"},
		{"tag", http.StatusOK, `{"tag_name":"v0.1.40\u001b[31m"}`, ErrNotRelease, "the tag of the latest release"},
		{"no tag", http.StatusOK, `{}`, ErrNotRelease, "the tag of the latest release"},
		{"candidate", http.StatusOK, `{"tag_name":"v0.1.40-rc1"}`, ErrNotRelease, ""},
		{"draft", http.StatusOK, `{"tag_name":"v0.1.40","draft":true}`, nil, "a draft or a pre-release"},
		{"pre-release", http.StatusOK, `{"tag_name":"v0.1.40","prerelease":true}`, nil, "a draft or a pre-release"},
		{"not JSON", http.StatusOK, `<html>`, nil, "read the latest release"},
		{"too large", http.StatusOK, `{"tag_name":"v0.1.40","x":"` + strings.Repeat("x", maxAnswer) + `"}`, nil, "larger than"},
	}
	for _, c := range cases {
		srv, _ := api(t, c.status, c.body)
		_, err := NewClient(ClientOptions{API: srv.URL}).Latest(context.Background())
		require.Error(t, err, c.name)
		if c.want != nil {
			assert.ErrorIs(t, err, c.want, c.name)
		}
		assert.Contains(t, err.Error(), c.text, c.name)
		assert.NotContains(t, err.Error(), "\x1b", c.name)
	}
}

func TestLatestTimeout(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})
	start := time.Now()
	_, err := NewClient(ClientOptions{API: srv.URL, Timeout: 50 * time.Millisecond}).Latest(context.Background())
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second, "the timeout ends the request")

	// the context of the caller ends it too: esc in About
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = NewClient(ClientOptions{API: srv.URL}).Latest(ctx)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestLatestProxy(t *testing.T) {
	t.Parallel()
	// the proxy gets the request for the API, which it answers itself
	proxy, count := api(t, http.StatusOK, latestJSON)
	u, err := url.Parse(proxy.URL)
	require.NoError(t, err)
	r, err := NewClient(ClientOptions{API: "http://api.invalid", Proxy: u}).Latest(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "v0.1.40", r.Version)
	assert.EqualValues(t, 1, count.Load())
}

func TestRedirect(t *testing.T) {
	t.Parallel()
	target, count := api(t, http.StatusOK, latestJSON)
	moved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(moved.Close)
	r, err := NewClient(ClientOptions{API: moved.URL}).Latest(context.Background())
	require.NoError(t, err, "a redirect with the scheme of the request")
	assert.Equal(t, "v0.1.40", r.Version)
	assert.EqualValues(t, 1, count.Load())

	via := []*http.Request{httptest.NewRequest(http.MethodGet, "https://api.github.com/x", nil)}
	assert.NoError(t, safeRedirect(httptest.NewRequest(http.MethodGet, "https://objects.example/x", nil), via))
	err = safeRedirect(httptest.NewRequest(http.MethodGet, "http://objects.example/x", nil), via)
	assert.ErrorContains(t, err, "is not followed", "no downgrade to plain HTTP")
	many := make([]*http.Request, maxRedirects+1)
	for i := range many {
		many[i] = via[0]
	}
	assert.ErrorContains(t, safeRedirect(via[0], many), "redirects")
}

func TestCheck(t *testing.T) {
	t.Parallel()
	srv, _ := api(t, http.StatusOK, latestJSON)
	c := NewClient(ClientOptions{API: srv.URL})
	cases := []struct {
		build string
		newer bool
		text  string
	}{
		{"v0.1.33", true, "A newer release is out: v0.1.40, published 2026-12-20; this is v0.1.33."},
		{"v0.1.40", false, "This is the latest release, v0.1.40, published 2026-12-20."},
		{"v0.1.41", false, "This build (v0.1.41) is newer than the latest release, v0.1.40, published 2026-12-20."},
		{"devel-202f826b9dd5", false, "This build (devel-202f826b9dd5) is not a release; the latest release is v0.1.40, published 2026-12-20."},
	}
	for _, cs := range cases {
		s, err := Check(context.Background(), c, cs.build)
		require.NoError(t, err, cs.build)
		assert.Equal(t, cs.newer, s.Newer(), cs.build)
		assert.Equal(t, cs.text, s.Text(), cs.build)
	}

	unpublished := &Status{Build: "v0.1.33", Latest: &Release{Version: "v0.1.33"}}
	assert.Equal(t, "This is the latest release, v0.1.33.", unpublished.Text(), "no date when GitHub gave none")

	down, _ := api(t, http.StatusNotFound, "")
	_, err := Check(context.Background(), NewClient(ClientOptions{API: down.URL}), "v0.1.33")
	assert.ErrorIs(t, err, ErrNoRelease)
}
