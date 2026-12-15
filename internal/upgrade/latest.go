package upgrade

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
)

// The place of the releases.
const (
	// Repository is the repository of xpkitui on GitHub.
	Repository = "effective-security/xpkitui"
	// DefaultAPI is the address of the GitHub API.
	DefaultAPI = "https://api.github.com"
	// pagesURL is the address of the pages of the releases on GitHub.
	pagesURL = "https://github.com/" + Repository + "/releases/tag/"
)

// DefaultTimeout ends a request when the settings name no timeout.
const DefaultTimeout = 10 * time.Second

// The headers of a request to the API, as GitHub documents them.
const (
	headerAccept     = "Accept"
	headerAPIVersion = "X-GitHub-Api-Version"
	headerUserAgent  = "User-Agent"
	mediaType        = "application/vnd.github+json"
	apiVersion       = "2022-11-28"
	userAgent        = "xpkitui"
)

// maxAnswer is the size of an answer of the API that is read at most: the
// latest release is a few kilobytes.
const maxAnswer = 1 << 20

// maxRedirects is the number of redirects of a request that are followed.
const maxRedirects = 5

var (
	// ErrNoRelease is the answer of a repository without a published
	// release.
	ErrNoRelease = errors.New("no release of xpkitui is published")
	// ErrRefused is an answer of GitHub that is not the release.
	ErrRefused = errors.New("GitHub refused the request")
)

// Release is a published release of xpkitui.
type Release struct {
	// Version is its tag: "v0.1.33".
	Version string
	// Published is when it was published; zero when GitHub did not say.
	Published time.Time
	// Assets are its files: the archives, the checksum file and its
	// signature.
	Assets []Asset
}

// Asset is a file of a release.
type Asset struct {
	// Name is the name of the file, URL where it is downloaded and Size
	// its size, as GitHub says. They are text of GitHub: what a file is,
	// is checked by its digest and the signature of the checksum file.
	Name string
	URL  string
	Size int64
}

// Asset returns the file of the release with the name.
func (r *Release) Asset(name string) (Asset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return Asset{}, false
}

// Page returns the address of the page of the release on GitHub.
func (r *Release) Page() string {
	return ReleasePage(r.Version)
}

// ReleasePage returns the address of the page of the release of a tag on
// GitHub.
func ReleasePage(tag string) string {
	return pagesURL + tag
}

// ClientOptions are the settings of the requests of a Client.
type ClientOptions struct {
	// API is the address of the GitHub API; DefaultAPI when empty. A test
	// gives the address of its server.
	API string
	// Proxy is the proxy of the requests; the one of the environment
	// (HTTPS_PROXY, NO_PROXY) when nil.
	Proxy *url.URL
	// Timeout ends a request; DefaultTimeout when zero.
	Timeout time.Duration
}

// Client asks GitHub for the releases of xpkitui. Making one sends
// nothing: a request is made by a call of its methods only.
type Client struct {
	api string
	// scheme is the scheme of the API: a file of a release is downloaded
	// with HTTPS, or with the scheme of a test server.
	scheme  string
	timeout time.Duration
	http    *http.Client
}

// NewClient returns a client with the settings of opts.
func NewClient(opts ClientOptions) *Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     true,
	}
	if opts.Proxy != nil {
		transport.Proxy = http.ProxyURL(opts.Proxy)
	}
	api := strings.TrimSuffix(opts.API, "/")
	if api == "" {
		api = DefaultAPI
	}
	scheme, _, _ := strings.Cut(api, ":")
	return &Client{
		api:     api,
		scheme:  scheme,
		timeout: timeout,
		// the time of a whole request is the context's, which a call
		// gives (Latest: the timeout); the transport ends each of its
		// phases after the timeout
		http: &http.Client{
			Transport:     transport,
			CheckRedirect: safeRedirect,
		},
	}
}

// safeRedirect follows a redirect to HTTPS, or to the scheme of the
// request (a test server has no TLS), and no other: an answer is not
// downgraded to plain HTTP.
func safeRedirect(next *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return errors.Newf("more than %d redirects", maxRedirects)
	}
	if next.URL.Scheme != "https" && next.URL.Scheme != via[0].URL.Scheme {
		return errors.Newf("a redirect to %q is not followed", next.URL.Redacted())
	}
	return nil
}

// latestAnswer is what the API says of the latest release.
type latestAnswer struct {
	TagName     string    `json:"tag_name"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

// Latest asks GitHub for the latest release: the one GitHub marks so,
// which is never a draft or a pre-release.
func (c *Client) Latest(ctx context.Context) (*Release, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	// a check is one request: its connection is not kept for another
	defer c.http.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.api+"/repos/"+Repository+"/releases/latest", nil)
	if err != nil {
		return nil, errors.WithMessage(err, "the address of the GitHub API")
	}
	req.Header.Set(headerAccept, mediaType)
	req.Header.Set(headerAPIVersion, apiVersion)
	req.Header.Set(headerUserAgent, userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.WithMessage(err, "ask GitHub for the latest release")
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errors.WithStack(ErrNoRelease)
	case http.StatusForbidden, http.StatusTooManyRequests:
		// GitHub limits the requests without a token of an address
		return nil, errors.Wrapf(ErrRefused, "%d %s: the limit of requests may be reached, try again later",
			resp.StatusCode, http.StatusText(resp.StatusCode))
	default:
		return nil, errors.Wrapf(ErrRefused, "%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, errors.WithMessage(err, "read the latest release")
	}
	if len(body) > maxAnswer {
		return nil, errors.Newf("the answer of GitHub is larger than %d bytes", maxAnswer)
	}
	var answer latestAnswer
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, errors.WithMessage(err, "read the latest release")
	}
	if answer.Draft || answer.Prerelease {
		return nil, errors.Newf("the latest release %q is a draft or a pre-release", answer.TagName)
	}
	tag, err := ReleaseVersion(answer.TagName)
	if err != nil {
		return nil, errors.WithMessage(err, "the tag of the latest release")
	}
	r := &Release{
		Version:   tag,
		Published: answer.PublishedAt,
	}
	for _, a := range answer.Assets {
		r.Assets = append(r.Assets, Asset{
			Name: a.Name,
			URL:  a.URL,
			Size: a.Size,
		})
	}
	return r, nil
}
