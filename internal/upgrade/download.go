package upgrade

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/cockroachdb/errors"
)

// DownloadTimeout ends the download of one file of a release: the
// archive is tens of megabytes. The timeout of the settings ends each
// phase of a request before its body (connect, TLS, the header of the
// answer).
const DownloadTimeout = 10 * time.Minute

// mediaDownload is the type of a file of a release.
const mediaDownload = "application/octet-stream"

// ErrTooLarge is a file of a release that is larger than one is.
var ErrTooLarge = errors.New("larger than a file of a release")

// download writes the file of a release to w, at most limit bytes. The
// asset is the one GitHub described: its address must be one of HTTPS,
// or of the scheme of the API (a test server), and its size what the
// limit allows. An answer that is cut, or longer than the limit, is an
// error, after which what w has is not used.
func (c *Client) download(ctx context.Context, a Asset, w io.Writer, limit int64) error {
	if a.Size > limit {
		return errors.Wrapf(ErrTooLarge, "%q has %d bytes", a.Name, a.Size)
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != c.scheme {
		return errors.Newf("%q is not downloaded from %q: not an address of HTTPS", a.Name, a.URL)
	}
	ctx, cancel := context.WithTimeout(ctx, DownloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return errors.Wrapf(err, "download %q", a.Name)
	}
	req.Header.Set(headerAccept, mediaDownload)
	req.Header.Set(headerUserAgent, userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.Wrapf(err, "download %q", a.Name)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return errors.Wrapf(ErrRefused, "download %q: %d %s", a.Name, resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return errors.Wrapf(err, "download %q", a.Name)
	case n > limit:
		return errors.Wrapf(ErrTooLarge, "%q has more than %d bytes", a.Name, limit)
	}
	return nil
}
