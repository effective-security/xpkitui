package upgradetest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"

	"github.com/effective-security/xpkitui/internal/release"
)

// The names of the files of a release.
const (
	binaryName = "xpkitui"
	// LatestPath is where the API answers the latest release.
	LatestPath = "/repos/effective-security/xpkitui/releases/latest"
	// downloadPath is where the server has the files of the release.
	downloadPath = "/download/"
)

// Signer signs checksum files with a key of the test, as minisign -S
// does in its default format.
type Signer struct {
	id   [8]byte
	priv ed25519.PrivateKey
	// Key is the public key, which verifies what Sign signs.
	Key release.PublicKey
}

// NewSigner makes a key pair.
func NewSigner(t testing.TB) *Signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	s := &Signer{priv: priv}
	_, err = rand.Read(s.id[:])
	require.NoError(t, err)
	raw := append([]byte("Ed"), s.id[:]...)
	s.Key, err = release.ParsePublicKey([]byte(base64.StdEncoding.EncodeToString(append(raw, pub...))))
	require.NoError(t, err)
	return s
}

// Sign returns the signature of message with the trusted comment.
func (s *Signer) Sign(message []byte, comment string) []byte {
	digest := blake2b.Sum512(message)
	sig := ed25519.Sign(s.priv, digest[:])
	global := ed25519.Sign(s.priv, append(slices.Clone(sig), comment...))
	raw := append(append([]byte("ED"), s.id[:]...), sig...)
	return []byte("untrusted comment: signature of the test\n" +
		base64.StdEncoding.EncodeToString(raw) + "\n" +
		"trusted comment: " + comment + "\n" +
		base64.StdEncoding.EncodeToString(global) + "\n")
}

// Binary returns a binary that reports version as xpkitui --version
// does: a script of the shell.
func Binary(version string) []byte {
	return []byte("#!/bin/sh\necho " + version + "\n")
}

// ArchiveName is the name of the archive of a version for a platform.
func ArchiveName(version, platform string) string {
	return binaryName + "_" + version + "_" + platform + ".tar.gz"
}

// Entry is a file of an archive.
type Entry struct {
	Name    string
	Content []byte
	// Type is the type of the entry: tar.TypeReg when zero.
	Type byte
	// Link is the target of a link.
	Link string
}

// Archive returns a tar.gz with the entries.
func Archive(t testing.TB, entries ...Entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{
			Name:     e.Name,
			Mode:     0o755,
			Size:     int64(len(e.Content)),
			Typeflag: e.Type,
			Linkname: e.Link,
		}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		require.NoError(t, tw.WriteHeader(h))
		if h.Typeflag == tar.TypeReg {
			_, err := tw.Write(e.Content)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// ReleaseArchive returns the archive of a version for a platform as make
// release builds it: a folder with the binary, LICENSE and README.md.
func ReleaseArchive(t testing.TB, version, platform string, binary []byte) []byte {
	t.Helper()
	dir := strings.TrimSuffix(ArchiveName(version, platform), ".tar.gz") + "/"
	return Archive(t,
		Entry{Name: dir, Type: tar.TypeDir},
		Entry{Name: dir + binaryName, Content: binary},
		Entry{Name: dir + "LICENSE", Content: []byte("MIT\n")},
		Entry{Name: dir + "README.md", Content: []byte("# xpkitui\n")},
	)
}

// Checksums returns the checksum file of the files, in the format of
// sha256sum, in the order of their names.
func Checksums(files map[string][]byte) []byte {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(files)) {
		sum := sha256.Sum256(files[name])
		b.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	}
	return []byte(b.String())
}

// Files are the files of a release by their names.
type Files map[string][]byte

// Release returns the files of a release of version: the archive of each
// platform with the binary, checksums.txt and its signature, with the
// trusted comment "xpkitui <version>".
func Release(t testing.TB, s *Signer, version string, binary []byte, platforms ...string) Files {
	t.Helper()
	archives := map[string][]byte{}
	for _, p := range platforms {
		archives[ArchiveName(version, p)] = ReleaseArchive(t, version, p, binary)
	}
	files := Files(maps.Clone(archives))
	files[release.ChecksumsFile] = Checksums(archives)
	files[release.SignatureFile] = s.Sign(files[release.ChecksumsFile], "xpkitui "+version)
	return files
}

// Server is a GitHub with one release, whose files it serves.
type Server struct {
	*httptest.Server
	// Downloads counts the requests for a file of the release.
	Downloads atomic.Int32
	opts      Options
}

// Options are what the server serves.
type Options struct {
	// Tag is the tag of the latest release.
	Tag string
	// Files are its files.
	Files Files
	// Cut is the name of a file that is cut in the middle: the server
	// sends half of it and closes the connection.
	Cut string
	// Sizes are the sizes the API says the files have, where they are not
	// their own.
	Sizes map[string]int64
	// Mirror sends a request for a file to a server of another host, as
	// GitHub redirects a download.
	Mirror bool
	// Stall is the name of a file of which the server sends half, and
	// then nothing until the request ends; Stalled is closed when the
	// half was sent.
	Stall   string
	Stalled chan struct{}
}

// NewServer starts a server with the release of opts. It is closed when
// the test ends.
func NewServer(t testing.TB, opts Options) *Server {
	t.Helper()
	s := &Server{opts: opts}
	files := func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, downloadPath) {
			return false
		}
		s.Downloads.Add(1)
		s.download(w, r, strings.TrimPrefix(r.URL.Path, downloadPath))
		return true
	}
	var mirror *httptest.Server
	if opts.Mirror {
		mirror = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !files(w, r) {
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(mirror.Close)
	}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == LatestPath:
			s.latest(w)
		case mirror != nil && strings.HasPrefix(r.URL.Path, downloadPath):
			http.Redirect(w, r, mirror.URL+r.URL.Path, http.StatusFound)
		case files(w, r):
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// asset is a file of a release as the API describes it.
type asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

func (s *Server) latest(w http.ResponseWriter) {
	answer := struct {
		TagName     string  `json:"tag_name"`
		PublishedAt string  `json:"published_at"`
		Assets      []asset `json:"assets"`
	}{
		TagName:     s.opts.Tag,
		PublishedAt: "2026-12-20T10:11:12Z",
		Assets:      []asset{},
	}
	for name, content := range s.opts.Files {
		size, ok := s.opts.Sizes[name]
		if !ok {
			size = int64(len(content))
		}
		answer.Assets = append(answer.Assets, asset{
			Name: name,
			URL:  s.URL + downloadPath + name,
			Size: size,
		})
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, name string) {
	content, ok := s.opts.Files[name]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if name == s.opts.Stall {
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content[:len(content)/2])
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(s.opts.Stalled)
		<-r.Context().Done()
		return
	}
	if name != s.opts.Cut {
		_, _ = w.Write(content)
		return
	}
	// half of it, and the connection is closed: the length the header
	// promises never arrives
	w.Header().Set("Content-Length", strconv.Itoa(len(content)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content[:len(content)/2])
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
		}
	}
}
