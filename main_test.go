package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testAudience = "https://pages.example"

var testNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

type testIssuer struct {
	key  *rsa.PrivateKey
	jwks *httptest.Server
	// fetches counts the requests for the key set, failing makes them fail.
	fetches atomic.Int32
	failing atomic.Bool
}

var tokenIDs atomic.Int64

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &testIssuer{key: key}
	i.jwks = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		i.fetches.Add(1)
		if i.failing.Load() {
			http.Error(rw, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA",
			"kid": "test-key",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(i.jwks.Close)
	return i
}

func (i *testIssuer) verifier() *verifier {
	v := newVerifier(testAudience)
	v.jwksURL = i.jwks.URL
	v.now = func() time.Time { return testNow }
	return v
}

func validClaims() map[string]any {
	return map[string]any{
		"iss":                 githubOIDCIssuer,
		"aud":                 testAudience,
		"exp":                 testNow.Add(5 * time.Minute).Unix(),
		"nbf":                 testNow.Add(-time.Minute).Unix(),
		"iat":                 testNow.Add(-time.Minute).Unix(),
		"jti":                 "token-" + strconv.FormatInt(tokenIDs.Add(1), 10),
		"repository":          "xneural-org/docs",
		"repository_owner":    "xneural-org",
		"repository_owner_id": "227850173",
		"ref":                 "refs/heads/main",
		"sha":                 "abc123",
		"event_name":          "push",
		"run_id":              "42",
		"workflow_ref":        "xneural-org/docs/.github/workflows/ci.yaml@refs/heads/main",
	}
}

func (i *testIssuer) sign(t *testing.T, header, payload map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	signingInput := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (i *testIssuer) token(t *testing.T, mutate func(map[string]any)) string {
	c := validClaims()
	if mutate != nil {
		mutate(c)
	}
	return i.sign(t, map[string]any{"alg": "RS256", "kid": "test-key", "typ": "JWT"}, c)
}

func TestVerify(t *testing.T) {
	issuer := newTestIssuer(t)

	tests := []struct {
		name    string
		token   func() string
		wantErr string
	}{
		{"valid", func() string { return issuer.token(t, nil) }, ""},
		{"audience list", func() string {
			return issuer.token(t, func(c map[string]any) { c["aud"] = []string{"other", testAudience} })
		}, ""},
		{"expired", func() string {
			return issuer.token(t, func(c map[string]any) { c["exp"] = testNow.Add(-2 * time.Minute).Unix() })
		}, "expired"},
		{"wrong audience", func() string {
			return issuer.token(t, func(c map[string]any) { c["aud"] = "https://evil.example" })
		}, "audience"},
		{"wrong issuer", func() string {
			return issuer.token(t, func(c map[string]any) { c["iss"] = "https://evil.example" })
		}, "issuer"},
		{"alg none", func() string {
			h, _ := json.Marshal(map[string]string{"alg": "none", "kid": "test-key"})
			p, _ := json.Marshal(validClaims())
			return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p) + "."
		}, "algorithm"},
		{"tampered payload", func() string {
			parts := strings.Split(issuer.token(t, nil), ".")
			c := validClaims()
			c["repository"] = "xneural-org/other"
			p, _ := json.Marshal(c)
			return parts[0] + "." + base64.RawURLEncoding.EncodeToString(p) + "." + parts[2]
		}, "signature"},
		{"unknown key", func() string {
			return issuer.sign(t, map[string]any{"alg": "RS256", "kid": "other-key"}, validClaims())
		}, "unknown token key"},
		{"no issue time", func() string {
			return issuer.token(t, func(c map[string]any) { delete(c, "iat") })
		}, "no issue time"},
		{"long lifetime", func() string {
			return issuer.token(t, func(c map[string]any) { c["exp"] = testNow.Add(time.Hour).Unix() })
		}, "longer than"},
		{"garbage", func() string { return "not-a-jwt" }, "not a JWT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := issuer.verifier().verify(t.Context(), tt.token())
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("got error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

// A caller that hangs up while the key set is fetched must not keep everyone else from getting it.
func TestVerifyCancelledRequestDoesNotBlockKeys(t *testing.T) {
	issuer := newTestIssuer(t)
	v := issuer.verifier()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := v.verify(ctx, issuer.token(t, nil)); err == nil {
		t.Fatal("verified a token for a cancelled request")
	}
	if _, err := v.verify(t.Context(), issuer.token(t, nil)); err != nil {
		t.Fatalf("token rejected after a cancelled request: %v", err)
	}
}

func TestVerifyKeyRefresh(t *testing.T) {
	issuer := newTestIssuer(t)
	v := issuer.verifier()
	now := testNow
	v.now = func() time.Time { return now }
	verify := func(token string) error {
		_, err := v.verify(t.Context(), token)
		return err
	}
	unknown := func() string {
		return issuer.sign(t, map[string]any{"alg": "RS256", "kid": "other-key"}, validClaims())
	}
	token := func() string {
		return issuer.token(t, func(c map[string]any) {
			c["iat"], c["exp"] = now.Unix(), now.Add(5*time.Minute).Unix()
		})
	}

	if err := verify(token()); err != nil {
		t.Fatal(err)
	}
	// Unknown key IDs refetch the key set at most once per interval.
	for range 3 {
		if err := verify(unknown()); err == nil {
			t.Fatal("verified a token with an unknown key")
		}
	}
	if got := issuer.fetches.Load(); got != 1 {
		t.Fatalf("%d fetches, want 1", got)
	}
	now = now.Add(jwksMinRefetchInterval)
	_ = verify(unknown())
	if got := issuer.fetches.Load(); got != 2 {
		t.Fatalf("%d fetches after the interval, want 2", got)
	}

	// A key set past its maximum age is fetched again, even for a known key.
	now = now.Add(jwksMaxAge)
	if err := verify(token()); err != nil {
		t.Fatal(err)
	}
	if got := issuer.fetches.Load(); got != 3 {
		t.Fatalf("%d fetches after the maximum age, want 3", got)
	}

	// While GitHub cannot be reached, the known keys stay in use, and the fetch is retried.
	issuer.failing.Store(true)
	now = now.Add(jwksMaxAge)
	if err := verify(token()); err != nil {
		t.Fatalf("known key rejected after a failed refresh: %v", err)
	}
	if err := verify(token()); err != nil {
		t.Fatal(err)
	}
	if got := issuer.fetches.Load(); got != 4 {
		t.Fatalf("%d fetches while failing, want 4", got)
	}
	issuer.failing.Store(false)
	now = now.Add(jwksRetryInterval)
	if err := verify(token()); err != nil {
		t.Fatal(err)
	}
	if got := issuer.fetches.Load(); got != 5 {
		t.Fatalf("%d fetches after the retry interval, want 5", got)
	}
}

func refPatterns(t *testing.T, patterns ...string) []*regexp.Regexp {
	t.Helper()
	var matchers []*regexp.Regexp
	for _, pattern := range patterns {
		matcher, err := compileRefPattern(pattern)
		if err != nil {
			t.Fatalf("pattern %q: %v", pattern, err)
		}
		matchers = append(matchers, matcher)
	}
	return matchers
}

func TestCompileRefPattern(t *testing.T) {
	tests := []struct {
		pattern string
		matches []string
		others  []string
	}{
		{
			"refs/heads/main",
			[]string{"refs/heads/main"},
			[]string{"refs/heads/main2", "refs/heads/main/x", "xrefs/heads/main", "refs/heads/mai", "refs/tags/main", ""},
		},
		{
			"refs/heads/release/*",
			[]string{"refs/heads/release/1.2", "refs/heads/release/"},
			[]string{"refs/heads/release", "refs/heads/release/1.2/hotfix", "refs/heads/releases/1"},
		},
		{
			"refs/heads/release/**",
			[]string{"refs/heads/release/1.2", "refs/heads/release/1.2/hotfix"},
			[]string{"refs/heads/release", "refs/tags/release/1.2"},
		},
		{
			"refs/tags/v*",
			[]string{"refs/tags/v1", "refs/tags/v1.2.3", "refs/tags/v"},
			[]string{"refs/tags/1.2.3", "refs/tags/v1/x", "refs/heads/v1"},
		},
		{
			"refs/pull/*/merge",
			[]string{"refs/pull/12/merge"},
			[]string{"refs/pull/12/head", "refs/pull/12/x/merge"},
		},
		{
			"refs/**",
			[]string{"refs/heads/main", "refs/tags/v1", "refs/heads/a/b"},
			[]string{"main", ""},
		},
		// Everything but the wildcards is taken literally.
		{
			"refs/heads/v1.x+(y)",
			[]string{"refs/heads/v1.x+(y)"},
			[]string{"refs/heads/v1ax+(y)", "refs/heads/v1.xx(y)"},
		},
	}
	for _, tt := range tests {
		matcher, err := compileRefPattern(tt.pattern)
		if err != nil {
			t.Errorf("%q: %v", tt.pattern, err)
			continue
		}
		for _, ref := range tt.matches {
			if !matcher.MatchString(ref) {
				t.Errorf("%q does not match %q", tt.pattern, ref)
			}
		}
		for _, ref := range tt.others {
			if matcher.MatchString(ref) {
				t.Errorf("%q matches %q", tt.pattern, ref)
			}
		}
	}

	// A bare branch name, and what only another kind of pattern would hold, can never match a ref.
	for _, pattern := range []string{"main", "heads/main", "*", "**", "refs/heads/release-[0-9]", "refs/heads/v?", `refs/heads/v\d+`, "^refs/heads/main$", "refs/heads/a b"} {
		if matcher, err := compileRefPattern(pattern); err == nil {
			t.Errorf("%q: accepted as %v", pattern, matcher)
		}
	}
}

func TestAuthorize(t *testing.T) {
	s := &server{cfg: &config{
		allowedOwnerIDs: []string{"227850173"},
		allowedEvents:   []string{"push", "workflow_dispatch"},
	}}
	base := claims{Repository: "xneural-org/docs", RepositoryOwner: "xneural-org", RepositoryOwnerID: "227850173", Ref: "refs/heads/main", EventName: "push"}

	if owner, repo, err := s.authorize(&base); err != nil || owner != "xneural-org" || repo != "docs" {
		t.Fatalf("got %q %q %v", owner, repo, err)
	}
	// Without -allowed-ref any branch may publish, the last deploy wins.
	release := base
	release.Ref = "refs/heads/release/1.2"
	if _, _, err := s.authorize(&release); err != nil {
		t.Fatalf("release branch: %v", err)
	}

	restricted := &server{cfg: &config{
		allowedOwnerIDs: s.cfg.allowedOwnerIDs,
		allowedEvents:   s.cfg.allowedEvents,
		allowedRefs:     refPatterns(t, "refs/heads/main", "refs/heads/release/*"),
	}}
	for ref, allowed := range map[string]bool{
		"refs/heads/main":               true,
		"refs/heads/release/1.2":        true,
		"refs/heads/release/1.2/hotfix": false,
		"refs/heads/feature":            false,
		"refs/heads/main/x":             false,
		"refs/tags/v1":                  false,
		"main":                          false,
		"":                              false,
	} {
		c := base
		c.Ref = ref
		_, _, err := restricted.authorize(&c)
		if allowed && err != nil {
			t.Errorf("ref %q: %v", ref, err)
		}
		if !allowed && (err == nil || !strings.Contains(err.Error(), "may not publish")) {
			t.Errorf("ref %q: got %v, want it denied", ref, err)
		}
	}

	denied := map[string]func(*claims){
		"other owner": func(c *claims) {
			c.Repository, c.RepositoryOwner, c.RepositoryOwnerID = "evil/docs", "evil", "666"
		},
		"pull_request_target": func(c *claims) { c.EventName = "pull_request_target" },
		"workflow_run":        func(c *claims) { c.EventName = "workflow_run" },
		"issue_comment":       func(c *claims) { c.EventName = "issue_comment" },
		"missing event":       func(c *claims) { c.EventName = "" },
		"owner mismatch":      func(c *claims) { c.RepositoryOwner = "evil" },
		"other owner ID":      func(c *claims) { c.RepositoryOwnerID = "1" },
		"missing owner ID":    func(c *claims) { c.RepositoryOwnerID = "" },
		// Someone registered the name after the original owner gave it up.
		"reused owner name": func(c *claims) { c.RepositoryOwnerID = "999999999" },
		"dot dot repo":      func(c *claims) { c.Repository = "xneural-org/.." },
		"nested repo":       func(c *claims) { c.Repository = "xneural-org/a/b" },
	}
	for name, mutate := range denied {
		t.Run(name, func(t *testing.T) {
			c := base
			mutate(&c)
			if _, _, err := s.authorize(&c); err == nil {
				t.Fatal("expected the deploy to be denied")
			}
		})
	}
}

type tarEntry struct {
	name     string
	typeflag byte
	body     string
	linkname string
}

func makeArchive(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typeflag, Mode: 0o644, Size: int64(len(e.body)), Linkname: e.linkname}
		if e.typeflag != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if e.typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var testLimits = limits{maxExtractedBytes: 1 << 20, maxFiles: 100}

func TestExtractArchive(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "release")
	archive := makeArchive(t,
		tarEntry{name: "./", typeflag: tar.TypeDir},
		tarEntry{name: "./index.html", typeflag: tar.TypeReg, body: "<h1>hi</h1>"},
		tarEntry{name: "./_static/app.css", typeflag: tar.TypeReg, body: "body{}"},
	)
	if err := extractArchive(bytes.NewReader(archive), dest, testLimits); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "_static", "app.css"))
	if err != nil || string(got) != "body{}" {
		t.Fatalf("got %q, %v", got, err)
	}
	info, _ := os.Stat(filepath.Join(dest, "index.html"))
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("file mode %v, want 0640", info.Mode().Perm())
	}
}

func TestExtractArchiveRejects(t *testing.T) {
	tests := map[string][]tarEntry{
		"parent traversal": {{name: "../escape.html", typeflag: tar.TypeReg, body: "x"}},
		"nested traversal": {{name: "a/../../escape.html", typeflag: tar.TypeReg, body: "x"}},
		"absolute path":    {{name: "/etc/passwd", typeflag: tar.TypeReg, body: "x"}},
		"symlink":          {{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}},
		"hardlink":         {{name: "link", typeflag: tar.TypeLink, linkname: "/etc/passwd"}},
		"empty":            {{name: "dir/", typeflag: tar.TypeDir}},
		"file below a file": {
			{name: "a", typeflag: tar.TypeReg, body: "x"},
			{name: "a/b", typeflag: tar.TypeReg, body: "x"},
		},
		"directory over a file": {
			{name: "a", typeflag: tar.TypeReg, body: "x"},
			{name: "a/", typeflag: tar.TypeDir},
		},
		"file over a directory": {
			{name: "a/b", typeflag: tar.TypeReg, body: "x"},
			{name: "a", typeflag: tar.TypeReg, body: "x"},
		},
		"long component": {{name: strings.Repeat("x", maxNameComponent+1), typeflag: tar.TypeReg, body: "x"}},
		"long name":      {{name: strings.Repeat("d/", maxEntryNameLength/2) + "f", typeflag: tar.TypeReg, body: "x"}},
		"too large":      {{name: "big", typeflag: tar.TypeReg, body: strings.Repeat("x", int(testLimits.maxExtractedBytes)+1)}},
	}
	for name, entries := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			err := extractArchive(bytes.NewReader(makeArchive(t, entries...)), filepath.Join(dir, "release"), testLimits)
			if err == nil || !strings.Contains(err.Error(), errBadArchive.Error()) {
				t.Fatalf("got %v, want a bad archive error", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "escape.html")); err == nil {
				t.Fatal("file was written outside the release directory")
			}
		})
	}

	t.Run("too many files", func(t *testing.T) {
		var entries []tarEntry
		for i := 0; i <= testLimits.maxFiles; i++ {
			entries = append(entries, tarEntry{name: "f" + string(rune('a'+i%26)) + strings.Repeat("x", i), typeflag: tar.TypeReg, body: "x"})
		}
		err := extractArchive(bytes.NewReader(makeArchive(t, entries...)), filepath.Join(t.TempDir(), "release"), testLimits)
		if err == nil || !strings.Contains(err.Error(), "more than") {
			t.Fatalf("got %v", err)
		}
	})

	// Directories take inodes like files do, whether they have an entry of their own or only
	// appear in the path of another entry. Entries that create nothing still take time.
	tooMany := map[string]func(i int) tarEntry{
		"too many directories": func(i int) tarEntry {
			return tarEntry{name: "d" + strconv.Itoa(i) + "/", typeflag: tar.TypeDir}
		},
		"too many nested directories": func(i int) tarEntry {
			return tarEntry{name: "d" + strconv.Itoa(i) + "/a/b/c/index.html", typeflag: tar.TypeReg, body: "x"}
		},
		"too many repeated entries": func(int) tarEntry {
			return tarEntry{name: "d/", typeflag: tar.TypeDir}
		},
	}
	for name, entry := range tooMany {
		t.Run(name, func(t *testing.T) {
			entries := []tarEntry{{name: "index.html", typeflag: tar.TypeReg, body: "x"}}
			for i := range testLimits.maxFiles {
				entries = append(entries, entry(i))
			}
			dest := filepath.Join(t.TempDir(), "release")
			err := extractArchive(bytes.NewReader(makeArchive(t, entries...)), dest, testLimits)
			if err == nil || !strings.Contains(err.Error(), "more than") {
				t.Fatalf("got %v", err)
			}
			// Extraction stops with the directory that exceeds the limit. The caller removes the
			// failed release.
			if created := countEntries(t, dest); created > testLimits.maxFiles+1 {
				t.Fatalf("created %d files and directories, limit is %d", created, testLimits.maxFiles)
			}
		})
	}

	// The first root entry is free, the ones after it count like other entries that create
	// nothing.
	t.Run("too many repeated root entries", func(t *testing.T) {
		entries := []tarEntry{{name: "index.html", typeflag: tar.TypeReg, body: "x"}}
		for range testLimits.maxFiles + 1 {
			entries = append(entries, tarEntry{name: "./", typeflag: tar.TypeDir})
		}
		err := extractArchive(bytes.NewReader(makeArchive(t, entries...)), filepath.Join(t.TempDir(), "release"), testLimits)
		if err == nil || !strings.Contains(err.Error(), "more than") {
			t.Fatalf("got %v", err)
		}
	})
}

func countEntries(t *testing.T, dir string) int {
	t.Helper()
	n := -1 // dir itself
	err := filepath.WalkDir(dir, func(_ string, _ os.DirEntry, err error) error {
		n++
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A site that stays within the limit is accepted when its directories are listed, repeated, or
// only implied by the files in them. The root entry GNU tar writes does not count.
func TestExtractArchiveCountsEachDirectoryOnce(t *testing.T) {
	lim := limits{maxExtractedBytes: 1 << 20, maxFiles: 4}
	archive := makeArchive(t,
		tarEntry{name: "./", typeflag: tar.TypeDir},
		tarEntry{name: "a/", typeflag: tar.TypeDir},
		tarEntry{name: "a/b/one.html", typeflag: tar.TypeReg, body: "1"},
		tarEntry{name: "a/b/two.html", typeflag: tar.TypeReg, body: "2"},
	)
	dest := filepath.Join(t.TempDir(), "release")
	if err := extractArchive(bytes.NewReader(archive), dest, lim); err != nil {
		t.Fatal(err)
	}
	if got := countEntries(t, dest); got != 4 {
		t.Fatalf("%d files and directories, want 4", got)
	}
}

func TestActivateRelease(t *testing.T) {
	root := t.TempDir()
	published := filepath.Join(root, "xneural-org", "docs", "index.html")

	for _, release := range []struct{ id, body string }{{"r1", "one"}, {"r2", "two"}} {
		dest := filepath.Join(root, releasesDir, "xneural-org", "docs", release.id)
		archive := makeArchive(t, tarEntry{name: "index.html", typeflag: tar.TypeReg, body: release.body})
		if err := extractArchive(bytes.NewReader(archive), dest, testLimits); err != nil {
			t.Fatal(err)
		}
		if err := activateRelease(root, "xneural-org", "docs", release.id); err != nil {
			t.Fatal(err)
		}
		if err := pruneReleases(root, "xneural-org", "docs", release.id); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(published)
		if err != nil || string(got) != release.body {
			t.Fatalf("after %s: got %q, %v", release.id, got, err)
		}
	}

	target, err := os.Readlink(filepath.Join(root, "xneural-org", "docs"))
	if err != nil || target != "../.releases/xneural-org/docs/r2" {
		t.Fatalf("link target %q, %v", target, err)
	}
	entries, _ := os.ReadDir(filepath.Join(root, releasesDir, "xneural-org", "docs"))
	if len(entries) != 1 || entries[0].Name() != "r2" {
		t.Fatalf("old releases left behind: %v", entries)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "xneural-org")); len(entries) != 1 {
		t.Fatalf("temporary links left behind: %v", entries)
	}
}

func TestServeHTTP(t *testing.T) {
	issuer := newTestIssuer(t)
	root := t.TempDir()
	s := newServer(&config{
		root:            root,
		audience:        testAudience,
		publicURL:       testAudience,
		allowedOwnerIDs: []string{"227850173"},
		allowedEvents:   []string{"push"},
		maxUploadBytes:  1 << 20,
		limits:          limits{maxExtractedBytes: 8 << 20, maxFiles: 100},
	}, issuer.verifier(), func() time.Time { return testNow })
	s.tokens.issuedAfter = testNow.Add(-time.Hour) // started before the test tokens were issued
	archive := makeArchive(t, tarEntry{name: "index.html", typeflag: tar.TypeReg, body: "hello"})

	post := func(token string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_deploy", bytes.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}

	deployed := issuer.token(t, nil)
	if rec := post(deployed, archive); rec.Code != http.StatusOK {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body)
	} else if !strings.Contains(rec.Body.String(), testAudience+"/xneural-org/docs/") {
		t.Fatalf("response without URL: %s", rec.Body)
	}
	if got, err := os.ReadFile(filepath.Join(root, "xneural-org", "docs", "index.html")); err != nil || string(got) != "hello" {
		t.Fatalf("published content: %q, %v", got, err)
	}

	if rec := post("", archive); rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("no token: %d %v", rec.Code, rec.Header())
	}
	// A token deploys once, so a copy of it is worthless.
	if rec := post(deployed, archive); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "already used") {
		t.Fatalf("replayed token: %d %s", rec.Code, rec.Body)
	}
	if rec := post(issuer.token(t, func(c map[string]any) { delete(c, "jti") }), archive); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token without ID: %d", rec.Code)
	}
	restarted := newServer(s.cfg, issuer.verifier(), func() time.Time { return testNow })
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_deploy", bytes.NewReader(archive))
	req.Header.Set("Authorization", "Bearer "+issuer.token(t, nil))
	if restarted.ServeHTTP(rec, req); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "before the deployer started") {
		t.Fatalf("token issued before a restart: %d %s", rec.Code, rec.Body)
	}
	workflowRun := issuer.token(t, func(c map[string]any) { c["event_name"] = "workflow_run" })
	if rec := post(workflowRun, archive); rec.Code != http.StatusForbidden {
		t.Fatalf("workflow_run: %d", rec.Code)
	}
	s.cfg.allowedRefs = refPatterns(t, "refs/heads/main", "refs/tags/v*")
	feature := issuer.token(t, func(c map[string]any) { c["ref"] = "refs/heads/feature" })
	if rec := post(feature, archive); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "may not publish") {
		t.Fatalf("ref outside -allowed-ref: %d %s", rec.Code, rec.Body)
	}
	s.cfg.allowedRefs = nil
	if rec := post(issuer.token(t, nil), []byte("not gzip")); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad archive: %d", rec.Code)
	}
	// Random content does not compress, so the upload itself exceeds maxUploadBytes while the
	// extracted size stays below maxExtractedBytes.
	noise := make([]byte, 2<<20)
	_, _ = rand.Read(noise)
	oversized := makeArchive(t, tarEntry{name: "noise.bin", typeflag: tar.TypeReg, body: string(noise)})
	if rec := post(issuer.token(t, nil), oversized); rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "1MiB") {
		t.Fatalf("oversized upload: %d %s", rec.Code, rec.Body)
	}
	// An archive that is at fault is the workflow's error, not the server's.
	conflict := makeArchive(t,
		tarEntry{name: "a", typeflag: tar.TypeReg, body: "x"},
		tarEntry{name: "a/b", typeflag: tar.TypeReg, body: "x"},
	)
	if rec := post(issuer.token(t, nil), conflict); rec.Code != http.StatusBadRequest {
		t.Fatalf("conflicting entries: %d %s", rec.Code, rec.Body)
	}
	// The failed deploys above left the published release alone.
	if got, _ := os.ReadFile(filepath.Join(root, "xneural-org", "docs", "index.html")); string(got) != "hello" {
		t.Fatalf("published content changed to %q", got)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, releasesDir, "xneural-org", "docs")); len(entries) != 1 {
		t.Fatalf("failed deploys left releases behind: %v", entries)
	}
}

// A deploy that cannot be activated must not leave its release on disk: nothing would remove it,
// and every further attempt would add another one.
func TestServeHTTPActivationFailure(t *testing.T) {
	issuer := newTestIssuer(t)
	root := t.TempDir()
	s := newServer(&config{
		root:            root,
		audience:        testAudience,
		allowedOwnerIDs: []string{"227850173"},
		allowedEvents:   []string{"push"},
		maxUploadBytes:  1 << 20,
		limits:          testLimits,
	}, issuer.verifier(), func() time.Time { return testNow })
	s.tokens.issuedAfter = testNow.Add(-time.Hour) // started before the test tokens were issued
	// Something other than the deployer put a directory where the site's link belongs.
	if err := os.MkdirAll(filepath.Join(root, "xneural-org", "docs"), 0o750); err != nil {
		t.Fatal(err)
	}

	archive := makeArchive(t, tarEntry{name: "index.html", typeflag: tar.TypeReg, body: "hello"})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_deploy", bytes.NewReader(archive))
	req.Header.Set("Authorization", "Bearer "+issuer.token(t, nil))
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, releasesDir, "xneural-org", "docs")); len(entries) != 0 {
		t.Fatalf("release left behind: %v", entries)
	}
}

func TestUsedTokens(t *testing.T) {
	u := usedTokens{issuedAfter: testNow.Add(-time.Hour)}
	issued, expires := testNow.Add(-time.Minute), testNow.Add(5*time.Minute)
	if err := u.use("a", issued, expires, testNow); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if err := u.use("a", issued, expires, testNow.Add(time.Minute)); !errors.Is(err, errTokenUsed) {
		t.Fatalf("second use: %v", err)
	}
	if err := u.use("b", issued, expires, testNow); err != nil {
		t.Fatalf("another token: %v", err)
	}
	if err := u.use("", issued, expires, testNow); !errors.Is(err, errTokenWithoutID) {
		t.Fatalf("token without ID: %v", err)
	}
	// Expired tokens are rejected by the verifier, so they need not be remembered.
	_ = u.use("c", issued, expires.Add(time.Hour), expires.Add(time.Minute))
	if len(u.expires) != 1 {
		t.Fatalf("expired tokens are still remembered: %v", u.expires)
	}
	// The verifier accepted the token just before it expired. Once it has, its ID is forgotten,
	// so the token itself must be refused.
	if err := u.use("a", issued, expires, expires.Add(time.Microsecond)); !errors.Is(err, errTokenExpired) {
		t.Fatalf("used token after its expiry: %v", err)
	}
	if err := u.use("d", issued, expires, expires.Add(time.Microsecond)); !errors.Is(err, errTokenExpired) {
		t.Fatalf("new token after its expiry: %v", err)
	}
	if err := u.use("e", issued, expires, expires); err != nil {
		t.Fatalf("token at its expiry: %v", err)
	}
}

// A token whose replay the verifier accepts at the last moment must not deploy again on the
// server's slightly later clock, after its ID was forgotten.
func TestServeHTTPReplayAtExpiry(t *testing.T) {
	issuer := newTestIssuer(t)
	verifierNow, serverNow := testNow, testNow
	v := issuer.verifier()
	v.now = func() time.Time { return verifierNow }
	s := newServer(&config{
		root:            t.TempDir(),
		audience:        testAudience,
		allowedOwnerIDs: []string{"227850173"},
		allowedEvents:   []string{"push"},
		maxUploadBytes:  1 << 20,
		limits:          testLimits,
	}, v, func() time.Time { return serverNow })
	s.tokens.issuedAfter = testNow.Add(-time.Hour) // started before the test tokens were issued
	archive := makeArchive(t, tarEntry{name: "index.html", typeflag: tar.TypeReg, body: "hello"})
	post := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_deploy", bytes.NewReader(archive))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}

	exp := testNow.Add(5 * time.Minute)
	token := issuer.token(t, func(c map[string]any) { c["exp"] = exp.Unix() })
	if rec := post(token); rec.Code != http.StatusOK {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body)
	}
	verifierNow = exp.Add(clockSkew)
	serverNow = verifierNow.Add(time.Microsecond)
	if rec := post(token); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "expired") {
		t.Fatalf("replay at expiry: %d %s", rec.Code, rec.Body)
	}
}

func TestLimitedLog(t *testing.T) {
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)

	l := limitedLog{perMinute: 2}
	for i := range 5 {
		l.printf(testNow.Add(time.Duration(i)*time.Second), "message %d", i)
	}
	if got := strings.Count(buf.String(), "message"); got != 2 {
		t.Fatalf("logged %d messages in a minute, want 2:\n%s", got, buf.String())
	}
	l.printf(testNow.Add(time.Minute), "message %d", 5)
	if !strings.Contains(buf.String(), "suppressed 3 similar messages") || !strings.Contains(buf.String(), "message 5") {
		t.Fatalf("next minute:\n%s", buf.String())
	}
}

// A restarted deployer has forgotten the tokens it accepted before, so it refuses every token that
// might have been used by then.
func TestUsedTokensAfterRestart(t *testing.T) {
	u := usedTokens{issuedAfter: testNow.Add(clockSkew)}
	for name, issued := range map[string]time.Time{
		"before the start":                       testNow.Add(-time.Minute),
		"at the start, by a clock running ahead": testNow.Add(clockSkew),
	} {
		if err := u.use(name, issued, testNow.Add(5*time.Minute), testNow); !errors.Is(err, errTokenBeforeStartup) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if err := u.use("after", testNow.Add(clockSkew+time.Second), testNow.Add(5*time.Minute), testNow); err != nil {
		t.Errorf("token issued after the start: %v", err)
	}
}

func TestPrepareRoot(t *testing.T) {
	root := t.TempDir()
	if err := prepareRoot(root); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(root, releasesDir)); err != nil || !info.IsDir() {
		t.Fatalf("releases directory: %v", err)
	}
	if err := prepareRoot(filepath.Join(root, "missing")); err == nil {
		t.Fatal("accepted a missing directory")
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareRoot(file); err == nil {
		t.Fatal("accepted a file")
	}
}

func TestParseFlags(t *testing.T) {
	c, err := parseFlags("test", []string{
		"-root", "/srv", "-audience", "https://pages.example", "-public-url", "https://pages.example/",
		"-allowed-owner-id", "1,2", "-allowed-owner-id", "3", "-max-files", "10",
		"-max-upload-size", "64MiB", "-allowed-event", "push,release",
		"-allowed-ref", "refs/heads/main,refs/tags/v*", "-allowed-ref", "refs/heads/release/**",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.allowedOwnerIDs, []string{"1", "2", "3"}) ||
		!slices.Equal(c.allowedEvents, []string{"push", "release"}) ||
		len(c.allowedRefs) != 3 ||
		c.publicURL != "https://pages.example" || c.limits.maxFiles != 10 || c.listen != ":8080" ||
		c.maxUploadBytes != 64<<20 || c.limits.maxExtractedBytes != int64(defaultMaxExtracted) {
		t.Fatalf("unexpected config %+v", c)
	}
	// Each -allowed-ref value is a pattern of its own, in the order given.
	for i, ref := range []string{"refs/heads/main", "refs/tags/v1.2.3", "refs/heads/release/1.2/hotfix"} {
		for j, matcher := range c.allowedRefs {
			if got := matcher.MatchString(ref); got != (i == j) {
				t.Errorf("-allowed-ref pattern %d matches %q: %v", j, ref, got)
			}
		}
	}
	// Without -allowed-ref any ref may publish.
	if c, err := parseFlags("test", []string{"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1"}); err != nil || len(c.allowedRefs) != 0 {
		t.Fatalf("default refs %v, %v", c, err)
	}

	for name, args := range map[string][]string{
		"no owner":      {"-root", "/srv", "-audience", "a"},
		"owner name":    {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "xneural-org"},
		"no root":       {"-audience", "a", "-allowed-owner-id", "1"},
		"no audience":   {"-root", "/srv", "-allowed-owner-id", "1"},
		"zero limit":    {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-max-files", "0"},
		"zero size":     {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-max-upload-size", "0"},
		"bad size":      {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-max-extracted-size", "2 gigs"},
		"bad event":     {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-allowed-event", "workflow-dispatch"},
		"called event":  {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-allowed-event", "workflow_call"},
		"short ref":     {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-allowed-ref", "main"},
		"regexp ref":    {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-allowed-ref", "refs/heads/release-[0-9]+"},
		"bad URL":       {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-public-url", "pages.example"},
		"stray args":    {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "extra"},
		"unknown flags": {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-owner", "x"},
	} {
		if _, err := parseFlags("test", args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
