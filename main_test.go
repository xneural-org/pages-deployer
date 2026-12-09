package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testAudience = "https://pages.example"

var testNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

type testIssuer struct {
	key  *rsa.PrivateKey
	jwks *httptest.Server
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA",
			"kid": "test-key",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(jwks.Close)
	return &testIssuer{key: key, jwks: jwks}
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

func TestAuthorize(t *testing.T) {
	s := &server{cfg: &config{allowedOwnerIDs: []string{"227850173"}, allowedRefs: []string{"refs/heads/main"}}}
	base := claims{Repository: "xneural-org/docs", RepositoryOwner: "xneural-org", RepositoryOwnerID: "227850173", Ref: "refs/heads/main", EventName: "push"}

	if owner, repo, err := s.authorize(&base); err != nil || owner != "xneural-org" || repo != "docs" {
		t.Fatalf("got %q %q %v", owner, repo, err)
	}

	denied := map[string]func(*claims){
		"other owner": func(c *claims) {
			c.Repository, c.RepositoryOwner, c.RepositoryOwnerID = "evil/docs", "evil", "666"
		},
		"other ref":           func(c *claims) { c.Ref = "refs/heads/feature" },
		"pull request ref":    func(c *claims) { c.Ref = "refs/pull/1/merge" },
		"pull_request_target": func(c *claims) { c.EventName = "pull_request_target" },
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
		"too large":        {{name: "big", typeflag: tar.TypeReg, body: strings.Repeat("x", int(testLimits.maxExtractedBytes)+1)}},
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
}

func TestServeHTTP(t *testing.T) {
	issuer := newTestIssuer(t)
	root := t.TempDir()
	s := &server{
		cfg: &config{
			root:            root,
			audience:        testAudience,
			publicURL:       testAudience,
			allowedOwnerIDs: []string{"227850173"},
			allowedRefs:     []string{"refs/heads/main"},
			maxUploadBytes:  1 << 20,
			limits:          limits{maxExtractedBytes: 8 << 20, maxFiles: 100},
		},
		verifier: issuer.verifier(),
		now:      func() time.Time { return testNow },
		locks:    map[string]*sync.Mutex{},
	}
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

	if rec := post(issuer.token(t, nil), archive); rec.Code != http.StatusOK {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body)
	} else if !strings.Contains(rec.Body.String(), testAudience+"/xneural-org/docs/") {
		t.Fatalf("response without URL: %s", rec.Body)
	}
	if got, err := os.ReadFile(filepath.Join(root, "xneural-org", "docs", "index.html")); err != nil || string(got) != "hello" {
		t.Fatalf("published content: %q, %v", got, err)
	}

	if rec := post("", archive); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rec.Code)
	}
	featureBranch := issuer.token(t, func(c map[string]any) { c["ref"] = "refs/heads/feature" })
	if rec := post(featureBranch, archive); rec.Code != http.StatusForbidden {
		t.Fatalf("feature branch: %d", rec.Code)
	}
	if rec := post(issuer.token(t, nil), []byte("not gzip")); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad archive: %d", rec.Code)
	}
	// Random content does not compress, so the upload itself exceeds maxUploadBytes while the
	// extracted size stays below maxExtractedBytes.
	noise := make([]byte, 2<<20)
	_, _ = rand.Read(noise)
	oversized := makeArchive(t, tarEntry{name: "noise.bin", typeflag: tar.TypeReg, body: string(noise)})
	if rec := post(issuer.token(t, nil), oversized); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload: %d %s", rec.Code, rec.Body)
	}
	// The failed deploys above left the published release alone.
	if got, _ := os.ReadFile(filepath.Join(root, "xneural-org", "docs", "index.html")); string(got) != "hello" {
		t.Fatalf("published content changed to %q", got)
	}
}

func TestParseFlags(t *testing.T) {
	c, err := parseFlags("test", []string{
		"-root", "/srv", "-audience", "https://pages.example", "-public-url", "https://pages.example/",
		"-allowed-owner-id", "1,2", "-allowed-owner-id", "3", "-max-files", "10",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.allowedOwnerIDs, []string{"1", "2", "3"}) || !slices.Equal(c.allowedRefs, []string{"refs/heads/main"}) ||
		c.publicURL != "https://pages.example" || c.limits.maxFiles != 10 || c.listen != ":8080" {
		t.Fatalf("unexpected config %+v", c)
	}

	for name, args := range map[string][]string{
		"no owner":      {"-root", "/srv", "-audience", "a"},
		"owner name":    {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "xneural-org"},
		"no root":       {"-audience", "a", "-allowed-owner-id", "1"},
		"no audience":   {"-root", "/srv", "-allowed-owner-id", "1"},
		"zero limit":    {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-max-files", "0"},
		"stray args":    {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "extra"},
		"unknown flags": {"-root", "/srv", "-audience", "a", "-allowed-owner-id", "1", "-owner", "x"},
	} {
		if _, err := parseFlags("test", args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
