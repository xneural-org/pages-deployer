// pages-deployer accepts a gzipped tar of a static site from a GitHub Actions workflow and
// publishes it below <root>/<owner>/<repo>.
//
// The workflow authenticates with its GitHub Actions OIDC token. The repository the site is
// published for comes from the token's "repository" claim, never from the request, so a workflow
// can only ever replace its own repository's pages.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// GitHub's rules for owner and repository names, the same patterns gh-repo-authz applies.
	ownerPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	repoPattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
)

type config struct {
	listen          string
	root            string
	audience        string
	publicURL       string
	allowedOwnerIDs []string
	allowedRefs     []string
	maxUploadBytes  int64
	limits          limits
}

// listFlag is a flag that may be repeated and also takes comma-separated values.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for item := range strings.SplitSeq(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			*l = append(*l, item)
		}
	}
	return nil
}

func parseFlags(name string, args []string) (*config, error) {
	c := &config{}
	var owners, refs listFlag
	var maxFiles int64
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&c.listen, "listen", ":8080", "address to listen on")
	fs.StringVar(&c.root, "root", "", "directory the pages are published to (required)")
	fs.StringVar(&c.audience, "audience", "", `"aud" claim the OIDC tokens must carry (required)`)
	fs.StringVar(&c.publicURL, "public-url", "", "base URL the pages are served at, reported back to the workflow")
	fs.Var(&owners, "allowed-owner-id", "numeric ID of a GitHub user or organization whose repositories may publish; repeatable (required)")
	fs.Var(&refs, "allowed-ref", "git ref that may publish; repeatable (default refs/heads/main)")
	fs.Int64Var(&c.maxUploadBytes, "max-upload-bytes", 512<<20, "largest accepted upload")
	fs.Int64Var(&c.limits.maxExtractedBytes, "max-extracted-bytes", 2<<30, "largest accepted unpacked site")
	fs.Int64Var(&maxFiles, "max-files", 100_000, "most files accepted in one site")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	c.publicURL = strings.TrimRight(c.publicURL, "/")
	c.allowedOwnerIDs = owners
	c.allowedRefs = refs
	if len(c.allowedRefs) == 0 {
		c.allowedRefs = []string{"refs/heads/main"}
	}
	c.limits.maxFiles = int(maxFiles)

	if c.root == "" || c.audience == "" {
		return nil, errors.New("-root and -audience are required")
	}
	// Without an allowlist, any GitHub repository could publish pages on the same origin. It holds
	// numeric IDs because a name can be registered by someone else after its owner is renamed or
	// deleted, while an ID is never reused.
	if len(c.allowedOwnerIDs) == 0 {
		return nil, errors.New("-allowed-owner-id is required")
	}
	for _, id := range c.allowedOwnerIDs {
		if _, err := strconv.ParseUint(id, 10, 64); err != nil {
			return nil, fmt.Errorf("-allowed-owner-id %q is not a numeric GitHub ID", id)
		}
	}
	if c.maxUploadBytes <= 0 || c.limits.maxExtractedBytes <= 0 || maxFiles <= 0 {
		return nil, errors.New("-max-upload-bytes, -max-extracted-bytes and -max-files must be positive")
	}
	return c, nil
}

type server struct {
	cfg      *config
	verifier *verifier
	now      func() time.Time

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func (s *server) repoLock(key string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.locks[key]
	if !ok {
		l = &sync.Mutex{}
		s.locks[key] = l
	}
	return l
}

type deployResponse struct {
	Repository string `json:"repository"`
	Release    string `json:"release"`
	URL        string `json:"url,omitempty"`
}

func (s *server) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		httpError(rw, http.StatusMethodNotAllowed, "use POST")
		return
	}

	token, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		httpError(rw, http.StatusUnauthorized, "missing bearer token")
		return
	}
	c, err := s.verifier.verify(req.Context(), token)
	if err != nil {
		log.Printf("rejected token: %v", err)
		httpError(rw, http.StatusUnauthorized, "invalid token")
		return
	}

	owner, repo, err := s.authorize(c)
	if err != nil {
		log.Printf("denied deploy of %s at %s (%s): %v", c.Repository, c.Ref, c.WorkflowRef, err)
		httpError(rw, http.StatusForbidden, err.Error())
		return
	}

	lock := s.repoLock(strings.ToLower(owner + "/" + repo))
	lock.Lock()
	defer lock.Unlock()

	id, err := newReleaseID(s.now())
	if err != nil {
		log.Printf("create release id: %v", err)
		httpError(rw, http.StatusInternalServerError, "internal error")
		return
	}
	dest := filepath.Join(s.cfg.root, releasesDir, owner, repo, id)

	body := http.MaxBytesReader(rw, req.Body, s.cfg.maxUploadBytes)
	if err := extractArchive(body, dest, s.cfg.limits); err != nil {
		_ = os.RemoveAll(dest)
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			httpError(rw, http.StatusRequestEntityTooLarge, fmt.Sprintf("upload exceeds %d bytes", s.cfg.maxUploadBytes))
		case errors.Is(err, errBadArchive):
			httpError(rw, http.StatusBadRequest, err.Error())
		default:
			log.Printf("extract %s: %v", c.Repository, err)
			httpError(rw, http.StatusInternalServerError, "internal error")
		}
		return
	}

	if err := activateRelease(s.cfg.root, owner, repo, id); err != nil {
		log.Printf("activate %s release %s: %v", c.Repository, id, err)
		httpError(rw, http.StatusInternalServerError, "internal error")
		return
	}

	log.Printf("deployed %s release %s from %s at %s (%s, run %s)", c.Repository, id, c.SHA, c.Ref, c.WorkflowRef, c.RunID)
	resp := deployResponse{Repository: owner + "/" + repo, Release: id}
	if s.cfg.publicURL != "" {
		resp.URL = s.cfg.publicURL + "/" + owner + "/" + repo + "/"
	}
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(resp)
}

// authorize decides from the token claims alone whether the workflow may publish, and for which
// repository.
func (s *server) authorize(c *claims) (string, string, error) {
	owner, repo, ok := strings.Cut(c.Repository, "/")
	if !ok || !ownerPattern.MatchString(owner) || !repoPattern.MatchString(repo) || repo == "." || repo == ".." {
		return "", "", fmt.Errorf("invalid repository %q", c.Repository)
	}
	if !strings.EqualFold(owner, c.RepositoryOwner) {
		return "", "", errors.New("repository and repository_owner claims disagree")
	}
	if c.RepositoryOwnerID == "" || !slices.Contains(s.cfg.allowedOwnerIDs, c.RepositoryOwnerID) {
		return "", "", fmt.Errorf("owner %q (ID %q) may not publish pages", owner, c.RepositoryOwnerID)
	}
	if !slices.Contains(s.cfg.allowedRefs, c.Ref) {
		return "", "", fmt.Errorf("ref %q may not publish pages", c.Ref)
	}
	// pull_request_target runs with the base branch's ref, so the ref check alone would let a
	// workflow that builds pull request code publish it.
	if c.EventName == "pull_request_target" {
		return "", "", errors.New("pull_request_target workflows may not publish pages")
	}
	return owner, repo, nil
}

func httpError(rw http.ResponseWriter, status int, message string) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(map[string]string{"error": message})
}

func main() {
	cfg, err := parseFlags(os.Args[0], os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	s := &server{
		cfg:      cfg,
		verifier: newVerifier(cfg.audience),
		now:      time.Now,
		locks:    map[string]*sync.Mutex{},
	}

	mux := http.NewServeMux()
	mux.Handle("/_deploy", s)
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Minute,
		WriteTimeout:      15 * time.Minute,
		IdleTimeout:       time.Minute,
	}
	log.Printf("listening on %s, publishing to %s for owner IDs %s", cfg.listen, cfg.root, strings.Join(cfg.allowedOwnerIDs, ", "))
	log.Fatal(srv.ListenAndServe())
}
