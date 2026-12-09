// pages-deployer accepts a gzipped tar of a static site from a GitHub Actions workflow and
// publishes it below <root>/<owner>/<repo>.
//
// The workflow authenticates with its GitHub Actions OIDC token. The repository the site is
// published for comes from the token's "repository" claim, never from the request, so a workflow
// can only ever replace its own repository's pages.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	// GitHub's rules for owner and repository names, the same patterns gh-repo-authz applies.
	ownerPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	repoPattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

	// workflowEvents lists the events that trigger GitHub Actions workflows, as they appear in the
	// token's "event_name" claim. workflow_call is missing because a called workflow's token carries
	// the event of its caller.
	workflowEvents = []string{
		"branch_protection_rule", "check_run", "check_suite", "create", "delete", "deployment",
		"deployment_status", "discussion", "discussion_comment", "fork", "gollum", "issue_comment",
		"issues", "label", "merge_group", "milestone", "page_build", "public", "pull_request",
		"pull_request_review", "pull_request_review_comment", "pull_request_target", "push",
		"registry_package", "release", "repository_dispatch", "schedule", "status", "watch",
		"workflow_dispatch", "workflow_run",
	}
)

const (
	// shutdownTimeout is how long running deploys get to finish after SIGTERM.
	shutdownTimeout = 30 * time.Second
	// Callers decide how many tokens are rejected and how many deploys are denied, so they must
	// not decide how much is logged. Anyone with a GitHub account can get a validly signed token
	// that is denied as often as it is sent. Rejected tokens and denied deploys each get this many
	// lines, so garbage tokens cannot hide denied deploys.
	limitedLogsPerMinute = 20

	// Defaults of the -max-upload-size and -max-extracted-size flags.
	defaultMaxUpload    = 64 * MiB
	defaultMaxExtracted = 1 * GiB
)

type config struct {
	listen          string
	root            string
	audience        string
	publicURL       string
	allowedOwnerIDs []string
	allowedEvents   []string
	allowedRefs     []*regexp.Regexp
	maxUploadBytes  int64
	limits          limits
}

// compileRefPattern turns an -allowed-ref value into a matcher for the token's "ref" claim. The
// value is a full ref in which * stands for any characters within one part of the ref and ** for
// any characters, as in the branch filters of a workflow: refs/heads/release/* matches
// refs/heads/release/1.2 but not refs/heads/release/1.2/hotfix, refs/heads/release/** matches both.
func compileRefPattern(pattern string) (*regexp.Regexp, error) {
	// A bare branch name such as main would never match the claim.
	if !strings.HasPrefix(pattern, "refs/") {
		return nil, errors.New("want a full ref such as refs/heads/main or refs/heads/release/*")
	}
	// Git allows none of these in a ref, so the value was meant as some other kind of pattern and
	// would never match.
	if i := strings.IndexAny(pattern, " ~^:?[\\"); i >= 0 {
		return nil, fmt.Errorf("%q cannot occur in a ref, the only wildcards are * and **", pattern[i])
	}
	// QuoteMeta escapes every character a regexp treats specially, so all of the pattern is taken
	// literally, and * becomes \*. The replacer then turns the escaped stars into wildcards: \*\*
	// into .*, which matches across slashes, and \* into [^/]*, which stays within one part of the
	// ref. It tries its replacements in argument order at each position, so ** is replaced whole
	// rather than as two single stars. ^ and $ make the whole ref match, not just a part of it.
	//
	//	refs/heads/main        ^refs/heads/main$
	//	refs/heads/release/*   ^refs/heads/release/[^/]*$
	//	refs/heads/release/**  ^refs/heads/release/.*$
	//	refs/tags/v1.*         ^refs/tags/v1\.[^/]*$   (the dot is literal)
	//
	// Since everything else is escaped, the expression is always valid and Compile cannot fail.
	quoted := regexp.QuoteMeta(pattern)
	return regexp.Compile("^" + strings.NewReplacer(`\*\*`, `.*`, `\*`, `[^/]*`).Replace(quoted) + "$")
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
	var owners, events, refs listFlag
	maxUpload, maxExtracted := defaultMaxUpload, defaultMaxExtracted
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&c.listen, "listen", ":8080", "address to listen on")
	fs.StringVar(&c.root, "root", "", "directory the pages are published to (required)")
	fs.StringVar(&c.audience, "audience", "", `"aud" claim the OIDC tokens must carry (required)`)
	fs.StringVar(&c.publicURL, "public-url", "", "base URL the pages are served at, reported back to the workflow")
	fs.Var(&owners, "allowed-owner-id", "numeric ID of a GitHub user or organization whose repositories may publish; repeatable (required)")
	fs.Var(&events, "allowed-event", "workflow event that may publish; repeatable (default push, workflow_dispatch, schedule)")
	fs.Var(&refs, "allowed-ref", "pattern of the git refs that may publish, such as refs/heads/main or refs/heads/release/*; repeatable (default any ref)")
	fs.Var(&maxUpload, "max-upload-size", "largest accepted upload, with a unit such as MiB or GiB")
	fs.Var(&maxExtracted, "max-extracted-size", "largest accepted unpacked site, with a unit such as MiB or GiB")
	fs.IntVar(&c.limits.maxFiles, "max-files", 100_000, "most files and directories accepted in one site")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	c.publicURL = strings.TrimRight(c.publicURL, "/")
	c.allowedOwnerIDs = owners
	c.allowedEvents = events
	if len(c.allowedEvents) == 0 {
		c.allowedEvents = []string{"push", "workflow_dispatch", "schedule"}
	}
	c.maxUploadBytes = int64(maxUpload)
	c.limits.maxExtractedBytes = int64(maxExtracted)

	if c.root == "" || c.audience == "" {
		return nil, errors.New("-root and -audience are required")
	}
	if c.publicURL != "" {
		if u, err := url.Parse(c.publicURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("-public-url %q is not an http or https URL", c.publicURL)
		}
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
	// An unknown event, such as a misspelled one, would never match the token's event_name claim.
	for _, event := range c.allowedEvents {
		if !slices.Contains(workflowEvents, event) {
			return nil, fmt.Errorf("-allowed-event %q is not a GitHub Actions workflow event", event)
		}
	}
	for _, pattern := range refs {
		matcher, err := compileRefPattern(pattern)
		if err != nil {
			return nil, fmt.Errorf("-allowed-ref %q: %w", pattern, err)
		}
		c.allowedRefs = append(c.allowedRefs, matcher)
	}
	if c.maxUploadBytes <= 0 || c.limits.maxExtractedBytes <= 0 || c.limits.maxFiles <= 0 {
		return nil, errors.New("-max-upload-size, -max-extracted-size and -max-files must be positive")
	}
	return c, nil
}

// prepareRoot checks at startup that the content directory is usable, rather than on the first
// deploy. root comes from the operator's -root flag, not from a request.
func prepareRoot(root string) error {
	info, err := os.Stat(root) //nolint:gosec // G703: root is the operator's -root flag
	if err != nil {
		return fmt.Errorf("-root: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("-root %s is not a directory", root)
	}
	if err := os.MkdirAll(filepath.Join(root, releasesDir), 0o750); err != nil { //nolint:gosec // G703: as above
		return fmt.Errorf("-root is not writable: %w", err)
	}
	return nil
}

var (
	errTokenWithoutID     = errors.New("token has no ID")
	errTokenUsed          = errors.New("token was already used")
	errTokenBeforeStartup = errors.New("token was issued before the deployer started")
	errTokenExpired       = errors.New("token has expired")
)

// usedTokens remembers the IDs of the tokens that started a deploy until they expire, so a token
// that leaks from a workflow cannot be replayed.
//
// The IDs are kept in memory only, so after a restart the deployer does not know which tokens it
// accepted before. It therefore accepts only tokens issued after it started.
type usedTokens struct {
	// issuedAfter is when the deployer started, plus the clock skew allowed for a token's issue
	// time, so a token used before the start is refused even if GitHub's clock runs ahead.
	issuedAfter time.Time

	mu      sync.Mutex
	expires map[string]time.Time
}

// use spends the token, or returns why it cannot be used.
func (u *usedTokens) use(id string, issued, expires, now time.Time) error {
	if id == "" {
		return errTokenWithoutID
	}
	if !issued.After(u.issuedAfter) {
		return errTokenBeforeStartup
	}
	// The verifier read its clock earlier, so a token it accepted can have expired since. Its ID
	// may already be forgotten, so it must not be accepted as a new one.
	if now.After(expires) {
		return errTokenExpired
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	for seen, exp := range u.expires {
		if now.After(exp) {
			delete(u.expires, seen)
		}
	}
	if _, used := u.expires[id]; used {
		return errTokenUsed
	}
	if u.expires == nil {
		u.expires = map[string]time.Time{}
	}
	u.expires[id] = expires
	return nil
}

// limitedLog logs at most a fixed number of messages per minute and counts the rest.
type limitedLog struct {
	perMinute int

	mu      sync.Mutex
	window  time.Time
	logged  int
	dropped int
}

func (l *limitedLog) printf(now time.Time, format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.window) >= time.Minute {
		if l.dropped > 0 {
			log.Printf("suppressed %d similar messages", l.dropped)
		}
		l.window, l.logged, l.dropped = now, 0, 0
	}
	if l.logged >= l.perMinute {
		l.dropped++
		return
	}
	l.logged++
	log.Printf(format, args...)
}

type server struct {
	cfg      *config
	verifier *verifier
	now      func() time.Time

	tokens      usedTokens
	rejectedLog limitedLog
	deniedLog   limitedLog

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func newServer(cfg *config, v *verifier, now func() time.Time) *server {
	return &server{
		cfg:         cfg,
		verifier:    v,
		now:         now,
		tokens:      usedTokens{issuedAfter: now().Add(clockSkew)},
		rejectedLog: limitedLog{perMinute: limitedLogsPerMinute},
		deniedLog:   limitedLog{perMinute: limitedLogsPerMinute},
		locks:       map[string]*sync.Mutex{},
	}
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
		unauthorized(rw, "missing bearer token")
		return
	}
	c, err := s.verifier.verify(req.Context(), token)
	if err != nil {
		s.rejectedLog.printf(s.now(), "rejected token: %v", err)
		unauthorized(rw, "invalid token")
		return
	}

	owner, repo, err := s.authorize(c)
	if err != nil {
		s.deniedLog.printf(s.now(), "denied deploy of %s at %s (%s): %v", c.Repository, c.Ref, c.WorkflowRef, err)
		httpError(rw, http.StatusForbidden, err.Error())
		return
	}
	// From here on the token is spent, whether the deploy succeeds or not.
	issued, expires := time.Unix(c.IssuedAt, 0), time.Unix(c.ExpiresAt, 0).Add(clockSkew)
	if err := s.tokens.use(c.TokenID, issued, expires, s.now()); err != nil {
		s.deniedLog.printf(s.now(), "denied deploy of %s (%s, run %s), token %q: %v", c.Repository, c.WorkflowRef, c.RunID, c.TokenID, err)
		unauthorized(rw, err.Error()+", request a new one")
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
			limit := byteSize(s.cfg.maxUploadBytes)
			httpError(rw, http.StatusRequestEntityTooLarge, "upload exceeds "+limit.String())
		case errors.Is(err, errBadArchive):
			httpError(rw, http.StatusBadRequest, err.Error())
		default:
			log.Printf("extract %s: %v", c.Repository, err)
			httpError(rw, http.StatusInternalServerError, "internal error")
		}
		return
	}

	if err := activateRelease(s.cfg.root, owner, repo, id); err != nil {
		// The release was never published, so nothing would ever remove it.
		_ = os.RemoveAll(dest)
		log.Printf("activate %s release %s: %v", c.Repository, id, err)
		httpError(rw, http.StatusInternalServerError, "internal error")
		return
	}
	// The new release is live. Old releases that could not be removed are removed by the next
	// deploy, so they do not fail this one.
	if err := pruneReleases(s.cfg.root, owner, repo, id); err != nil {
		log.Printf("prune releases of %s: %v", c.Repository, err)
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
	// pull_request_target, workflow_run, issue_comment and other events can run on content that
	// comes from pull requests or issues, possibly from forks. Only events that build a ref someone
	// with write access pushed or chose may publish.
	if !slices.Contains(s.cfg.allowedEvents, c.EventName) {
		return "", "", fmt.Errorf("%q workflows may not publish pages", c.EventName)
	}
	// Without an allowlist any ref may publish, so a site is only as reviewed as the least
	// reviewed branch.
	matchesRef := func(pattern *regexp.Regexp) bool { return pattern.MatchString(c.Ref) }
	if len(s.cfg.allowedRefs) > 0 && !slices.ContainsFunc(s.cfg.allowedRefs, matchesRef) {
		return "", "", fmt.Errorf("ref %q may not publish pages", c.Ref)
	}
	return owner, repo, nil
}

func httpError(rw http.ResponseWriter, status int, message string) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(map[string]string{"error": message})
}

func unauthorized(rw http.ResponseWriter, message string) {
	rw.Header().Set("WWW-Authenticate", "Bearer")
	httpError(rw, http.StatusUnauthorized, message)
}

func run(cfg *config) error {
	if err := prepareRoot(cfg.root); err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/_deploy", newServer(cfg, newVerifier(cfg.audience), time.Now))
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write([]byte("ok\n"))
	})
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Minute,
		WriteTimeout:      15 * time.Minute,
		IdleTimeout:       time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	//nolint:gosec // G706: the values are the operator's flags, not request data
	log.Printf("listening on %s, publishing to %s for owner IDs %s", cfg.listen, cfg.root, strings.Join(cfg.allowedOwnerIDs, ", "))

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// A second signal ends the process straight away.
	stop()
	log.Printf("shutting down, running deploys get %s to finish", shutdownTimeout)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shut down with deploys still running: %w", err)
	}
	return nil
}

func main() {
	cfg, err := parseFlags(os.Args[0], os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	if err := run(cfg); err != nil {
		log.Fatal(err)
	}
}
