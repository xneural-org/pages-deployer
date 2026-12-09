package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	githubOIDCIssuer = "https://token.actions.githubusercontent.com"
	githubOIDCJWKS   = githubOIDCIssuer + "/.well-known/jwks"
	clockSkew        = 60 * time.Second
	// GitHub issues tokens that are valid for 5 minutes. A longer lifetime is refused, so a token
	// that leaks stays useful only briefly, even if GitHub changes its lifetime.
	maxTokenLifetime = 10 * time.Minute
	// Refetches of the key set are rate limited, so tokens with unknown key IDs cannot trigger
	// unbounded requests to GitHub.
	jwksMinRefetchInterval = time.Minute
	// A failed fetch is retried sooner, so one failure does not lock deploys out for the whole
	// interval.
	jwksRetryInterval = 5 * time.Second
	// The key set is refetched once it is older than this, so keys GitHub has withdrawn do not stay
	// trusted for as long as the process runs.
	jwksMaxAge       = time.Hour
	jwksFetchTimeout = 10 * time.Second
	// GitHub signs with 2048-bit keys.
	minRSAKeyBits = 2048
)

// claims holds the GitHub Actions OIDC token claims the deployer uses, see
// https://docs.github.com/en/actions/reference/security/oidc#oidc-token-claims
type claims struct {
	Issuer    string   `json:"iss"`
	Audience  audience `json:"aud"`
	ExpiresAt int64    `json:"exp"`
	NotBefore int64    `json:"nbf"`
	IssuedAt  int64    `json:"iat"`
	// TokenID is unique per token. The deployer accepts each token once.
	TokenID         string `json:"jti"`
	Repository      string `json:"repository"`
	RepositoryOwner string `json:"repository_owner"`
	// RepositoryOwnerID is the owner's numeric ID, which unlike its name is never reused.
	RepositoryOwnerID string `json:"repository_owner_id"`
	Ref               string `json:"ref"`
	SHA               string `json:"sha"`
	EventName         string `json:"event_name"`
	RunID             string `json:"run_id"`
	WorkflowRef       string `json:"workflow_ref"`
}

// audience accepts the "aud" claim both as a single string and as a list of strings.
type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = audience{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return errors.New("aud must be a string or a list of strings")
	}
	*a = list
	return nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// verifier checks GitHub Actions OIDC tokens (RS256 JWTs) against GitHub's published key set.
type verifier struct {
	jwksURL  string
	issuer   string
	audience string
	client   *http.Client
	now      func() time.Time

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time     // when keys were last fetched successfully
	nextFetch time.Time     // earliest start of the next fetch
	fetching  chan struct{} // closed when the running fetch is done, nil if none is running
	fetchErr  error         // result of the last fetch
}

func newVerifier(aud string) *verifier {
	return &verifier{
		jwksURL:  githubOIDCJWKS,
		issuer:   githubOIDCIssuer,
		audience: aud,
		client:   &http.Client{Timeout: jwksFetchTimeout},
		now:      time.Now,
		keys:     map[string]*rsa.PublicKey{},
	}
}

func (v *verifier) verify(ctx context.Context, token string) (*claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("token is not a JWT")
	}

	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &header); err != nil {
		return nil, fmt.Errorf("decode token header: %w", err)
	}
	// Accept RS256 only. The algorithm is never taken from the token header, which prevents
	// algorithm confusion ("none" or HMAC with the public key as secret).
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported token algorithm %q", header.Alg)
	}

	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("decode token signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return nil, errors.New("invalid token signature")
	}

	var c claims
	if err := decodeSegment(parts[1], &c); err != nil {
		return nil, fmt.Errorf("decode token claims: %w", err)
	}

	now := v.now()
	switch {
	case c.Issuer != v.issuer:
		return nil, fmt.Errorf("unexpected token issuer %q", c.Issuer)
	case !slices.Contains(c.Audience, v.audience):
		return nil, fmt.Errorf("token audience does not include %q", v.audience)
	case c.ExpiresAt == 0 || now.After(time.Unix(c.ExpiresAt, 0).Add(clockSkew)):
		return nil, errors.New("token expired")
	case c.NotBefore != 0 && now.Add(clockSkew).Before(time.Unix(c.NotBefore, 0)):
		return nil, errors.New("token not yet valid")
	case c.IssuedAt == 0:
		return nil, errors.New("token has no issue time")
	case now.Add(clockSkew).Before(time.Unix(c.IssuedAt, 0)):
		return nil, errors.New("token issued in the future")
	case time.Unix(c.ExpiresAt, 0).Sub(time.Unix(c.IssuedAt, 0)) > maxTokenLifetime:
		return nil, fmt.Errorf("token is valid for longer than %v", maxTokenLifetime)
	}
	return &c, nil
}

func decodeSegment(segment string, target any) error {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, target)
}

// key returns the signing key with the given ID. The key set is fetched when the ID is unknown or
// the set is older than jwksMaxAge. If a refresh fails, the keys already known stay in use.
//
// A fetch runs detached from the request that triggered it, and without the lock held: a caller
// that hangs up cannot abort it for everyone else, and tokens signed with known keys are verified
// while it runs.
func (v *verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	for waited := false; ; waited = true {
		v.mu.Lock()
		now := v.now()
		key, known := v.keys[kid]
		if known && (waited || now.Sub(v.fetchedAt) < jwksMaxAge) {
			v.mu.Unlock()
			return key, nil
		}
		if v.fetching == nil {
			if waited || now.Before(v.nextFetch) {
				err := v.fetchErr
				v.mu.Unlock()
				switch {
				case known:
					return key, nil
				case err != nil:
					return nil, err
				}
				return nil, fmt.Errorf("unknown token key %q", kid)
			}
			v.fetching = make(chan struct{})
			go v.refresh(context.WithoutCancel(ctx), v.fetching)
		}
		done := v.fetching
		v.mu.Unlock()

		select {
		case <-done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (v *verifier) refresh(ctx context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, jwksFetchTimeout)
	defer cancel()
	keys, err := v.fetchKeys(ctx)

	v.mu.Lock()
	now := v.now()
	if err == nil {
		v.keys = keys
		v.fetchedAt = now
		v.nextFetch = now.Add(jwksMinRefetchInterval)
	} else {
		v.nextFetch = now.Add(jwksRetryInterval)
	}
	v.fetchErr = err
	v.fetching = nil
	v.mu.Unlock()
	close(done)
}

func (v *verifier) fetchKeys(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch GitHub OIDC keys: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch GitHub OIDC keys: HTTP %d", resp.StatusCode)
	}

	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("decode GitHub OIDC keys: %w", err)
	}

	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		modulus := new(big.Int).SetBytes(n)
		exponent := int(new(big.Int).SetBytes(e).Int64())
		if modulus.BitLen() < minRSAKeyBits || exponent < 3 || exponent%2 == 0 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: modulus, E: exponent}
	}
	if len(keys) == 0 {
		return nil, errors.New("GitHub OIDC key set contains no usable keys")
	}
	return keys, nil
}
