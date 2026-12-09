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
	// Refetches of the key set are rate limited, so tokens with unknown key IDs cannot trigger
	// unbounded requests to GitHub.
	jwksMinRefetchInterval = time.Minute
)

// claims holds the GitHub Actions OIDC token claims the deployer uses, see
// https://docs.github.com/en/actions/reference/security/oidc#oidc-token-claims
type claims struct {
	Issuer          string   `json:"iss"`
	Audience        audience `json:"aud"`
	ExpiresAt       int64    `json:"exp"`
	NotBefore       int64    `json:"nbf"`
	IssuedAt        int64    `json:"iat"`
	Repository      string   `json:"repository"`
	RepositoryOwner string   `json:"repository_owner"`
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

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	lastFetched time.Time
}

func newVerifier(aud string) *verifier {
	return &verifier{
		jwksURL:  githubOIDCJWKS,
		issuer:   githubOIDCIssuer,
		audience: aud,
		client:   &http.Client{Timeout: 10 * time.Second},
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
	case c.IssuedAt != 0 && now.Add(clockSkew).Before(time.Unix(c.IssuedAt, 0)):
		return nil, errors.New("token issued in the future")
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

func (v *verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if key, ok := v.keys[kid]; ok {
		return key, nil
	}
	// GitHub rotates its signing keys. On an unknown key ID the key set is refetched, at most once
	// per interval.
	if !v.lastFetched.IsZero() && v.now().Sub(v.lastFetched) < jwksMinRefetchInterval {
		return nil, fmt.Errorf("unknown token key %q", kid)
	}
	if err := v.fetchKeys(ctx); err != nil {
		return nil, err
	}
	if key, ok := v.keys[kid]; ok {
		return key, nil
	}
	return nil, fmt.Errorf("unknown token key %q", kid)
}

// fetchKeys must be called with v.mu held.
func (v *verifier) fetchKeys(ctx context.Context) error {
	v.lastFetched = v.now()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch GitHub OIDC keys: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch GitHub OIDC keys: HTTP %d", resp.StatusCode)
	}

	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&set); err != nil {
		return fmt.Errorf("decode GitHub OIDC keys: %w", err)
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
		exponent := int(new(big.Int).SetBytes(e).Int64())
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}
	}
	if len(keys) == 0 {
		return errors.New("GitHub OIDC key set contains no usable keys")
	}
	v.keys = keys
	return nil
}
