package main

import (
	"context"
	"crypto"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	jwtsignerv1 "k8s.io/externaljwt/apis/v1"
)

const (
	keyRefreshHintSeconds = 3600
	keyCacheTTL           = keyRefreshHintSeconds * time.Second
	// After a failed refresh, keep serving the previous keys and retry this
	// soon rather than failing every request.
	keyRetryAfterError = time.Minute
)

// jwtAlg is a JWS ECDSA algorithm.
type jwtAlg struct {
	name string      // JWS alg
	hash crypto.Hash // digest the key signs
	size int         // bytes per R and S
}

var (
	es256 = jwtAlg{"ES256", crypto.SHA256, 32}
	es384 = jwtAlg{"ES384", crypto.SHA384, 48}
)

// jwtKey is one ECDSA key that can be published and used to sign.
type jwtKey struct {
	kid     string
	alg     jwtAlg
	der     []byte // PKIX SubjectPublicKeyInfo
	created time.Time
	source  string
	// sign signs a digest (alg.hash) and returns an ASN.1 DER ECDSA signature.
	sign func(ctx context.Context, digest []byte) ([]byte, error)
}

// jwtKeySource provides the signing keys from one backend.
type jwtKeySource interface {
	Name() string
	Keys(ctx context.Context) ([]jwtKey, error)
}

// externalJWTServer publishes the keys of every source and signs with the
// newest key that has been around for at least keyLeadIn, so a new key is
// published (and picked up by JWKS consumers) before anything is signed
// with it.
type externalJWTServer struct {
	jwtsignerv1.UnimplementedExternalJWTSignerServer

	sources   []jwtKeySource
	keyLeadIn time.Duration
	now       func() time.Time

	cacheMu     sync.Mutex
	cachedKeys  []jwtKey
	signingKey  *jwtKey
	cacheExpiry time.Time
}

func (s *externalJWTServer) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *externalJWTServer) Metadata(ctx context.Context, req *jwtsignerv1.MetadataRequest) (*jwtsignerv1.MetadataResponse, error) {
	slog.Info("Handling Metadata request")
	return &jwtsignerv1.MetadataResponse{
		MaxTokenExpirationSeconds: int64((6 * time.Hour).Seconds()),
	}, nil
}

// getKeys returns the published keys and the signing key, refreshing them
// from the sources when the cache has expired.
func (s *externalJWTServer) getKeys(ctx context.Context) ([]jwtKey, *jwtKey, error) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	now := s.clock()
	if s.cachedKeys != nil && now.Before(s.cacheExpiry) {
		return s.cachedKeys, s.signingKey, nil
	}

	keys, signing, err := s.loadKeys(ctx, now)
	if err != nil {
		keyCacheRefreshTotal.WithLabelValues("error").Inc()
		if s.cachedKeys == nil {
			return nil, nil, err
		}
		slog.Error("Refreshing JWT keys failed; serving previous keys", "error", err)
		s.cacheExpiry = now.Add(keyRetryAfterError)
		return s.cachedKeys, s.signingKey, nil
	}
	keyCacheRefreshTotal.WithLabelValues("success").Inc()

	s.cachedKeys = keys
	s.signingKey = signing
	s.cacheExpiry = now.Add(keyCacheTTL)
	slog.Info("Refreshed JWT keys", "numKeys", len(keys), "signingKid", signing.kid, "signingSource", signing.source)
	return keys, signing, nil
}

func (s *externalJWTServer) loadKeys(ctx context.Context, now time.Time) ([]jwtKey, *jwtKey, error) {
	var keys []jwtKey
	for _, src := range s.sources {
		ks, err := src.Keys(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", src.Name(), err)
		}
		keys = append(keys, ks...)
	}
	if len(keys) == 0 {
		return nil, nil, fmt.Errorf("no JWT signing keys available")
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k.kid] {
			return nil, nil, fmt.Errorf("duplicate JWT key id %q", k.kid)
		}
		seen[k.kid] = true
	}

	sort.SliceStable(keys, func(i, j int) bool { return keys[i].created.After(keys[j].created) })

	cutoff := now.Add(-s.keyLeadIn)
	signing := -1
	for i, k := range keys {
		if k.created.Before(cutoff) {
			signing = i
			break
		}
	}
	if signing < 0 {
		signing = len(keys) - 1
		slog.Warn("No JWT key has passed the lead-in period; signing with the oldest",
			"kid", keys[signing].kid, "source", keys[signing].source, "keyLeadIn", s.keyLeadIn)
	}
	return keys, &keys[signing], nil
}

func (s *externalJWTServer) FetchKeys(ctx context.Context, req *jwtsignerv1.FetchKeysRequest) (_ *jwtsignerv1.FetchKeysResponse, err error) {
	defer func() {
		if err != nil {
			fetchKeysTotal.WithLabelValues("error").Inc()
		} else {
			fetchKeysTotal.WithLabelValues("success").Inc()
		}
	}()

	keys, _, err := s.getKeys(ctx)
	if err != nil {
		slog.Error("Failed to fetch JWT keys", "error", err)
		return nil, err
	}

	resp := &jwtsignerv1.FetchKeysResponse{
		DataTimestamp:      timestamppb.New(s.clock()),
		RefreshHintSeconds: keyRefreshHintSeconds,
	}
	for _, k := range keys {
		resp.Keys = append(resp.Keys, &jwtsignerv1.Key{KeyId: k.kid, Key: k.der})
	}
	return resp, nil
}

func (s *externalJWTServer) Sign(ctx context.Context, req *jwtsignerv1.SignJWTRequest) (_ *jwtsignerv1.SignJWTResponse, err error) {
	start := time.Now()
	defer func() {
		signDuration.Observe(time.Since(start).Seconds())
		if err != nil {
			signTotal.WithLabelValues("error").Inc()
		} else {
			signTotal.WithLabelValues("success").Inc()
		}
	}()

	_, key, err := s.getKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get signing key: %w", err)
	}

	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}{key.alg.name, "JWT", key.kid})
	if err != nil {
		return nil, err
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(header)
	h := key.alg.hash.New()
	h.Write([]byte(headerB64 + "." + req.Claims))
	digest := h.Sum(nil)

	der, err := key.sign(ctx, digest)
	if err != nil {
		slog.Error("JWT sign failed", "error", err, "kid", key.kid, "source", key.source)
		return nil, fmt.Errorf("failed to sign JWT: %w", err)
	}
	sig, err := ecdsaDERToRaw(der, key.alg.size)
	if err != nil {
		return nil, err
	}

	slog.Debug("Signed JWT", "kid", key.kid, "source", key.source)
	return &jwtsignerv1.SignJWTResponse{
		Header:    headerB64,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}

// ecdsaDERToRaw converts an ASN.1 DER ECDSA signature to the fixed-size
// R||S form JWS uses.
func ecdsaDERToRaw(der []byte, size int) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil {
		return nil, fmt.Errorf("parse ECDSA signature: %w", err)
	}
	if len(rest) != 0 || sig.R == nil || sig.S == nil || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 {
		return nil, fmt.Errorf("malformed ECDSA signature")
	}
	if len(sig.R.Bytes()) > size || len(sig.S.Bytes()) > size {
		return nil, fmt.Errorf("ECDSA signature too large for %d-byte scalars", size)
	}
	out := make([]byte, 2*size)
	sig.R.FillBytes(out[:size])
	sig.S.FillBytes(out[size:])
	return out, nil
}
