package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	kmsv2 "k8s.io/kms/apis/v2"
	"lds.li/flykms/client"
	"lds.li/flykms/client/flykmsv1"
)

// flykmsAPI is the part of the flykms client the plugin uses.
type flykmsAPI interface {
	KeyInfo(ctx context.Context, handle string) (*flykmsv1.KeyInfo, error)
	Encrypt(ctx context.Context, handle string, plaintext, associatedData []byte) ([]byte, error)
	Decrypt(ctx context.Context, handle string, ciphertext, associatedData []byte) ([]byte, error)
	SignDigest(ctx context.Context, handle string, digest []byte) ([]byte, error)
}

type flykmsClient struct{ *client.Client }

func (c flykmsClient) SignDigest(ctx context.Context, handle string, digest []byte) ([]byte, error) {
	res, err := c.API().Sign(ctx, &flykmsv1.SignRequest{
		Handle: handle,
		Input:  &flykmsv1.SignRequest_Digest{Digest: digest},
	})
	if err != nil {
		return nil, err
	}
	return res.GetSignature(), nil
}

// readHandles reads one handle per line, ignoring blank lines and # comments.
// The first handle is the active one.
func readHandles(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var hs []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		hs = append(hs, l)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(hs) == 0 {
		return nil, fmt.Errorf("%s: no handles", path)
	}
	return hs, nil
}

// kmsAssociatedData binds plugin ciphertexts to this use.
var kmsAssociatedData = []byte("kube-flykms/kms/v2")

const kmsHealthTTL = 5 * time.Minute

type flykmsKMSKey struct {
	handle string
	keyID  string // flykms key ID: stable across master-key rewraps
}

// flykmsKMSServer is a KMS v2 plugin backed by flykms AES-256-GCM handles.
// The first handle encrypts; every handle can decrypt, selected by the key
// ID the apiserver stored with the ciphertext. Rotating means adding a new
// handle first in the list and keeping the old ones until the stored data
// has been rewritten.
type flykmsKMSServer struct {
	kmsv2.UnimplementedKeyManagementServiceServer

	api     flykmsAPI
	handles []string
	now     func() time.Time

	mu        sync.Mutex
	keys      []flykmsKMSKey // resolved lazily, so a flykms outage at boot doesn't stop the process
	healthAt  time.Time
	healthErr error
}

func (s *flykmsKMSServer) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *flykmsKMSServer) resolve(ctx context.Context) ([]flykmsKMSKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys != nil {
		return s.keys, nil
	}
	keys := make([]flykmsKMSKey, 0, len(s.handles))
	seen := map[string]bool{}
	for i, h := range s.handles {
		info, err := s.api.KeyInfo(ctx, h)
		if err != nil {
			return nil, fmt.Errorf("flykms KMS handle %d: %w", i, err)
		}
		if info.GetAlgorithm() != flykmsv1.Algorithm_ALGORITHM_AES_256_GCM {
			return nil, fmt.Errorf("flykms KMS handle %d (%s) is %v, want AES-256-GCM", i, info.GetKeyId(), info.GetAlgorithm())
		}
		if seen[info.GetKeyId()] {
			return nil, fmt.Errorf("flykms KMS handle %d: duplicate key %s", i, info.GetKeyId())
		}
		seen[info.GetKeyId()] = true
		keys = append(keys, flykmsKMSKey{handle: h, keyID: info.GetKeyId()})
	}
	s.keys = keys
	slog.Info("Resolved flykms KMS keys", "activeKeyID", keys[0].keyID, "numKeys", len(keys))
	return keys, nil
}

func (s *flykmsKMSServer) Status(ctx context.Context, req *kmsv2.StatusRequest) (*kmsv2.StatusResponse, error) {
	keys, err := s.resolve(ctx)
	if err != nil {
		slog.Error("flykms KMS status: resolving keys failed", "error", err)
		return nil, err
	}
	active := keys[0]

	s.mu.Lock()
	now := s.clock()
	if s.healthAt.IsZero() || now.Sub(s.healthAt) >= kmsHealthTTL {
		s.healthErr = s.probe(ctx, active)
		s.healthAt = now
		if s.healthErr != nil {
			slog.Error("flykms KMS health probe failed", "error", s.healthErr)
		}
	}
	herr := s.healthErr
	s.mu.Unlock()

	if herr != nil {
		return nil, herr
	}
	return &kmsv2.StatusResponse{Version: "v2", Healthz: "ok", KeyId: active.keyID}, nil
}

func (s *flykmsKMSServer) probe(ctx context.Context, k flykmsKMSKey) error {
	pt := make([]byte, 32)
	rand.Read(pt)
	ct, err := s.api.Encrypt(ctx, k.handle, pt, kmsAssociatedData)
	if err != nil {
		return fmt.Errorf("probe encrypt: %w", err)
	}
	got, err := s.api.Decrypt(ctx, k.handle, ct, kmsAssociatedData)
	if err != nil {
		return fmt.Errorf("probe decrypt: %w", err)
	}
	if !bytes.Equal(got, pt) {
		return fmt.Errorf("probe round trip mismatch")
	}
	return nil
}

func (s *flykmsKMSServer) Encrypt(ctx context.Context, req *kmsv2.EncryptRequest) (_ *kmsv2.EncryptResponse, err error) {
	start := time.Now()
	defer func() {
		encryptDuration.Observe(time.Since(start).Seconds())
		encryptTotal.WithLabelValues(result(err)).Inc()
	}()

	keys, err := s.resolve(ctx)
	if err != nil {
		return nil, err
	}
	active := keys[0]
	slog.Info("Handling flykms Encrypt request", "uid", req.Uid, "keyID", active.keyID)
	ct, err := s.api.Encrypt(ctx, active.handle, req.Plaintext, kmsAssociatedData)
	if err != nil {
		slog.Error("flykms Encrypt failed", "uid", req.Uid, "error", err)
		return nil, fmt.Errorf("failed to encrypt: %w", err)
	}
	return &kmsv2.EncryptResponse{Ciphertext: ct, KeyId: active.keyID}, nil
}

func (s *flykmsKMSServer) Decrypt(ctx context.Context, req *kmsv2.DecryptRequest) (_ *kmsv2.DecryptResponse, err error) {
	start := time.Now()
	defer func() {
		decryptDuration.Observe(time.Since(start).Seconds())
		decryptTotal.WithLabelValues(result(err)).Inc()
	}()

	keys, err := s.resolve(ctx)
	if err != nil {
		return nil, err
	}
	slog.Info("Handling flykms Decrypt request", "uid", req.Uid, "keyID", req.KeyId)
	for _, k := range keys {
		if k.keyID != req.KeyId {
			continue
		}
		pt, err := s.api.Decrypt(ctx, k.handle, req.Ciphertext, kmsAssociatedData)
		if err != nil {
			slog.Error("flykms Decrypt failed", "uid", req.Uid, "keyID", req.KeyId, "error", err)
			return nil, fmt.Errorf("failed to decrypt: %w", err)
		}
		return &kmsv2.DecryptResponse{Plaintext: pt}, nil
	}
	return nil, fmt.Errorf("no flykms handle configured for key ID %q", req.KeyId)
}

// flykmsJWTSource publishes flykms ECDSA P-256/P-384 handles as JWT keys.
type flykmsJWTSource struct {
	api     flykmsAPI
	handles []string
}

func (f *flykmsJWTSource) Name() string { return "flykms" }

func (f *flykmsJWTSource) Keys(ctx context.Context) ([]jwtKey, error) {
	keys := make([]jwtKey, 0, len(f.handles))
	for i, h := range f.handles {
		info, err := f.api.KeyInfo(ctx, h)
		if err != nil {
			return nil, fmt.Errorf("JWT handle %d: %w", i, err)
		}
		var alg jwtAlg
		switch info.GetAlgorithm() {
		case flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P256_SHA256:
			alg = es256
		case flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P384_SHA384:
			alg = es384
		default:
			return nil, fmt.Errorf("JWT handle %d (%s) is %v, want ECDSA P-256 or P-384", i, info.GetKeyId(), info.GetAlgorithm())
		}
		handle := h
		keys = append(keys, jwtKey{
			kid:     info.GetKeyId(),
			alg:     alg,
			der:     info.GetPublicKey(),
			created: time.Unix(info.GetCreatedUnix(), 0),
			source:  "flykms",
			sign: func(ctx context.Context, digest []byte) ([]byte, error) {
				return f.api.SignDigest(ctx, handle, digest)
			},
		})
	}
	return keys, nil
}

func result(err error) string {
	if err != nil {
		return "error"
	}
	return "success"
}
