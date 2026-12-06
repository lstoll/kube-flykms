package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	jwtsignerv1 "k8s.io/externaljwt/apis/v1"
	kmsv2 "k8s.io/kms/apis/v2"
	"lds.li/flykms/client/flykmsv1"
)

// fakeFlykms implements flykmsAPI with local keys.
type fakeFlykms struct {
	keys map[string]*fakeKey
	down bool
}

type fakeKey struct {
	info *flykmsv1.KeyInfo
	aes  cipher.AEAD
	ec   *ecdsa.PrivateKey
}

var errDown = errors.New("flykms unavailable")

func newFake() *fakeFlykms { return &fakeFlykms{keys: map[string]*fakeKey{}} }

func (f *fakeFlykms) add(t *testing.T, alg flykmsv1.Algorithm, created time.Time) string {
	t.Helper()
	id := make([]byte, 16)
	rand.Read(id)
	k := &fakeKey{info: &flykmsv1.KeyInfo{KeyId: hex.EncodeToString(id), Algorithm: alg, Policy: "kube1-apiserver", CreatedUnix: created.Unix()}}
	switch alg {
	case flykmsv1.Algorithm_ALGORITHM_AES_256_GCM:
		key := make([]byte, 32)
		rand.Read(key)
		b, _ := aes.NewCipher(key)
		k.aes, _ = cipher.NewGCM(b)
	case flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P256_SHA256, flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P384_SHA384:
		curve := elliptic.P256()
		if alg == flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P384_SHA384 {
			curve = elliptic.P384()
		}
		k.ec, _ = ecdsa.GenerateKey(curve, rand.Reader)
		k.info.PublicKey, _ = x509.MarshalPKIXPublicKey(&k.ec.PublicKey)
	}
	h := "fk1.fake." + k.info.KeyId
	f.keys[h] = k
	return h
}

func (f *fakeFlykms) get(h string) (*fakeKey, error) {
	if f.down {
		return nil, errDown
	}
	k, ok := f.keys[h]
	if !ok {
		return nil, errors.New("bad handle")
	}
	return k, nil
}

func (f *fakeFlykms) KeyInfo(_ context.Context, h string) (*flykmsv1.KeyInfo, error) {
	k, err := f.get(h)
	if err != nil {
		return nil, err
	}
	return k.info, nil
}

func (f *fakeFlykms) Encrypt(_ context.Context, h string, pt, ad []byte) ([]byte, error) {
	k, err := f.get(h)
	if err != nil {
		return nil, err
	}
	n := make([]byte, k.aes.NonceSize())
	rand.Read(n)
	return k.aes.Seal(n, n, pt, ad), nil
}

func (f *fakeFlykms) Decrypt(_ context.Context, h string, ct, ad []byte) ([]byte, error) {
	k, err := f.get(h)
	if err != nil {
		return nil, err
	}
	ns := k.aes.NonceSize()
	return k.aes.Open(nil, ct[:ns], ct[ns:], ad)
}

func (f *fakeFlykms) SignDigest(_ context.Context, h string, digest []byte) ([]byte, error) {
	k, err := f.get(h)
	if err != nil {
		return nil, err
	}
	return ecdsa.SignASN1(rand.Reader, k.ec, digest)
}

func TestReadHandles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "h")
	os.WriteFile(p, []byte("# active first\n fk1.a \n\nfk1.b\n"), 0600)
	hs, err := readHandles(p)
	if err != nil || len(hs) != 2 || hs[0] != "fk1.a" || hs[1] != "fk1.b" {
		t.Fatalf("readHandles = %v, %v", hs, err)
	}
	os.WriteFile(p, []byte("# nothing\n"), 0600)
	if _, err := readHandles(p); err == nil {
		t.Fatal("want error for empty handles file")
	}
}

func TestFlykmsKMSRotation(t *testing.T) {
	ctx := context.Background()
	fk := newFake()
	oldH := fk.add(t, flykmsv1.Algorithm_ALGORITHM_AES_256_GCM, time.Now())
	newH := fk.add(t, flykmsv1.Algorithm_ALGORITHM_AES_256_GCM, time.Now())

	// Data written while oldH was active.
	before := &flykmsKMSServer{api: fk, handles: []string{oldH}}
	encOld, err := before.Encrypt(ctx, &kmsv2.EncryptRequest{Plaintext: []byte("dek-old")})
	if err != nil {
		t.Fatal(err)
	}

	s := &flykmsKMSServer{api: fk, handles: []string{newH, oldH}}
	st, err := s.Status(ctx, &kmsv2.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if st.KeyId != fk.keys[newH].info.KeyId || st.Healthz != "ok" || st.Version != "v2" {
		t.Fatalf("Status = %+v", st)
	}
	encNew, err := s.Encrypt(ctx, &kmsv2.EncryptRequest{Plaintext: []byte("dek-new")})
	if err != nil {
		t.Fatal(err)
	}
	if encNew.KeyId != st.KeyId {
		t.Fatalf("Encrypt key ID %q, want active %q", encNew.KeyId, st.KeyId)
	}
	for _, c := range []struct {
		enc  *kmsv2.EncryptResponse
		want string
	}{{encOld, "dek-old"}, {encNew, "dek-new"}} {
		d, err := s.Decrypt(ctx, &kmsv2.DecryptRequest{Ciphertext: c.enc.Ciphertext, KeyId: c.enc.KeyId})
		if err != nil || string(d.Plaintext) != c.want {
			t.Fatalf("Decrypt(%s) = %v, %v", c.enc.KeyId, d, err)
		}
	}
	if _, err := s.Decrypt(ctx, &kmsv2.DecryptRequest{Ciphertext: encOld.Ciphertext, KeyId: "unknown"}); err == nil {
		t.Fatal("want error for unknown key ID")
	}
}

func TestFlykmsKMSLazyAndHealth(t *testing.T) {
	ctx := context.Background()
	fk := newFake()
	h := fk.add(t, flykmsv1.Algorithm_ALGORITHM_AES_256_GCM, time.Now())
	now := time.Now()
	s := &flykmsKMSServer{api: fk, handles: []string{h}, now: func() time.Time { return now }}

	fk.down = true
	if _, err := s.Status(ctx, &kmsv2.StatusRequest{}); err == nil {
		t.Fatal("want Status error while flykms is down at start")
	}
	fk.down = false
	if _, err := s.Status(ctx, &kmsv2.StatusRequest{}); err != nil {
		t.Fatalf("Status after recovery: %v", err)
	}

	// Health is cached: a brief outage within the TTL doesn't flap Status.
	fk.down = true
	if _, err := s.Status(ctx, &kmsv2.StatusRequest{}); err != nil {
		t.Fatalf("cached Status: %v", err)
	}
	now = now.Add(kmsHealthTTL)
	if _, err := s.Status(ctx, &kmsv2.StatusRequest{}); err == nil {
		t.Fatal("want Status error once the health cache expires during an outage")
	}
}

func TestFlykmsKMSRejectsWrongAlgorithm(t *testing.T) {
	fk := newFake()
	h := fk.add(t, flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P384_SHA384, time.Now())
	s := &flykmsKMSServer{api: fk, handles: []string{h}}
	if _, err := s.Status(context.Background(), &kmsv2.StatusRequest{}); err == nil {
		t.Fatal("want error for non-AES handle")
	}
}

// staticSource is a jwtKeySource over fixed keys (an older backend key).
type staticSource struct {
	keys []jwtKey
	err  error
}

func (s *staticSource) Name() string                           { return "static" }
func (s *staticSource) Keys(context.Context) ([]jwtKey, error) { return s.keys, s.err }

func p256Key(t *testing.T, kid string, created time.Time) jwtKey {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	return jwtKey{kid: kid, alg: es256, der: der, created: created, source: "static",
		sign: func(_ context.Context, d []byte) ([]byte, error) { return ecdsa.SignASN1(rand.Reader, priv, d) }}
}

// verify checks a signed JWT against the published keys and returns its header.
func verify(t *testing.T, keys []*jwtsignerv1.Key, resp *jwtsignerv1.SignJWTResponse, claims string) map[string]string {
	t.Helper()
	hb, _ := base64.RawURLEncoding.DecodeString(resp.Header)
	var hdr map[string]string
	if err := json.Unmarshal(hb, &hdr); err != nil {
		t.Fatal(err)
	}
	var pub *ecdsa.PublicKey
	for _, k := range keys {
		if k.KeyId == hdr["kid"] {
			p, err := x509.ParsePKIXPublicKey(k.Key)
			if err != nil {
				t.Fatal(err)
			}
			pub = p.(*ecdsa.PublicKey)
		}
	}
	if pub == nil {
		t.Fatalf("kid %q not published", hdr["kid"])
	}
	sig, _ := base64.RawURLEncoding.DecodeString(resp.Signature)
	input := []byte(resp.Header + "." + claims)
	var digest []byte
	switch hdr["alg"] {
	case "ES256":
		d := sha256.Sum256(input)
		digest = d[:]
	case "ES384":
		d := sha512.Sum384(input)
		digest = d[:]
	default:
		t.Fatalf("alg %q", hdr["alg"])
	}
	n := len(sig) / 2
	if !ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])) {
		t.Fatalf("signature does not verify (alg %s, kid %s)", hdr["alg"], hdr["kid"])
	}
	return hdr
}

func TestJWTCutoverLeadIn(t *testing.T) {
	ctx := context.Background()
	start := time.Now()
	now := start

	old := p256Key(t, "old-p256", start.Add(-365*24*time.Hour))
	fk := newFake()
	h := fk.add(t, flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P384_SHA384, start)

	s := &externalJWTServer{
		sources:   []jwtKeySource{&staticSource{keys: []jwtKey{old}}, &flykmsJWTSource{api: fk, handles: []string{h}}},
		keyLeadIn: 24 * time.Hour,
		now:       func() time.Time { return now },
	}
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"system:serviceaccount:a:b"}`))

	fetch, err := s.FetchKeys(ctx, &jwtsignerv1.FetchKeysRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(fetch.Keys) != 2 {
		t.Fatalf("published %d keys, want both", len(fetch.Keys))
	}
	resp, err := s.Sign(ctx, &jwtsignerv1.SignJWTRequest{Claims: claims})
	if err != nil {
		t.Fatal(err)
	}
	if hdr := verify(t, fetch.Keys, resp, claims); hdr["kid"] != "old-p256" || hdr["alg"] != "ES256" || hdr["typ"] != "JWT" {
		t.Fatalf("during lead-in signed with %v, want the old ES256 key", hdr)
	}

	now = start.Add(25 * time.Hour) // past lead-in and the cache TTL
	resp, err = s.Sign(ctx, &jwtsignerv1.SignJWTRequest{Claims: claims})
	if err != nil {
		t.Fatal(err)
	}
	if hdr := verify(t, fetch.Keys, resp, claims); hdr["kid"] != fk.keys[h].info.KeyId || hdr["alg"] != "ES384" {
		t.Fatalf("after lead-in signed with %v, want flykms ES384", hdr)
	}
}

func TestJWTServesStaleKeysOnError(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	src := &staticSource{keys: []jwtKey{p256Key(t, "k1", now.Add(-48*time.Hour))}}
	s := &externalJWTServer{sources: []jwtKeySource{src}, keyLeadIn: 24 * time.Hour, now: func() time.Time { return now }}

	if _, err := s.FetchKeys(ctx, &jwtsignerv1.FetchKeysRequest{}); err != nil {
		t.Fatal(err)
	}
	src.err = errDown
	now = now.Add(2 * keyCacheTTL)
	if _, err := s.Sign(ctx, &jwtsignerv1.SignJWTRequest{Claims: "e30"}); err != nil {
		t.Fatalf("Sign with stale keys: %v", err)
	}

	fresh := &externalJWTServer{sources: []jwtKeySource{src}, keyLeadIn: time.Hour}
	if _, err := fresh.FetchKeys(ctx, &jwtsignerv1.FetchKeysRequest{}); err == nil {
		t.Fatal("want error with no keys ever loaded")
	}
}

func TestJWTRejectsDuplicateKid(t *testing.T) {
	now := time.Now()
	s := &externalJWTServer{sources: []jwtKeySource{&staticSource{keys: []jwtKey{p256Key(t, "dup", now), p256Key(t, "dup", now)}}}}
	if _, err := s.FetchKeys(context.Background(), &jwtsignerv1.FetchKeysRequest{}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("want duplicate kid error, got %v", err)
	}
}

func TestServersOverSockets(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	fk := newFake()
	kh := fk.add(t, flykmsv1.Algorithm_ALGORITHM_AES_256_GCM, time.Now())
	jh := fk.add(t, flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P384_SHA384, time.Now())

	serve := func(name string, reg func(*grpc.Server)) *grpc.ClientConn {
		sock := filepath.Join(dir, name)
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		g := grpc.NewServer()
		reg(g)
		go g.Serve(l)
		t.Cleanup(g.Stop)
		c, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	kc := kmsv2.NewKeyManagementServiceClient(serve("kms.sock", func(g *grpc.Server) {
		kmsv2.RegisterKeyManagementServiceServer(g, &flykmsKMSServer{api: fk, handles: []string{kh}})
	}))
	jc := jwtsignerv1.NewExternalJWTSignerClient(serve("jwt.sock", func(g *grpc.Server) {
		jwtsignerv1.RegisterExternalJWTSignerServer(g, &externalJWTServer{sources: []jwtKeySource{&flykmsJWTSource{api: fk, handles: []string{jh}}}, keyLeadIn: time.Hour})
	}))

	enc, err := kc.Encrypt(ctx, &kmsv2.EncryptRequest{Uid: "1", Plaintext: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := kc.Decrypt(ctx, &kmsv2.DecryptRequest{Uid: "2", Ciphertext: enc.Ciphertext, KeyId: enc.KeyId})
	if err != nil || string(dec.Plaintext) != "x" {
		t.Fatalf("Decrypt = %v, %v", dec, err)
	}
	keys, err := jc.FetchKeys(ctx, &jwtsignerv1.FetchKeysRequest{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := jc.Sign(ctx, &jwtsignerv1.SignJWTRequest{Claims: "e30"})
	if err != nil {
		t.Fatal(err)
	}
	verify(t, keys.Keys, resp, "e30")
	if md, err := jc.Metadata(ctx, &jwtsignerv1.MetadataRequest{}); err != nil || md.MaxTokenExpirationSeconds != 6*3600 {
		t.Fatalf("Metadata = %v, %v", md, err)
	}
}
