package main

import (
	"context"
	"os"
	"testing"
	"time"

	jwtsignerv1 "k8s.io/externaljwt/apis/v1"
	kmsv2 "k8s.io/kms/apis/v2"
	"lds.li/flykms/client"
)

// TestLiveFlykms runs the plugin servers against a real flykms. Set
// KUBE_FLYKMS_TEST_URL, KUBE_FLYKMS_TEST_TOKEN_FILE, and the handle files
// KUBE_FLYKMS_TEST_KMS_HANDLES / KUBE_FLYKMS_TEST_JWT_HANDLES.
func TestLiveFlykms(t *testing.T) {
	url := os.Getenv("KUBE_FLYKMS_TEST_URL")
	if url == "" {
		t.Skip("KUBE_FLYKMS_TEST_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	api := flykmsClient{client.New(url, client.FileToken(os.Getenv("KUBE_FLYKMS_TEST_TOKEN_FILE"), 0))}

	kh, err := readHandles(os.Getenv("KUBE_FLYKMS_TEST_KMS_HANDLES"))
	if err != nil {
		t.Fatal(err)
	}
	k := &flykmsKMSServer{api: api, handles: kh}
	st, err := k.Status(ctx, &kmsv2.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("KMS status: key %s healthz %s", st.KeyId, st.Healthz)
	enc, err := k.Encrypt(ctx, &kmsv2.EncryptRequest{Uid: "live", Plaintext: []byte("live-test")})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := k.Decrypt(ctx, &kmsv2.DecryptRequest{Uid: "live", Ciphertext: enc.Ciphertext, KeyId: enc.KeyId})
	if err != nil || string(dec.Plaintext) != "live-test" {
		t.Fatalf("Decrypt = %v, %v", dec, err)
	}

	jh, err := readHandles(os.Getenv("KUBE_FLYKMS_TEST_JWT_HANDLES"))
	if err != nil {
		t.Fatal(err)
	}
	j := &externalJWTServer{sources: []jwtKeySource{&flykmsJWTSource{api: api, handles: jh}}, keyLeadIn: 0}
	keys, err := j.FetchKeys(ctx, &jwtsignerv1.FetchKeysRequest{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := j.Sign(ctx, &jwtsignerv1.SignJWTRequest{Claims: "e30"})
	if err != nil {
		t.Fatal(err)
	}
	hdr := verify(t, keys.Keys, resp, "e30")
	t.Logf("JWT signed: alg %s kid %s", hdr["alg"], hdr["kid"])
}
