package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"time"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/api/iterator"
)

// gcpJWTSource publishes every enabled EC_SIGN_P256_SHA256 version of a GCP
// KMS CryptoKey. Transitional: kept only until signing has moved to flykms.
type gcpJWTSource struct {
	client  *kms.KeyManagementClient
	keyName string // CryptoKey resource name (not a version)
}

func (g *gcpJWTSource) Name() string { return "gcp:" + g.keyName }

func (g *gcpJWTSource) Keys(ctx context.Context) ([]jwtKey, error) {
	var keys []jwtKey
	it := g.client.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{
		Parent: g.keyName,
		Filter: "state=ENABLED",
	})
	for {
		v, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("list key versions: %w", err)
		}
		if v.Algorithm != kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256 {
			continue
		}
		pk, err := g.client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: v.Name})
		if err != nil {
			return nil, fmt.Errorf("get public key for %s: %w", v.Name, err)
		}
		block, _ := pem.Decode([]byte(pk.Pem))
		if block == nil {
			return nil, fmt.Errorf("failed to decode PEM for version %s", v.Name)
		}
		var created time.Time
		if v.CreateTime != nil {
			created = v.CreateTime.AsTime()
		}
		name := v.Name
		keys = append(keys, jwtKey{
			kid:     gcpKeyID(name),
			alg:     es256,
			der:     block.Bytes,
			created: created,
			source:  "gcp",
			sign: func(ctx context.Context, digest []byte) ([]byte, error) {
				resp, err := g.client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
					Name:   name,
					Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: digest}},
				})
				if err != nil {
					return nil, err
				}
				return resp.Signature, nil
			},
		})
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no enabled EC_SIGN_P256_SHA256 versions found for %s", g.keyName)
	}
	return keys, nil
}

// gcpKeyID is the kid for a GCP key version. It must not change: tokens
// already issued carry it.
func gcpKeyID(keyVersionName string) string {
	h := sha256.Sum256([]byte(keyVersionName))
	return base64.RawURLEncoding.EncodeToString(h[:9])
}
