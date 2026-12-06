# kube-flykms

kube-apiserver plugins backed by [flykms](https://github.com/lstoll/flykms):

- **KMS v2 encryption provider** for Secrets (flykms AES-256-GCM handles).
- **External JWT signer** for service-account tokens
  (`--service-account-signing-endpoint`; flykms ECDSA P-256 → ES256, P-384 → ES384).

One static binary, each plugin on its own Unix socket. It authenticates to
flykms with a static bearer token (the apiserver can't use a service-account
token: it signs them). GCP Cloud KMS support remains for migrating off it and
will be removed.

## Flags

| Flag | |
|---|---|
| `--flykms-url`, `--flykms-token-file` | flykms endpoint and token file (re-read periodically) |
| `--flykms-kms-handles-file` | AES-256-GCM handles, one per line. The first encrypts; all decrypt, chosen by the stored key ID |
| `--flykms-kms-socket-path` | KMS v2 socket for the flykms provider (default `/var/run/kmsplugin/flykms.sock`) |
| `--flykms-jwt-handles-file` | ECDSA handles, one per line, all published as JWT keys |
| `--jwt-socket-path` | External JWT signer socket |
| `--jwt-key-lead-in` | A key signs only once it is this old (from creation), so its public key has propagated (default 24h) |
| `--gcp-kms-key`, `--kms-socket-path` | Transitional GCP KMS v2 provider |
| `--gcp-jwt-key` | Transitional: publish (and, if newest past lead-in, sign with) GCP P-256 key versions |

The KMS v2 key ID is the flykms key ID, which stays the same when flykms
rewraps a handle under a new master key.

## Rotation

- **Secrets key:** create a handle, put it first in the handles file, restart.
  New writes use it; old handles stay listed until every Secret has been
  rewritten (`kubectl get secrets -A -o json | kubectl replace -f -`).
- **JWT key:** add a handle to the file. It is published immediately and
  signs once older than `--jwt-key-lead-in`. Remove the old handle once
  tokens it signed have expired (at most 6h).

## Migrating from GCP KMS

Run both backends at once. The GCP provider keeps its name (it is part of
every stored ciphertext); list the flykms provider first in the
`EncryptionConfiguration` so it takes writes, rewrite all Secrets, then drop
the GCP provider. For JWTs pass both `--gcp-jwt-key` and
`--flykms-jwt-handles-file`; signing moves to flykms after the lead-in.

## Releases

Push a `vX.Y.Z` tag. CI tests and attaches static `linux/amd64` and
`linux/arm64` binaries plus `SHA256SUMS` to a GitHub Release.

## Development

```sh
go test ./...
# Against a real flykms:
KUBE_FLYKMS_TEST_URL=https://... KUBE_FLYKMS_TEST_TOKEN_FILE=... \
KUBE_FLYKMS_TEST_KMS_HANDLES=... KUBE_FLYKMS_TEST_JWT_HANDLES=... \
  go test -run TestLiveFlykms -v ./cmd/kube-flykms
```

The Vagrant setup (`Vagrantfile`, `configure-k3s.sh`) predates the flykms
backend and still wires up the GCP flags.
