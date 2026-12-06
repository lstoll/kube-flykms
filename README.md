# kube-flykms

kube-apiserver plugins backed by [flykms](https://github.com/lstoll/flykms):

- **KMS v2 encryption provider** for Secrets (flykms AES-256-GCM handles).
- **External JWT signer** for service-account tokens
  (`--service-account-signing-endpoint`; flykms ECDSA P-256 → ES256, P-384 → ES384).

One static binary, each plugin on its own Unix socket. It authenticates to
flykms with a static bearer token (the apiserver can't use a service-account
token: it signs them). Versions before v0.2.0 also had a GCP Cloud KMS
backend, used to migrate off it.

## Flags

| Flag | |
|---|---|
| `--flykms-url`, `--flykms-token-file` | flykms endpoint and token file (re-read periodically) |
| `--flykms-kms-handles-file` | AES-256-GCM handles, one per line. The first encrypts; all decrypt, chosen by the stored key ID |
| `--flykms-kms-socket-path` | KMS v2 socket for the flykms provider (default `/var/run/kmsplugin/flykms.sock`) |
| `--flykms-jwt-handles-file` | ECDSA handles, one per line, all published as JWT keys |
| `--jwt-socket-path` | External JWT signer socket |
| `--jwt-key-lead-in` | A key signs only once it is this old (from creation), so its public key has propagated (default 24h) |

The KMS v2 key ID is the flykms key ID, which stays the same when flykms
rewraps a handle under a new master key.

## Rotation

- **Secrets key:** create a handle, put it first in the handles file, restart.
  New writes use it; old handles stay listed until every Secret has been
  rewritten (`kubectl get secrets -A -o json | kubectl replace -f -`).
- **JWT key:** add a handle to the file. It is published immediately and
  signs once older than `--jwt-key-lead-in`. Remove the old handle once
  tokens it signed have expired (at most 6h).

## Changing provider

The KMS provider name is stored in every ciphertext. To move between
providers, list the new one first in the `EncryptionConfiguration`, keep the
old one after it, rewrite all Secrets, then drop the old provider.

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
backend and is out of date.
