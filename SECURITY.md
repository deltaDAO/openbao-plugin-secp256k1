# Security

Report vulnerabilities privately through the repository's security advisories ("Report a vulnerability"). Do not open public issues.

## Security model

- Keys are generated inside OpenBao (`POST keys`) and stored in the plugin's storage, which
  OpenBao encrypts with its barrier key (AES-256-GCM) and seal-wraps where the seal supports it.
- There is no API that returns or accepts a private key. Recovery of a lost key is not
  possible; plan rotation instead (generate a new key, move funds, delete the old key).
- The plugin signs any 32-byte digest it is given. **Authorisation of *what* is signed is
  the caller's job:** give the `sign` path only to a service that computes the digest itself
  after its own policy check (e.g. the nautilus-mcp signer), never to end users.
- Residual risk: while OpenBao is unsealed, the key is in its process memory during
  signing. An attacker with root on the OpenBao host can read it. An HSM removes this risk;
  this plugin does not.

## Recommended policies

Signing service (one key):

```hcl
path "secp/keys/0x<address>/sign" { capabilities = ["update"] }
path "secp/keys/0x<address>"      { capabilities = ["read"] }
```

Key ceremony (administrators, short-lived token): `create`/`update` and `list` on
`secp/keys`, `delete` on `secp/keys/*`.
