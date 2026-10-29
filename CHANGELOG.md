# Changelog

## 1.0.0 (unreleased)

Hardened fork of `pelipas/vault-plugin-secp256k1` (commit `777c140`), maintained by
deltaDAO. Not backwards compatible with the upstream plugin.

**Changed (Apache-2.0 §4(b) notice of modifications):**
- New API: `keys` (LIST, POST to generate), `keys/<address>` (GET, DELETE),
  `keys/<address>/sign` (POST `{digest}`). Signing is an `update` operation in policies.
- Ported from the HashiCorp Vault SDK to the OpenBao SDK (`openbao/sdk/v2`, `openbao/api/v2`).
- Signing uses `github.com/decred/dcrd/dcrec/secp256k1/v4` (RFC 6979, low-S) instead of
  go-ethereum. The response format is r || s || v with v the recovery id (0/1).
- Addresses must be lower-case and 0x-prefixed; digests must be exactly 32 bytes; requests
  with unexpected fields are refused.
- Nothing about keys, inputs or payloads is logged.

**Removed:**
- Key import (`privateKey` on create): keys are only generated inside OpenBao.
- Key export (`export/accounts/<address>`) and the RSA/PGP export helper.
- The transaction-building `sign` endpoint (legacy/EIP-155 transactions).
- Bitcoin and TRON address types, and with them go-ethereum, btcd and the OKX wallet SDK.

**Fixed (upstream issues):**
- An import with a malformed key logged the raw key input.
- A key-generation error was ignored.
