# eip7212-secp256r1

EIP-7212 secp256r1 (P-256) signature verification simulator in pure Python.

EIP-7212 adds a precompiled contract at address `0x100` that verifies ECDSA
signatures on the NIST P-256 curve — the curve behind Apple Secure Enclave,
Android Keystore and WebAuthn/passkeys. Smart contract wallets can use it to
verify passkey signatures on-chain instead of `ecrecover` (secp256k1).

## Precompile interface

| | |
|---|---|
| Address | `0x100` |
| Input | `msg_hash (32 bytes) \|\| r (32) \|\| s (32) \|\| x (32) \|\| y (32)` = 160 bytes |
| Output | `1` (32-byte big-endian) on success, `0` on failure |
| Gas | 3450 |

Bad input length, out-of-range `r`/`s`, a public key off the curve, or a
failing verification equation all return `0` — never a revert.

## What's inside

`p256.py` — zero dependencies, only the standard library:

- P-256 domain parameters (FIPS 186-4) and point arithmetic (`point_add`,
  `point_double`, `scalar_mult`)
- RFC 6979 deterministic nonces (HMAC-SHA256), low-S normalization
- `sign(d, msg)` / `verify(pub, msg, r, s)` — ECDSA over SHA-256 digests
- `P256Precompile` — mimics the on-chain precompile call, including input
  checks and the fixed 3450 gas cost

## Usage

```bash
python3 p256.py            # demo: keygen, sign, precompile call
python3 p256.py --test     # run the doctests
```

```python
from p256 import public_key, sign, verify, P256Precompile, sha256

d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
pub = public_key(d)
r, s = sign(d, b"passkey login for 0x42")
assert verify(pub, b"passkey login for 0x42", r, s)

pre = P256Precompile()
data = (sha256(b"passkey login for 0x42")
        + r.to_bytes(32, "big") + s.to_bytes(32, "big")
        + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))
assert pre.call(data) == (1, 3450)   # (output, gas)
```

## Verification

- The doctest private key is the FIPS 186-4 P-256 example; the derived public
  key matches the published vector (`x = 0x60fed4ba…`).
- Cross-checked both ways against OpenSSL: OpenSSL-generated P-256 signatures
  verify with this code, and signatures produced here verify with
  `openssl dgst -sha256 -verify`.
- 18 doctests passing (`python3 p256.py --test`).

## Why it matters

Passkeys are the most widely deployed phishing-resistant auth on the web.
EIP-7212 lets a smart contract wallet accept them natively — one precompile
call instead of an expensive in-contract P-256 implementation.
