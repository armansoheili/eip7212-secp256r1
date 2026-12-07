"""EIP-7212 secp256r1 (P-256) signature verification in pure Python.

EIP-7212 adds a precompiled contract at address ``0x100`` that verifies
ECDSA signatures on the NIST P-256 (secp256r1) curve - the curve used by
Apple Secure Enclave, Android Keystore and WebAuthn/passkeys, so smart
contract wallets can verify passkey signatures on-chain.

Precompile interface (RIP-7212, as proposed in EIP-7212):
    input  = msg_hash (32 bytes) || r (32) || s (32) || x (32) || y (32)
           = 160 bytes total
    output = 1 (32-byte big-endian) on success, 0 on failure
    gas    = 3450

This module implements the curve arithmetic from scratch (no dependencies),
RFC 6979 deterministic nonces (HMAC-SHA256), low-S normalization, and a
``P256Precompile`` class that mimics the on-chain precompile call including
input-length checks and the fixed gas cost.

>>> from p256 import *
>>> # generator is on the curve and has order n
>>> is_on_curve(G)
True
>>> scalar_mult(N, G) is INF
True
>>> # point doubling matches point addition
>>> point_add(G, G) == point_double(G)
True
>>> # sign/verify round trip
>>> d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
>>> pub = public_key(d)
>>> msg = b"hello p256"
>>> r, s = sign(d, msg)
>>> verify(pub, msg, r, s)
True
>>> verify(pub, b"tampered", r, s)
False
>>> verify(pub, msg, r, s ^ 1)
False
>>> # low-S: s is always in the lower half of n
>>> s <= N // 2
True
>>> # precompile: correct call returns 1 and costs 3450 gas
>>> pre = P256Precompile()
>>> h = sha256(msg)
>>> ok, gas = pre.call(h + r.to_bytes(32, "big") + s.to_bytes(32, "big")
...                    + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))
>>> ok, gas
(1, 3450)
>>> # wrong-length input is rejected (output 0, gas still charged)
>>> pre.call(b"\\x00" * 159)
(0, 3450)
>>> # point off the curve is rejected
>>> pre.call(h + r.to_bytes(32, "big") + s.to_bytes(32, "big")
...          + (2).to_bytes(32, "big") + (3).to_bytes(32, "big"))
(0, 3450)
"""

import hashlib
import hmac as hmac_mod

__all__ = [
    "P", "A", "B", "N", "Gx", "Gy", "G", "INF",
    "PRECOMPILE_ADDRESS", "PRECOMPILE_GAS", "PRECOMPILE_INPUT_LEN",
    "sha256", "is_on_curve", "point_add", "point_double", "scalar_mult",
    "public_key", "sign", "verify", "P256Precompile",
]

# --- P-256 domain parameters (FIPS 186-4) -----------------------------------
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
Gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
Gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (Gx, Gy)
INF = None  # point at infinity

PRECOMPILE_ADDRESS = 0x100
PRECOMPILE_GAS = 3450
PRECOMPILE_INPUT_LEN = 160


def sha256(data):
    """SHA-256 digest of *data* (bytes)."""
    return hashlib.sha256(data).digest()


def is_on_curve(point):
    """True if *point* lies on P-256 (the point at infinity counts)."""
    if point is INF:
        return True
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


def _inv(x):
    return pow(x % P, -1, P)


def point_add(p1, p2):
    """Add two curve points (either may be the point at infinity)."""
    if p1 is INF:
        return p2
    if p2 is INF:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return INF
    if p1 == p2:
        return point_double(p1)
    lam = ((y2 - y1) * _inv(x2 - x1)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_double(p):
    """Double a curve point (the point at infinity doubles to itself)."""
    if p is INF:
        return INF
    x, y = p
    if y == 0:
        return INF
    lam = ((3 * x * x + A) * _inv(2 * y)) % P
    x3 = (lam * lam - 2 * x) % P
    y3 = (lam * (x - x3) - y) % P
    return (x3, y3)


def scalar_mult(k, point=G):
    """Return ``k * point`` via double-and-add; ``k`` reduced mod N."""
    k %= N
    result = INF
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1
    return result


def public_key(d):
    """Public key point (x, y) for private scalar *d* (1 <= d < N)."""
    if not 1 <= d < N:
        raise ValueError("private key out of range")
    return scalar_mult(d)


def _rfc6979_k(d, msg_hash):
    """Deterministic nonce k per RFC 6979 with HMAC-SHA256 (P-256)."""
    bx = d.to_bytes(32, "big") + int.from_bytes(msg_hash, "big").to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_mod.new(k, v + b"\x00" + bx, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    k = hmac_mod.new(k, v + b"\x01" + bx, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac_mod.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac_mod.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac_mod.new(k, v, hashlib.sha256).digest()


def sign(d, msg):
    """ECDSA sign *msg* (bytes) with private key *d*.

    The message is hashed with SHA-256 first (EIP-7212 verifies a
    32-byte hash, so hashing is the caller's job on-chain). Returns
    ``(r, s)`` with s normalized to the low half of N.
    """
    if not 1 <= d < N:
        raise ValueError("private key out of range")
    z = int.from_bytes(sha256(msg), "big")
    k = _rfc6979_k(d, sha256(msg))
    r = scalar_mult(k)[0] % N
    if r == 0:
        raise ValueError("unlucky nonce: r == 0")
    s = (pow(k, -1, N) * (z + r * d)) % N
    if s == 0:
        raise ValueError("unlucky nonce: s == 0")
    if s > N // 2:  # low-S normalization
        s = N - s
    return r, s


def verify(pub, msg, r, s):
    """Verify an ECDSA signature ``(r, s)`` over *msg* against *pub* (x, y).

    >>> d = 42
    >>> pub = public_key(d)
    >>> r, s = sign(d, b"check me")
    >>> verify(pub, b"check me", r, s)
    True
    >>> verify(pub, b"check me", 0, s)
    False
    >>> verify(pub, b"check me", r, N)
    False
    >>> verify((2, 3), b"check me", r, s)
    False
    """
    if not is_on_curve(pub):
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(sha256(msg), "big")
    w = pow(s, -1, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    point = point_add(scalar_mult(u1), scalar_mult(u2, pub))
    if point is INF:
        return False
    return point[0] % N == r


class P256Precompile:
    """Mimics the EIP-7212 precompile at address 0x100.

    ``call(input_bytes)`` returns ``(output, gas_used)`` where output is
    1 (valid signature) or 0 (anything invalid), mirroring the on-chain
    behaviour: bad input length, out-of-range r/s, a public key off the
    curve, or a failing equation all yield 0 - never an exception.
    """

    address = PRECOMPILE_ADDRESS
    gas = PRECOMPILE_GAS

    @staticmethod
    def encode_input(h, r, s, pub):
        """Pack one 160-byte precompile input: hash || r || s || x || y.

        >>> pre = P256Precompile()
        >>> d = 7
        >>> pub = public_key(d)
        >>> msg = b"encode me"
        >>> r, s = sign(d, msg)
        >>> data = P256Precompile.encode_input(sha256(msg), r, s, pub)
        >>> len(data)
        160
        >>> pre.call(data)
        (1, 3450)
        >>> P256Precompile.encode_input(b"short", r, s, pub)
        Traceback (most recent call last):
        ...
        ValueError: msg_hash must be 32 bytes
        >>> P256Precompile.encode_input(sha256(msg), 0, s, pub)
        Traceback (most recent call last):
        ...
        ValueError: r/s out of range
        >>> P256Precompile.encode_input(sha256(msg), r, s, (2, 3))
        Traceback (most recent call last):
        ...
        ValueError: public key not on curve
        """
        if len(h) != 32:
            raise ValueError("msg_hash must be 32 bytes")
        if not (1 <= r < N and 1 <= s < N):
            raise ValueError("r/s out of range")
        if not is_on_curve(pub):
            raise ValueError("public key not on curve")
        return (h + r.to_bytes(32, "big") + s.to_bytes(32, "big")
                + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))

    def call(self, data):
        """Verify one 160-byte precompile input; returns (output, gas)."""
        if len(data) != PRECOMPILE_INPUT_LEN:
            return 0, self.gas
        h = data[0:32]
        r = int.from_bytes(data[32:64], "big")
        s = int.from_bytes(data[64:96], "big")
        x = int.from_bytes(data[96:128], "big")
        y = int.from_bytes(data[128:160], "big")
        if not (1 <= r < N and 1 <= s < N):
            return 0, self.gas
        pub = (x, y)
        if not is_on_curve(pub):
            return 0, self.gas
        z = int.from_bytes(h, "big")
        w = pow(s, -1, N)
        u1 = (z * w) % N
        u2 = (r * w) % N
        point = point_add(scalar_mult(u1), scalar_mult(u2, pub))
        if point is INF:
            return 0, self.gas
        return (1 if point[0] % N == r else 0), self.gas


def _demo():
    print("EIP-7212 secp256r1 (P-256) precompile simulator")
    print("precompile address: 0x%03x   gas: %d" % (PRECOMPILE_ADDRESS, PRECOMPILE_GAS))
    d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    pub = public_key(d)
    print("public key x = 0x%064x" % pub[0])
    print("public key y = 0x%064x" % pub[1])
    msg = b"passkey login for 0x42"
    r, s = sign(d, msg)
    print("signature r  = 0x%064x" % r)
    print("signature s  = 0x%064x" % s)
    pre = P256Precompile()
    data = (sha256(msg) + r.to_bytes(32, "big") + s.to_bytes(32, "big")
            + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))
    print("precompile call ->", pre.call(data), "(1 = valid)")
    print("tampered message ->", pre.call(sha256(b"evil") + data[32:]), "(0 = invalid)")
    print("passkey use-case: a wallet contract calls 0x100 to check a")
    print("WebAuthn/P-256 signature instead of secp256k1 ecrecover.")


if __name__ == "__main__":
    import sys
    if "--test" in sys.argv:
        import doctest
        failures, _ = doctest.testmod(verbose=False)
        print("doctests: %s" % ("PASS" if failures == 0 else "%d FAILURES" % failures))
        sys.exit(1 if failures else 0)
    _demo()
