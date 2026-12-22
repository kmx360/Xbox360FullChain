#!/usr/bin/env python3
"""Create a sealed, otherwise-empty extended key vault for one CPU key."""

import argparse
import hashlib
import hmac
import os
from pathlib import Path

import rsa

VAULT_SIZE = 0x4000
DIGEST_SIZE = 0x10
CONFOUNDER_OFFSET = DIGEST_SIZE
CONFOUNDER_SIZE = 8
IPTV_KEYS_OFFSET = 0xA18
IPTV_KEY_SIZE = 0x390
DIGEST_SUFFIX = b"\x07\x12"  # Native-endian USHORT 0x0712.


def rc4(key, data):
    """Apply the XeCryptRc4 stream to data."""
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]

    out = bytearray()
    i = j = 0
    for value in data:
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        out.append(value ^ state[(state[i] + state[j]) & 0xFF])
    return bytes(out)


def build_extended(cpu_key, confounder=None):
    """Return an encrypted HV_KEY_VAULT containing only crafted IPTV key material."""
    if len(cpu_key) != 16:
        raise ValueError("the CPU key must be 16 bytes")
    if confounder is None:
        confounder = os.urandom(CONFOUNDER_SIZE)
    if len(confounder) != CONFOUNDER_SIZE:
        raise ValueError("the confounder must be 8 bytes")

    # HvxKeysExCreateKeyVault zeroes the whole vault.  Install only the crafted
    # fixed-size AV key, exactly as the chain's 0x390-byte KeysExSetKey does;
    # the dynamic CRT structure's trailing bytes must not spill into AUTH.
    vault = bytearray(VAULT_SIZE)
    vault[IPTV_KEYS_OFFSET : IPTV_KEYS_OFFSET + IPTV_KEY_SIZE] = rsa.PRIV_KEY[
        :IPTV_KEY_SIZE
    ]
    vault[CONFOUNDER_OFFSET : CONFOUNDER_OFFSET + CONFOUNDER_SIZE] = confounder

    # HvpEncryptKeyVault authenticates Confounder through the end of the vault,
    # derives the RC4 key from that digest, then encrypts the same span.
    vault[:DIGEST_SIZE] = hmac.new(
        cpu_key,
        vault[CONFOUNDER_OFFSET:] + DIGEST_SUFFIX,
        hashlib.sha1,
    ).digest()[:DIGEST_SIZE]
    rc4_key = hmac.new(cpu_key, vault[:DIGEST_SIZE], hashlib.sha1).digest()[
        :DIGEST_SIZE
    ]
    vault[CONFOUNDER_OFFSET:] = rc4(rc4_key, vault[CONFOUNDER_OFFSET:])
    return bytes(vault)


def parse_cpu_key(value):
    text = value.replace(":", "").replace("-", "").replace(" ", "")
    if text.lower().startswith("0x"):
        text = text[2:]
    try:
        key = bytes.fromhex(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("CPU key must be hexadecimal") from exc
    if len(key) != 16:
        raise argparse.ArgumentTypeError("CPU key must contain exactly 16 bytes")
    return key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpu-key", required=True, type=parse_cpu_key)
    parser.add_argument("--out", default="extended.bin", help="vault output file")
    args = parser.parse_args()

    output = Path(args.out)
    output.write_bytes(build_extended(args.cpu_key))
    print(f"wrote {output} ({VAULT_SIZE} bytes)")


if __name__ == "__main__":
    main()
