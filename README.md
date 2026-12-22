# Xbox 360 USB to hypervisor exploit chain

This repository contains a fully hardware-agnostic Xbox 360 exploit chain
that compromises the hypervisor and allows executing unsigned code,
such as the open-source Xenon Linux Loader.

## Kernel exploit

We overflow a thread record in the HFS+ driver (added to support Mac-formatted
iPods, lol) to achieve link register compromise and a small ROP chain on a
system thread's stack.

This vulnerability was discovered by me during a code audit, motivated by
the goal of chaining it to the IPTV session key overflow.

It was also discovered by [Mena](https://github.com/Pheeeeenom/), with a similar
motivation, after the IPTV session key vector was shared with them.

## Hypervisor exploit

From that ROP chain we pivot to a larger ROP chain, which exploits an indirect
stack buffer overflow in the hypervisor inside HvxIptvSetSessionKey.

This vulnerability vector was discovered by two people independently in a similar
timeframe:
- Mate Kukri (me), using [AI-assisted formal verification](https://github.com/kukrimate/xbox-360-hypervisor-verification)
- [Lander Brandt](https://github.com/landaire/), performing a more traditional code audit using Codex Daybreak

There is a detailed write-up provided by Emma (also known as InvoxiPlayGames):
[writeup](https://github.com/InvoxiPlayGames/x360-research/blob/master/exploits/iptv_session_key_overflow.md)

## Running

Download the attached USB image from the releases page and write it raw, at
the sector level, to a USB flash drive, e.g., using the Unix utility `dd` or
something like Balena Etcher.

## Building

Requires `mkfs.hfsplus` (hfsprogs), `guestfish` (libguestfs-tools and
libguestfs-hfsplus) and python3:

```sh
python3 make_exploit.py --xell xell-2f.bin --out Xbox360FullChain.img
```

Write the image raw to the USB disk.  The disk must be the first USB
mass-storage device (`\Device\Mass0`).

For manufacturing mode, create an otherwise-empty extended key vault with the
crafted AV key by supplying the target console's 16-byte CPU key:

```sh
python3 make_extended.py --cpu-key 00112233445566778899AABBCCDDEEFF \
    --out extended.bin
```

The output follows the hypervisor's per-console HMAC-SHA1 and RC4 key-vault
sealing process and cannot be used with a different CPU key.  With that file
installed on the target's flash filesystem, build the shorter MFG USB chain:

```sh
python3 make_exploit.py --mfg-mode --xell xell-2f.bin --out mfg.img
```

The MFG chain uses the key loaded by Phase1 and skips animation suspension,
ATTU image mapping, and individual extended-key installation.
