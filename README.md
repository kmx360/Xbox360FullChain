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

To build the early-boot SMC/SFCX target, patch a raw NAND flash image with
the XELL payloads:

```sh
python3 make_smc_exploit.py --xell xell-2f.bin \
    --flash-in flash.bin --flash-out flash-patched.bin
```

This target requires malicious SMC firmware; the builder only supplies its
fixed payload pages.  The firmware holds Phase1's first RTC query (`0x04`) for
1 ms, then issues one physical SFCX DMA read (`0x07`) from NAND `0xF80000`:
512 data bytes go to blocked stack physical `0x00873E00`, and the 16-byte
spare goes to scratch `0x04018000`, not onto the stack.  It releases the reply
1 ms after DMA.  Saved LR enters `rest29`, skipping the reply-clobbered words;
stage 0 maps and copies the chain from `0xF90000` into unused Phase1 stack and
pivots to it.  Only that initial page uses the SMC's DMA.  XELL is read from
`0xFA0000` in four 64 KB chunks.  These payloads must occupy erased NAND pages
and come only from the patched flash; no descriptor or payload bundle is used.

The NAND patcher accepts raw 512-byte data + 16-byte spare pages (`0x210`
bytes per page), including 16, 64, 256, 512 and 1024 MiB images and 64 MiB
system dumps.  It preserves V0, V1 and V2 metadata and recalculates ECC;
erased data pages do not need empty spare areas.  Data-only images and other
raw formats are rejected.  If a target block is bad, its reserved-block
replacement is used instead; a missing replacement mapping is an error.

The neoxe prototype models that sequence and arms only when stage 0 is
non-erased, so stock NAND remains usable for the HFS+ USB target:

```sh
../neoxe/target/release/neoxe --headless --deterministic --no-gpu \
    --max 5000000000 --stop-pc 0x800000001c040000 \
    --nand flash-patched.bin ../neoxe/testdata
```
