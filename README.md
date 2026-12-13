# Xbox 360 USB to hypervisor exploit chain

This repository contains a full hardware agnostic Xbox 360 exploit chain
that compromises the hypervisor and allows executing unsigned code should
as the open source Xenon Linux Loader.

## Kernel exploit

We overflow a thread record in the HFS+ driver (added to support Mac formatted
iPods lol), to achieve link register compromise and a small rop chain on a system
threads stack.

This vulnerability was discovered by me performing a code audit with the motivation
of chaining to the IPTV session key overflow.

It was also discovered by [Mena](https://github.com/Pheeeeenom/) with a similar motivation
after being shared the IPTV session key vector

## Hypervisor exploit

From that rop chain we pivot to a larger rop chain, which exploits an indirect stack
buffer overflow in the hypervisor inside the HvxIptvSetSessionKey.

This vulnerability vector was discovered by two people independently in a similar timeframe
- Me (Mate Kukri) using [AI assisted formal verification](https://github.com/kukrimate/xbox-360-hypervisor-verification)
- [Lander Brandt](https://github.com/landaire/), performing a more traditional code audit using Codex Daybreak

There is a detailed write-up provided by Emma (also known as InvoxiPlayGames):
[writeup](https://github.com/InvoxiPlayGames/x360-research/blob/master/exploits/iptv_session_key_overflow.md)

## Running

Download the attached USB image from the releases page and write it, raw, at a sector level
to a USB flash drive, e.g. by using the Unix utility `dd` or something like Balena Etcher.

TODO:
- Make this README better
- Clean up payload generator and add source code
