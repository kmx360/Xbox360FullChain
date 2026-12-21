"""Build and patch the HFS+ exploit image."""

import os
import struct
import subprocess


def make_volume(work, chain, xell):
    """Create the HFS+ volume with xell and the chain blob."""
    vol = os.path.join(work, "vol.img")
    subprocess.run(["truncate", "-s", "30M", vol], check=True)
    subprocess.run(
        ["mkfs.hfsplus", "-v", "IPTV", vol], check=True, stdout=subprocess.DEVNULL
    )
    chain_file = os.path.join(work, "chain.bin")
    with open(chain_file, "wb") as f:
        f.write(chain)
    env = {
        **os.environ,
        "LIBGUESTFS_BACKEND": os.environ.get("LIBGUESTFS_BACKEND", "direct"),
    }
    subprocess.run(
        [
            "guestfish",
            "--rw",
            "-a",
            vol,
            "-m",
            "/dev/sda",
            "upload",
            xell,
            "/xell-2f.bin",
            ":",
            "mkdir-p",
            "/$SystemUpdate",
            ":",
            "upload",
            chain_file,
            "/$SystemUpdate/systemupdate2pre.xex",
        ],
        check=True,
        env=env,
    )
    return vol


def patch_catalog(vol, payload):
    """Patch the $SystemUpdate thread record with the overflow payload."""
    with open(vol, "rb") as f:
        data = bytearray(f.read())
    volume_header = 1024
    be = lambda o, n: int.from_bytes(
        data[volume_header + o : volume_header + o + n], "big"
    )
    block_size = be(0x28, 4)
    cat_start = be(0x110 + 16, 4)
    cat_blocks = be(0x110 + 20, 4)
    if cat_blocks < 2:
        raise RuntimeError("catalog fork is too small")

    node0_off = cat_start * block_size
    leaf_off = node0_off + block_size
    leaf = bytearray(data[leaf_off : leaf_off + block_size])
    record_count = int.from_bytes(leaf[10:12], "big")
    pf = lambda o, n: int.from_bytes(leaf[o : o + n], "big")

    def table_entry(i):
        return int.from_bytes(
            leaf[block_size - 2 * (i + 1) : block_size - 2 * i], "big"
        )

    offsets = [table_entry(i) for i in range(record_count)]
    free_off = table_entry(record_count)

    records = []
    for index, off in enumerate(offsets):
        key_len = pf(off, 2)
        parent = pf(off + 2, 4)
        name_len = pf(off + 6, 2)
        name = leaf[off + 8 : off + 8 + 2 * name_len].decode("utf-16-be", "replace")
        data_off = off + 2 + key_len
        rtype = pf(data_off, 2)
        records.append((index, off, data_off, parent, name, rtype))

    folder = next(r for r in records if r[5] == 1 and r[4] == "$SystemUpdate")
    cnid = pf(folder[2] + 8, 4)
    victim = next(r for r in records if r[3] == cnid and r[5] == 3)
    vindex, voff, data_off = victim[0], victim[1], victim[2]

    name_off = data_off + 10
    # Move records after the victim past the oversized name.
    moved = []
    for i in range(vindex + 1, record_count):
        start = offsets[i]
        end = offsets[i + 1] if i + 1 < record_count else free_off
        moved.append((i, bytes(leaf[start:end])))

    struct.pack_into(">H", leaf, data_off, 3)  # folder thread
    struct.pack_into(">H", leaf, data_off + 2, 0)  # reserved
    struct.pack_into(">I", leaf, data_off + 4, cnid)  # parent
    struct.pack_into(">H", leaf, data_off + 8, 0x400)  # oversized name
    leaf[name_off : name_off + len(payload)] = payload

    new_pos = (name_off + len(payload) + 1) & ~1
    table_start = block_size - 2 * (record_count + 1)
    for i, rec in moved:
        if new_pos + len(rec) > table_start:
            raise RuntimeError("moved catalog records do not fit in leaf")
        leaf[new_pos : new_pos + len(rec)] = rec
        struct.pack_into(">H", leaf, block_size - 2 * (i + 1), new_pos)
        new_pos += len(rec)
    struct.pack_into(">H", leaf, block_size - 2 * (record_count + 1), new_pos)
    data[leaf_off : leaf_off + block_size] = leaf
    with open(vol, "wb") as f:
        f.write(data)
    print(f"patched $SystemUpdate CNID {cnid} thread record at leaf offset {voff:#x}")


def wrap_mbr(vol, out):
    """Wrap the volume in a 32 MiB MBR disk image."""
    with open(vol, "rb") as f:
        data = f.read()
    sector = 512
    start_lba = 2048
    total_lba = 65536
    image = bytearray(total_lba * sector)
    mbr = bytearray(sector)
    entry = bytearray(16)
    entry[4] = 0xAF
    struct.pack_into("<I", entry, 8, start_lba)
    struct.pack_into("<I", entry, 12, len(data) // sector)
    mbr[0x1BE:0x1CE] = entry
    mbr[0x1FE:0x200] = b"\x55\xaa"
    image[:sector] = mbr
    image[start_lba * sector : start_lba * sector + len(data)] = data
    with open(out, "wb") as f:
        f.write(image)
    print(f"wrote {out} ({len(image)} bytes)")
