"""J-Runner-compatible raw NAND patching (data pages followed by metadata)."""

DATA_SIZE = 0x200
SPARE_SIZE = 0x10
RAW_PAGE_SIZE = DATA_SIZE + SPARE_SIZE
SYSTEM_RAW_SIZE = 0x4200000
FULL_256MB_RAW_SIZE = 0x10800000
FULL_512MB_RAW_SIZE = 0x21000000
FULL_1024MB_RAW_SIZE = 0x42000000


def _signed32(value):
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value & 0x80000000 else value


def calculate_ecc(raw_page):
    """Return the four trailing ECC bytes, matching J-Runner's calcecc."""
    assert len(raw_page) == RAW_PAGE_SIZE
    raw_page = bytearray(raw_page)
    # addecc_v2 builds a new spare with the trailing ECC word cleared.
    raw_page[-4:] = b"\x00" * 4
    value = 0
    for bit in range(0x1066):
        if bit & 31 == 0:
            word = int.from_bytes(raw_page[bit // 8 : bit // 8 + 4], "little")
            v = _signed32(~word)
        value = _signed32(value ^ (v & 1))
        v >>= 1
        if value & 1:
            value = _signed32(value ^ 0x6954559)
        value >>= 1
    value = _signed32(~value)
    return ((value << 6) & 0xFFFFFFFF).to_bytes(4, "little")


def _has_1024mb_geometry_marker(flash):
    for spare in range(DATA_SIZE, min(len(flash), SYSTEM_RAW_SIZE), RAW_PAGE_SIZE):
        if (
            flash[spare + 12] & 0x3F == 0x2C
            and flash[spare + 7] == 0x05
            and flash[spare + 8] == 0x30
            and flash[spare + 9] == 0x04
        ):
            return True
    return False


def pages_per_block(flash):
    """Apply J-Runner's geometry detection to a raw (data + spare) image."""
    size = len(flash)
    if size == FULL_1024MB_RAW_SIZE:
        return 512
    if size in (FULL_256MB_RAW_SIZE, FULL_512MB_RAW_SIZE):
        return 256
    if size < SYSTEM_RAW_SIZE:
        return 32
    if flash[0x205] == 0xFF:
        return 32
    return 512 if _has_1024mb_geometry_marker(flash) else 256


def _block_is_bad(flash, first_page, pages_per_block):
    """Apply J-Runner's marker and empty-spare checks to one whole block."""
    big_block = pages_per_block > 32
    marker = 0x200 if big_block else 0x205
    for page in range(first_page, first_page + pages_per_block):
        raw = page * RAW_PAGE_SIZE
        if raw + RAW_PAGE_SIZE > len(flash):
            raise RuntimeError("payload block is truncated in the raw flash image")
        if flash[raw + DATA_SIZE : raw + RAW_PAGE_SIZE] == b"\x00" * SPARE_SIZE:
            return True
        if flash[raw + marker] != 0xFF and (not big_block or page == first_page):
            return True
    return False


def _replacement_block(flash, first_page, block_pages):
    if not _block_is_bad(flash, first_page, block_pages):
        return first_page

    # This is J-Runner's CheckIfRemapped: a populated reserved block whose
    # first or last page identifies the bad block is its replacement.
    system_blocks = (
        0x400 if block_pages == 32 else SYSTEM_RAW_SIZE // (block_pages * RAW_PAGE_SIZE)
    )
    reserve_count = 0x10 if block_pages == 512 else 0x20
    reserve_start = system_blocks - reserve_count
    big_block = block_pages > 32
    id_offset = 0x201 if big_block else 0x200
    marker_offset = 0x200 if big_block else 0x205
    bad_id = f"{first_page // block_pages:08x}"
    block_size = block_pages * RAW_PAGE_SIZE
    for slot in range(reserve_count - 1, 0, -1):
        block = (reserve_start + slot) * block_pages * RAW_PAGE_SIZE
        end = block + block_size
        if end > len(flash):
            continue
        first_spare = flash[block + DATA_SIZE : block + RAW_PAGE_SIZE]
        last_spare = flash[end - SPARE_SIZE : end]
        if first_spare == b"\xff" * SPARE_SIZE and last_spare == b"\xff" * SPARE_SIZE:
            continue
        if first_spare == last_spare == b"\x00" * SPARE_SIZE:
            continue
        if (
            flash[block + marker_offset] != 0xFF
            and flash[end - SPARE_SIZE + marker_offset - DATA_SIZE] != 0xFF
        ):
            continue
        start_id = flash[block + id_offset : block + id_offset + 4][::-1].hex()
        end_id = flash[
            end - (RAW_PAGE_SIZE - id_offset) : end - (RAW_PAGE_SIZE - id_offset) + 4
        ][::-1].hex()
        if bad_id in (start_id, end_id):
            return (reserve_start + slot) * block_pages
    raise RuntimeError(
        f"payload requires bad block at logical data address "
        f"{first_page * DATA_SIZE:#x}, but no replacement block is present"
    )


def patch_pages(flash, payloads):
    """Patch (logical data address, bytes) tuples into a raw NAND image."""
    if len(flash) % RAW_PAGE_SIZE:
        raise RuntimeError(
            f"raw flash size {len(flash):#x} is not a multiple of "
            f"page+spare size {RAW_PAGE_SIZE:#x}"
        )

    prepared = []
    capacity = len(flash) // RAW_PAGE_SIZE * DATA_SIZE
    for flash_addr, data in payloads:
        if flash_addr % DATA_SIZE:
            raise RuntimeError("payload flash address is not NAND-page aligned")
        data += b"\x00" * (-len(data) % DATA_SIZE)
        if not data or flash_addr + len(data) > capacity:
            raise RuntimeError("payload extends beyond the end of flash")
        prepared.append((flash_addr, data))

    if not prepared:
        return bytes(flash)

    block_pages = pages_per_block(flash)
    affected_blocks = set()
    for flash_addr, data in prepared:
        first_page = flash_addr // DATA_SIZE
        last_page = (flash_addr + len(data) - 1) // DATA_SIZE
        for block in range(first_page // block_pages, last_page // block_pages + 1):
            affected_blocks.add(block * block_pages)
    destinations = {
        first_page: _replacement_block(flash, first_page, block_pages)
        for first_page in sorted(affected_blocks)
    }

    patched = bytearray(flash)
    erased = b"\xff" * DATA_SIZE
    used_destinations = set()
    for flash_addr, data in prepared:
        for off in range(0, len(data), DATA_SIZE):
            page = (flash_addr + off) // DATA_SIZE
            block = page // block_pages * block_pages
            destination = destinations[block] + page % block_pages
            if destination in used_destinations:
                raise RuntimeError("payload pages collide after bad-block relocation")
            used_destinations.add(destination)
            raw = destination * RAW_PAGE_SIZE
            if flash[raw : raw + DATA_SIZE] != erased:
                raise RuntimeError(
                    f"payload flash data page {flash_addr + off:#x} is not erased"
                )
            patched[raw : raw + DATA_SIZE] = data[off : off + DATA_SIZE]
            # Bytes 0..11 retain the layout's block IDs, filesystem metadata
            # and bad-block markers.  Only the common trailing ECC changes.
            patched[raw + RAW_PAGE_SIZE - 4 : raw + RAW_PAGE_SIZE] = calculate_ecc(
                patched[raw : raw + RAW_PAGE_SIZE]
            )
    return bytes(patched)
