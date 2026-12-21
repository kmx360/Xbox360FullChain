import unittest

import nand


def erased_blocks(count=4):
    return bytearray(b"\xff" * (count * 32 * nand.RAW_PAGE_SIZE))


class SparseHeader:
    """Just enough of a flash image to exercise geometry detection."""

    def __init__(self, size, header=0, gb_marker=False):
        self.size = size
        self.header = header
        self.gb_marker = gb_marker

    def __len__(self):
        return self.size

    def __getitem__(self, index):
        if index == 0x205:
            return self.header
        if self.gb_marker:
            return {524: 0x2C, 519: 5, 520: 0x30, 521: 4}.get(index, 0xFF)
        return 0xFF


class NandPatchTests(unittest.TestCase):
    def test_full_nand_sizes_and_system_dump_geometry(self):
        self.assertEqual(
            nand.pages_per_block(SparseHeader(nand.FULL_256MB_RAW_SIZE)), 256
        )
        self.assertEqual(
            nand.pages_per_block(SparseHeader(nand.FULL_512MB_RAW_SIZE)), 256
        )
        self.assertEqual(
            nand.pages_per_block(SparseHeader(nand.FULL_1024MB_RAW_SIZE)), 512
        )
        self.assertEqual(nand.pages_per_block(SparseHeader(0x1080000)), 32)
        self.assertEqual(
            nand.pages_per_block(SparseHeader(nand.SYSTEM_RAW_SIZE, 0xFF)), 32
        )
        self.assertEqual(nand.pages_per_block(SparseHeader(nand.SYSTEM_RAW_SIZE)), 256)
        self.assertEqual(
            nand.pages_per_block(SparseHeader(nand.SYSTEM_RAW_SIZE, gb_marker=True)),
            512,
        )

    def test_erased_page_ecc_matches_jrunner(self):
        self.assertEqual(
            nand.calculate_ecc(b"\xff" * nand.RAW_PAGE_SIZE), bytes.fromhex("c0dbe955")
        )

    def test_data_is_written_and_metadata_is_preserved(self):
        flash = erased_blocks()
        flash[528 + 512 : 528 + 524] = bytes.fromhex("0102030405ff060708090a0b")
        payload = bytes([0x08, 0x15, 0x20, 0x33, 0xAB])
        patched = nand.patch_pages(flash, [(0x200, payload)])
        self.assertEqual(patched[528:533], payload)
        self.assertEqual(patched[528 + 512 : 528 + 524], flash[528 + 512 : 528 + 524])
        self.assertEqual(patched[1052:1056], bytes.fromhex("c0734950"))

    def test_occupied_data_is_rejected_even_with_erased_metadata(self):
        flash = erased_blocks()
        flash[0] = 0
        with self.assertRaisesRegex(RuntimeError, "not erased"):
            nand.patch_pages(flash, [(0, b"payload")])

    def test_small_block_bad_marker_is_rejected(self):
        flash = erased_blocks()
        flash[0x205] = 0
        with self.assertRaisesRegex(RuntimeError, "bad block"):
            nand.patch_pages(flash, [(0, b"payload")])

    def test_empty_spare_is_rejected_as_a_bad_block(self):
        flash = erased_blocks()
        flash[528 + 512 : 528 + 528] = b"\x00" * nand.SPARE_SIZE
        with self.assertRaisesRegex(RuntimeError, "bad block"):
            nand.patch_pages(flash, [(0x200, b"payload")])

    def test_every_payload_block_is_checked(self):
        flash = erased_blocks()
        middle = 32 * nand.RAW_PAGE_SIZE
        flash[middle + 0x205] = 0
        with self.assertRaisesRegex(RuntimeError, "bad block"):
            nand.patch_pages(flash, [(0, b"\xff" * (3 * 32 * nand.DATA_SIZE))])

    def test_bad_target_uses_its_reserved_replacement(self):
        flash = bytearray(b"\xff" * 0x1080000)
        target_block = 1
        replacement_block = 0x3FF
        flash[target_block * 32 * nand.RAW_PAGE_SIZE + 0x205] = 0
        for page in (0, 31):
            raw = (replacement_block * 32 + page) * nand.RAW_PAGE_SIZE
            spare = raw + nand.DATA_SIZE
            flash[spare : spare + 4] = target_block.to_bytes(4, "little")
        payload = b"replacement"
        patched = nand.patch_pages(
            flash, [(target_block * 32 * nand.DATA_SIZE, payload)]
        )
        raw = replacement_block * 32 * nand.RAW_PAGE_SIZE
        self.assertEqual(patched[raw : raw + len(payload)], payload)
        source = flash[target_block * 32 * nand.RAW_PAGE_SIZE]
        self.assertEqual(source, 0xFF)

    def test_big_block_markers_are_checked_only_on_the_first_page(self):
        block = bytearray(b"\xff" * (256 * nand.RAW_PAGE_SIZE))
        self.assertFalse(nand._block_is_bad(block, 0, 256))
        block[0x200] = 0
        self.assertTrue(nand._block_is_bad(block, 0, 256))

    def test_wrong_raw_page_size_and_out_of_range_payloads_are_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "page\\+spare"):
            nand.patch_pages(b"\xff" * 527, [(0, b"payload")])
        with self.assertRaisesRegex(RuntimeError, "beyond the end"):
            nand.patch_pages(erased_blocks(1), [(32 * nand.DATA_SIZE, b"payload")])


if __name__ == "__main__":
    unittest.main()
