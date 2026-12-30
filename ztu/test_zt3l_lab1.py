"""Тесты на NOR в памяти. Не требуют реального дампа или COM-портов."""
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import zt3l_lab1 as lab
from ztu_probe import BadLink, FLASH

STOCK = bytearray(bytes(range(256)) * (FLASH // 256))
STOCK[8:12] = b"KNLT"
STOCK[0xEC000:0xEC010] = b"_TZE204_sxm7l9xa"
STOCK = bytes(STOCK)
TEST_IMG = b"new app!" + b"KNLT" + b"\x91" * (lab.IMAGE_SIZE - 12)
TEST_LAB3 = b"S1 lab3!" + TEST_IMG[8:256] + b"\x93" * (lab.LAB3_SIZE - 256)


class Nor:
    chunk = 256

    def __init__(self, source):
        self.mem = bytearray(source)
        self.erases = []
        self.writes = []

    def read_page(self, pos):
        assert pos % 256 == 0
        return bytes(self.mem[pos:pos+256])

    def erase_sector(self, pos):
        assert pos % 4096 == 0 and 0 <= pos <= 0x2D000
        self.erases.append(pos)
        self.mem[pos:pos+4096] = b"\xff" * 4096

    def program(self, pos, data):
        assert 0 < len(data) <= 128 and pos % 256 + len(data) <= 256
        assert 0 <= pos <= 0x2E000 - len(data)
        assert self.mem[pos:pos+len(data)] == b"\xff" * len(data)
        self.writes.append(pos)
        self.mem[pos:pos+len(data)] = data


class LabTest(unittest.TestCase):
    def setUp(self):
        self.chip = Nor(STOCK)
        self.logs = []
        self.enterContext(patch.object(lab, "STOCK_SHA", lab.sha(STOCK[:lab.STOCK_END])))
        self.enterContext(patch.object(lab, "IMAGE_SHA", lab.sha(TEST_IMG)))
        self.enterContext(patch.object(lab, "LAB3_SHA", lab.sha(TEST_LAB3)))
        self.enterContext(patch.object(lab, "connect", side_effect=AssertionError("COM запрещён")))

    def simulate(self, mode, confirmation=None, image=TEST_IMG):
        with TemporaryDirectory() as temp, patch("builtins.input", return_value=confirmation) as ask:
            lab.run(self.chip, mode, STOCK, image if mode != "restore" else None,
                    Path(temp), self.logs.append)
            if confirmation is None:
                ask.assert_not_called()
            for f in Path(temp).glob("*.bin"):
                self.assertEqual(f.stat().st_size, FLASH)
            if any(f"{mode.upper()} OK." in s for s in self.logs) and mode != "check":
                self.assertEqual((Path(temp) / "readback.bin").read_bytes(), self.chip.mem)

    def test_check_and_cancel(self):
        self.simulate("check")
        self.simulate("install", "no")
        self.assertFalse(self.chip.erases or self.chip.writes)
        self.assertEqual(self.chip.mem, STOCK)

    def test_install_restore_and_nv(self):
        self.chip.mem[0xE0100] ^= 0x22
        tail = self.chip.mem[lab.LIMIT:]
        self.simulate("install", "INSTALL")
        self.assertEqual(self.chip.erases, list(range(0, 0x2E000, 4096)))
        self.assertEqual(self.chip.writes[-1], 0)
        self.assertEqual(self.chip.mem, TEST_IMG + b"\xff" * 3420 + tail)
        self.chip.mem[0x86000] ^= 0x55
        tail = self.chip.mem[lab.LIMIT:]
        self.chip.chunk = 32
        self.simulate("restore", "RESTORE")
        self.assertEqual(self.chip.mem, STOCK[:lab.LIMIT] + tail)
        self.assertEqual(self.chip.writes[-1], 0)

    def test_lab3_from_stock_only_then_restore(self):
        self.simulate("install", "INSTALL", TEST_LAB3)
        expected = TEST_LAB3.ljust(lab.LIMIT, b"\xff") + STOCK[lab.LIMIT:]
        self.assertEqual(self.chip.mem, expected)
        self.assertEqual(self.chip.writes[-1], 0)
        self.chip.erases.clear()
        self.chip.writes.clear()
        with self.assertRaises(BadLink):
            self.simulate("install", "INSTALL", TEST_IMG)
        self.assertFalse(self.chip.erases or self.chip.writes)
        self.simulate("restore", "RESTORE")
        self.assertEqual(self.chip.mem, STOCK)

    def test_lab3_requires_exact_size_digest_and_same_sector_limit(self):
        for bad in (TEST_LAB3[:-1], TEST_LAB3[:-1] + b"\0", b"OTA" + TEST_LAB3):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                lab.lab_region(bad)
        with patch.object(lab, "LAB3_SIZE", len(TEST_LAB3) + 1), self.assertRaisesRegex(ValueError, "SHA-256"):
            lab.lab_region(TEST_LAB3)
        for size in (lab.LIMIT + 1, lab.LIMIT - lab.SECTOR):
            image = bytes(size)
            with patch.object(lab, "LAB3_SIZE", size), patch.object(lab, "LAB3_SHA", lab.sha(image)), \
                    self.assertRaisesRegex(ValueError, "границы"):
                lab.lab_region(image)

    def test_reject_foreign_board_changed_code_or_bad_image(self):
        for addr in [0xFF001, 0xFE010, 0xFC000, 0x32000, 0x70000, 0x1200]:
            with self.subTest(addr=addr), self.assertRaises(BadLink):
                self.chip.mem[addr] ^= 1
                self.simulate("install")
            self.chip.mem[addr] ^= 1
        self.assertFalse(self.chip.erases or self.chip.writes)
        for backup in [b"X" * 65536, b"!" + STOCK[1:], STOCK[:0xFF000] + b"\xff" * 4096]:
            with self.assertRaises(ValueError):
                lab.validate_backup(backup)
        for image in (TEST_IMG[:-1], TEST_IMG[:-1] + b"\0", STOCK):
            with self.assertRaises(ValueError):
                lab.lab_region(image)

    def test_limits_before_driver(self):
        driver = Mock()
        link = lab.WriteLink(Mock(), driver)
        for pos in (-4096, 1, 0x2E000, 0xFF000):
            with self.assertRaises(ValueError):
                link.erase_sector(pos)
        for pos, n in [(0, 0), (-1, 1), (255, 2), (0x2DFFF, 2), (0, 129)]:
            with self.assertRaises(ValueError):
                link.program(pos, bytes(n))
        driver.FlashEraseSectors.assert_not_called()
        driver.FlashWriteAddr.assert_not_called()

    def test_failed_erase_stops(self):
        self.chip.erase_sector = Mock()
        with self.assertRaisesRegex(BadLink, "не стёрт"):
            self.simulate("install", "INSTALL")
        self.chip.erase_sector.assert_called_once_with(0)
        self.assertFalse(self.chip.writes)

    def test_interruption_then_restore(self):
        original = self.chip.program

        def faulty(pos, data):
            original(pos, data)
            if pos == 8192:
                self.chip.mem[pos] ^= 1

        with patch.object(self.chip, "program", side_effect=faulty), self.assertRaises(BadLink):
            self.simulate("install", "INSTALL")
        self.assertEqual(self.chip.erases, [0, 4096, 8192])
        self.assertEqual(self.chip.mem[8:12], b"\xff" * 4)
        self.simulate("restore", "RESTORE")
        self.assertEqual(self.chip.mem, STOCK)

    def test_final_verification_includes_high_memory(self):
        original = self.chip.program

        def faulty(pos, data):
            original(pos, data)
            if pos == 0:
                self.chip.mem[0xD7000] ^= 1

        with patch.object(self.chip, "program", side_effect=faulty), self.assertRaisesRegex(BadLink, "0D7000"):
            self.simulate("install", "INSTALL")
        self.assertFalse(any("INSTALL OK" in s for s in self.logs))

    def test_plan_without_ports(self):
        with TemporaryDirectory() as temp, redirect_stdout(io.StringIO()):
            ref = Path(temp) / "ref.bin"
            img = Path(temp) / "img.bin"
            ref.write_bytes(STOCK)
            img.write_bytes(TEST_IMG)
            self.assertEqual(lab.main(["plan", "--backup", str(ref), "--image", str(img)]), 0)

    def test_plan_uses_content_not_filename_and_defaults_to_lab1(self):
        with TemporaryDirectory() as temp:
            ref, default, renamed = (Path(temp) / n for n in ("backup.bin", "old.bin", "named lab1.bin"))
            ref.write_bytes(STOCK)
            default.write_bytes(TEST_IMG)
            renamed.write_bytes(TEST_LAB3)
            for args, profile, image in (([], "lab1", TEST_IMG), (["--image", str(renamed)], "lab3", TEST_LAB3)):
                with patch.object(lab, "IMAGE", default), redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(lab.main(["plan", "--backup", str(ref), *args]), 0)
                    self.assertIn(f"{profile} {len(image)} байт. SHA-256 {lab.sha(image)}", out.getvalue())

    def fast(self, mode="install", yes=True, answer=None):
        with TemporaryDirectory() as temp, patch("builtins.input", return_value=answer) as ask, \
                patch.object(lab.probe, "full_read", side_effect=AssertionError("full read in fast mode")):
            path = Path(temp)
            lab.run(self.chip, mode, STOCK, TEST_IMG, path, self.logs.append, fast=True, yes=yes)
            if yes or mode == "check":
                ask.assert_not_called()
            else:
                ask.assert_called_once()
            return {p.name: p.read_bytes() for p in path.iterdir()}

    def test_fast_install_verifies_each_byte_and_reads_only_samples_elsewhere(self):
        self.chip.mem[0x80000] ^= 1  # Реальные данные NV могут отличаться от исходного файла.
        original = bytes(self.chip.mem)
        expected = TEST_IMG + b"\xff" * 3420
        with patch.object(self.chip, "read_page", wraps=self.chip.read_page) as read:
            self.assertEqual(self.fast(), {lab.FAST_FILE: expected})
            self.assertLess(read.call_count * 256, 280 * 1024)
        self.assertEqual(self.chip.mem, expected + original[lab.LIMIT:])
        self.assertEqual(self.chip.erases, list(range(0, 0x2E000, 4096)))
        self.assertEqual(self.chip.writes[-1], 0)
        self.assertIn("INSTALL OK. FAST", self.logs[-1])

    def test_fast_check_and_cancel(self):
        self.assertEqual(self.fast("check", yes=False), {})
        self.assertEqual(self.fast(yes=False, answer=""), {})
        self.assertFalse(self.chip.erases or self.chip.writes)

    def test_fast_install_interactive_with_short_uart_blocks(self):
        self.chip.chunk = 32
        self.assertEqual(self.fast(yes=False, answer="INSTALL")[lab.FAST_FILE], TEST_IMG + b"\xff" * 3420)
        self.assertEqual(self.chip.writes[-1], 0)

    def test_fast_mismatch_before_erase(self):
        for pos in (0, 0x8000, 0x2DFFF, 0x2E000, 0x47401, 0xFC000, 0xFE405, 0xFFFFF):
            with self.subTest(pos=pos), self.assertRaises(BadLink):
                self.chip.mem[pos] ^= 1
                self.fast()
            self.chip.mem[pos] ^= 1
        self.assertFalse(self.chip.erases or self.chip.writes)

    def test_fast_no_header_if_late_corruption_of_earlier_sector_or_padding(self):
        for pos in (0x1234, lab.LIMIT-1):
            self.chip = Nor(STOCK)
            original = self.chip.program

            def faulty(addr, data):
                original(addr, data)
                if addr == 0x2D000:
                    self.chip.mem[pos] ^= 1

            with self.subTest(pos=pos), patch.object(self.chip, "program", side_effect=faulty), \
                    self.assertRaisesRegex(BadLink, "Сплошная проверка"):
                self.fast()
            self.assertNotIn(0, self.chip.writes)
            self.assertEqual(self.chip.mem[8:12], b"\xff" * 4)

    def test_fast_header_and_upper_guards(self):
        for pos in (8, 0xE42, 0x2E001, 0x80000, 0x97001, 0xFE888, 0xFFFFF):
            self.chip = Nor(STOCK)
            original = self.chip.program

            def faulty(addr, data):
                original(addr, data)
                if addr == 0:
                    self.chip.mem[pos] ^= 1

            with self.subTest(pos=pos), patch.object(self.chip, "program", side_effect=faulty), \
                    self.assertRaises(BadLink):
                self.fast()
        self.assertFalse(any("INSTALL OK" in s for s in self.logs))

    def test_fast_cli_requires_explicit_file_and_preserves_restore(self):
        with redirect_stderr(io.StringIO()):
            for mode, option in (("install", "--yes"), ("install", "--fast"), ("restore", "--fast"),
                                 ("restore", "--yes"), ("check", "--yes")):
                with self.subTest(mode=mode, option=option), self.assertRaises(SystemExit) as exc:
                    lab.main([mode, "--backup", "unused", "--data", "COM6", "--reset", "COM5", option])
                self.assertEqual(exc.exception.code, 2)

    def test_fast_cli_reads_requested_file_and_rejects_bad_image(self):
        with TemporaryDirectory() as temp, redirect_stdout(io.StringIO()):
            ref, img = (Path(temp) / n for n in ("dump.bin", "named lab1.bin"))
            ref.write_bytes(STOCK)
            img.write_bytes(TEST_IMG)
            args = ["--backup", str(ref), "--image", str(img), "--fast"]
            self.assertEqual(lab.main(["plan", *args]), 0)
            img.write_bytes(TEST_IMG[:-1] + b"\x00")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                lab.main(["install", *args, "--yes", "--data", "COM6", "--reset", "COM5"])


if __name__ == "__main__":
    unittest.main()
