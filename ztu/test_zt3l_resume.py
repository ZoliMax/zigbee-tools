"""Offline interrupted S_1 installs. No serial device is used."""
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from tempfile import TemporaryDirectory
import serial
import zt3l_resume as app
from test_zt3l_lab1 import Nor, STOCK, TEST_IMG, TEST_LAB3

lab = app.lab
addr = 0xD0AD


class Partial(Nor):
    def __init__(self, gap=128, image=TEST_IMG):
        super().__init__(b"\xff"*gap + image[gap:0xe000] + STOCK[0xe000:])
        self.f = Mock()
        self.change = False

    def block(self, pos, count):
        data = bytearray(self.mem[pos:pos+count])
        if self.change and count == 32 and pos <= addr < pos+count:
            data[addr-pos] ^= 1
        return bytes(data)


class ResumeTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(serial, "Serial", side_effect=AssertionError("COM forbidden")))
        self.enterContext(patch.object(lab, "IMAGE_SHA", lab.sha(TEST_IMG)))
        self.enterContext(patch.object(lab, "STOCK_SHA", lab.sha(STOCK[:lab.STOCK_END])))
        self.chip = Partial()
        self.state = self.enterContext(patch.object(app.gd, "identify", return_value=0))
        self.enterContext(patch.object(app.gd, "expect"))
        self.logs = []

    def simulate(self, mode="resume", yes=True, retries=0, image=TEST_IMG):
        with TemporaryDirectory() as td, patch("builtins.input", return_value=""):
            app.run(self.chip, mode, addr, STOCK, image, Path(td), self.logs.append, yes=yes, retries=retries)
            if self.chip.writes:
                self.assertEqual((Path(td)/lab.FAST_FILE).read_bytes(), lab.lab_region(image))

    def test_lab3_resume_with_same_staged_image(self):
        self.chip = Partial(32, TEST_LAB3)
        # With the header held back, both images have the same first page.
        with self.assertRaisesRegex(app.probe.BadLink, "Первый сектор"):
            self.simulate("inspect", False, image=TEST_IMG)
        self.assertFalse(self.chip.erases or self.chip.writes)
        with patch.object(lab, "LAB3_SHA", lab.sha(TEST_LAB3)):
            self.simulate(image=TEST_LAB3)
        self.assertEqual(self.chip.erases, list(range(0xe000, app.LIMIT, app.S)))
        self.assertEqual(self.chip.mem, TEST_LAB3.ljust(app.LIMIT, b"\xff") + STOCK[app.LIMIT:])

    def test_only_stock_tail_and_damaged_sector_rewritten(self):
        self.chip.mem[addr] ^= 1
        self.simulate()
        self.assertEqual(self.chip.erases, list(range(0xd000, app.LIMIT, app.S)))
        self.assertEqual(self.chip.writes[-4:], [96, 64, 32, 0])
        self.assertEqual(self.chip.mem, lab.lab_region(TEST_IMG)+STOCK[app.LIMIT:])

    def test_no_error_and_short_reserved_block(self):
        self.chip = Partial(32)
        self.simulate()
        self.assertEqual(self.chip.erases, list(range(0xe000, app.LIMIT, app.S)))
        self.assertEqual(self.chip.writes[-1], 0)
        self.assertEqual(self.chip.mem, lab.lab_region(TEST_IMG)+STOCK[app.LIMIT:])

    def test_inspect_and_cancel_do_not_write(self):
        self.simulate("inspect", False)
        self.simulate(yes=False)
        self.assertFalse(self.chip.erases or self.chip.writes)

    def test_unstable_read(self):
        self.chip.change = True
        with self.assertRaisesRegex(app.probe.BadLink, "UNSTABLE"):
            self.simulate()
        self.assertFalse(self.chip.erases or self.chip.writes)

    def test_already_bootable_or_foreign_or_unrecognized(self):
        for pos in (8, 0xff001, 0x2e000, 0xc00, 0xa000):
            self.chip = Partial()
            self.chip.mem[pos:pos+512] = bytes(512)
            with self.subTest(pos=pos), self.assertRaises((ValueError, app.probe.BadLink)):
                self.simulate()
            self.assertFalse(self.chip.erases or self.chip.writes)

    def test_no_adjustment_of_status(self):
        self.state.return_value = 0x1C
        with self.assertRaises(ValueError):
            self.simulate()
        self.assertFalse(self.chip.erases or self.chip.writes)

    def test_late_change_blocks_header(self):
        original = self.chip.program
        def faulty(pos, data):
            original(pos, data)
            if pos == 0x2d000:
                self.chip.mem[0x7832] ^= 1
        with patch.object(self.chip, "program", side_effect=faulty), self.assertRaises(app.probe.BadLink):
            self.simulate()
        self.assertNotIn(0, self.chip.writes)
        self.assertEqual(self.chip.mem[8:12], b"\xff"*4)

    def test_unstable_final_header_preparation(self):
        original = self.chip.program
        def faulty(pos, data):
            original(pos, data)
            if pos == 64:
                self.chip.mem[pos] ^= 1
        with patch.object(self.chip, "program", side_effect=faulty), self.assertRaises(app.probe.BadLink):
            self.simulate()
        self.assertNotIn(0, self.chip.writes)

    def test_confirmed_fault_retries_only_the_failed_sector(self):
        original = self.chip.program
        def faulty(pos, data):
            original(pos, data)
            if pos == 0xe000 and self.chip.erases.count(pos) == 1:
                self.chip.mem[pos+9] ^= 0x08
        with patch.object(self.chip, "program", side_effect=faulty):
            self.simulate(retries=1)
        self.assertEqual(self.chip.erases, [0xe000] + list(range(0xe000, app.LIMIT, app.S)))
        self.assertEqual(self.chip.mem, lab.lab_region(TEST_IMG)+STOCK[app.LIMIT:])

    def test_two_retries_then_stop(self):
        original = self.chip.program
        def faulty(pos, data):
            original(pos, data)
            if pos == 0xe000:
                self.chip.mem[pos+self.chip.erases.count(pos)] ^= 0x08
        with patch.object(self.chip, "program", side_effect=faulty), self.assertRaises(app.probe.BadLink):
            self.simulate(retries=2)
        self.assertEqual(self.chip.erases, [0xe000]*3)
        self.assertNotIn(0, self.chip.writes)

    def test_persistent_fault_and_many_bits(self):
        for mask, attempts in [(1, 2), (0x1f, 1)]:
            self.chip = Partial()
            original = self.chip.program
            def faulty(pos, data):
                original(pos, data)
                if pos == 0xe000:
                    self.chip.mem[pos+9] ^= mask
            with self.subTest(mask=mask), patch.object(self.chip, "program", side_effect=faulty), \
                    self.assertRaises(app.probe.BadLink):
                self.simulate(retries=2)
            self.assertEqual(self.chip.erases, [0xe000]*attempts)
            self.assertNotIn(0, self.chip.writes)

    def test_retry_limit_per_session(self):
        original = self.chip.program
        def faulty(pos, data):
            original(pos, data)
            if not pos % app.S and self.chip.erases.count(pos) == 1:
                self.chip.mem[pos+4] ^= 1
        with patch.object(self.chip, "program", side_effect=faulty), \
                self.assertRaisesRegex(app.probe.BadLink, "лимит"):
            self.simulate(retries=1)
        self.assertEqual(len(self.chip.erases), 2*app.MAX_EXTRA_ERASES+1)
        self.assertNotIn(0, self.chip.writes)

    def test_corruption_in_skipped_chunk(self):
        original = self.chip.program
        def faulty(pos, data):
            original(pos, data)
            if pos == 0xe000:
                self.chip.mem[pos+40] ^= 1
        target = b"a"*32 + b"\xff"*(app.S-32)
        with patch.object(self.chip, "program", side_effect=faulty), \
                self.assertRaisesRegex(app.probe.BadLink, "пропущенный блок"):
            app.program_sector(self.chip, 0xe000, target, self.logs.append, retries=2, guard=lambda: None)
        self.assertEqual(self.chip.erases, [0xe000])

    def test_read_only_glitch_no_erase_retry(self):
        original = self.chip.read_page
        def glitch(pos):
            value = original(pos)
            if pos == 0xe000 and self.chip.writes:
                return bytes([value[0] ^ 1]) + value[1:]
            return value
        with patch.object(self.chip, "read_page", side_effect=glitch), self.assertRaisesRegex(app.probe.BadLink, "UNSTABLE"):
            self.simulate(retries=2)
        self.assertEqual(self.chip.erases, [0xe000])

    def test_retry_rejected_by_guard(self):
        original = self.chip.program
        def faulty(pos, data):
            original(pos, data)
            if pos == 0xe000:
                self.chip.mem[pos+9] ^= 8
                self.chip.mem[0xff800] ^= 1
        with patch.object(self.chip, "program", side_effect=faulty), self.assertRaises(app.probe.BadLink):
            self.simulate(retries=2)
        self.assertEqual(self.chip.erases, [0xe000])

    def test_blank_check_failure_and_io_fault_never_retried(self):
        for error in (None, OSError("timeout")):
            with self.subTest(error=error), patch.object(self.chip, "erase_sector", side_effect=error) as erase, \
                    self.assertRaises((OSError, app.probe.BadLink)):
                self.simulate(retries=2)
            erase.assert_called_once_with(0xe000)
        self.assertFalse(self.chip.writes)

    def test_retry_strategy_on_fresh_install(self):
        self.chip = Partial()
        self.chip.mem[:] = STOCK
        guard = app.guards_before(self.chip, STOCK)
        writer = app.VerifiedSectors(self.chip, self.logs.append, 1, guard, STOCK)
        original = self.chip.program
        def faulty(pos, data):
            original(pos, data)
            if pos in (0x4c60, 0xd0a0, 0xdf60):
                sector = pos // app.S * app.S
                if self.chip.erases.count(sector) == 1:
                    self.chip.mem[pos] ^= 0x08
        region = lab.lab_region(TEST_IMG)
        with patch.object(self.chip, "program", side_effect=faulty):
            actual = lab.write_region(self.chip, None, region, self.logs.append, fast=True, verified_sector=writer)
        self.assertEqual(len(self.chip.erases), 48)
        self.assertEqual(self.chip.erases.count(0x4000), 2)
        self.assertEqual(self.chip.erases.count(0xd000), 2)
        self.assertEqual(self.chip.erases.count(0), 1)
        self.assertEqual(actual, region)
        self.assertEqual(self.chip.mem, region + STOCK[app.LIMIT:])

    def test_no_retry_on_first_sector(self):
        with self.assertRaises(ValueError):
            app.program_sector(self.chip, 0, bytes(app.S), self.logs.append, retries=2, guard=lambda: None)
        self.assertFalse(self.chip.erases or self.chip.writes)


if __name__ == "__main__":
    unittest.main()
