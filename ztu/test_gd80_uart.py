"""Offline SWS/MSPI integration tests. Only synthetic flash and virtual ports."""
import io
import unittest
from contextlib import redirect_stdout
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import serial

import zt3l_diag as diag
import ztu_probe as probe
from test_zt3l_diag import ReadOnlyUART
from test_zt3l_lab1 import STOCK, TEST_IMG, TEST_LAB3

lab = diag.lab


class GD80UART(ReadOnlyUART):
    """Single-byte GD25LD80. Operations complete at CS high, no busy delay."""

    def __init__(self, source=STOCK, *, sr1=0x1e, **kwargs):
        super().__init__(source=bytearray(source), **kwargs)
        self.memory = self.mem
        self.sr1 = sr1
        self.status_history = [sr1]
        self.commands = []
        self.replies = {0x9f: b"\xc8\x60\x14", 0x5a: bytes(4), 5: bytes([sr1])}
        self.status_stuck = False

    def finish(self, txn):
        self.commands.append(txn)
        if not txn:
            raise AssertionError("Empty SPI transaction")
        op = txn[0]
        if op in (3, 5, 0x9f, 0x5a):
            prefix = {3: 4, 0x5a: 5}.get(op, 1)
            if len(txn) <= prefix or any(txn[prefix:]) or (op == 0x5a and any(txn[1:5])):
                raise AssertionError("Wrong address, dummy or read clock")
            return
        if txn == b"\x04":
            self.sr1 &= ~2
        elif txn == b"\x06":
            self.sr1 |= 2
        elif not self.sr1 & 2 or self.sr1 & 1:
            raise AssertionError("Unarmed or busy")
        elif op == 1:
            if len(txn) != 2 or txn[1] & 3 or (txn[1] ^ self.sr1) & 0xe0:
                raise AssertionError("Only BP bits may change")
            self.sr1 = self.sr1 & ~2 if self.status_stuck else txn[1]
        elif op in (0x20, 2):
            addr = int.from_bytes(txn[1:4], "big")
            data = txn[4:]
            if len(txn) < 4 or addr >= 0x2e000 or self.sr1 & 0x1c:
                raise AssertionError("Protected or out of bounds")
            if op == 0x20:
                if data or addr % 4096:
                    raise AssertionError("Invalid erase")
                self.memory[addr:addr+4096] = b"\xff" * 4096
            else:
                if not 1 <= len(data) <= 128 or addr % 256 + len(data) > 256:
                    raise AssertionError("Invalid program")
                for i, value in enumerate(data):
                    self.memory[addr+i] &= value
            self.sr1 &= ~2
        else:
            raise AssertionError(f"Forbidden opcode {op:#x}")
        if self.status_history[-1] != self.sr1:
            self.status_history.append(self.sr1)
        self.replies[5] = bytes([self.sr1])

    def command(self):
        # Decode complete SWS words when the driver reads its own echo.
        buf = self.pending
        pkt = bytes(sum((v == 0x80) << (7-j) for j, v in enumerate(buf[i+1:i+9]))
                    for i in range(0, len(buf), 10))
        if len(buf) % 10 or pkt[0] != 0x5a:
            raise AssertionError("Bad SWS header")
        self.register = int.from_bytes(pkt[1:4], "big")
        if pkt[4] == 0x80:
            return
        if pkt[4] or pkt[-1] != 0xff:
            raise AssertionError("Bad SWS write")
        data = pkt[5:-1]
        if self.register == 0xb2:
            self.dividers.append(data[0])
        elif self.register == 0xb3 and data in (b"\x80", b"\0"):
            self.fifo = bool(data[0])
        elif self.register == 0x0d:
            if data == b"\0" and self.tx is None:
                self.tx, self.ready = bytearray(), None
            elif data == b"\x01" and self.tx is not None:
                txn, self.tx = bytes(self.tx), None
                self.finish(txn)
            elif not (data == b"\x0a" and self.fifo and self.ready == 0):
                raise AssertionError("Bad CS or automatic read")
        elif self.register == 0x0c:
            if self.tx is None or (not self.fifo and len(data) != 1):
                raise AssertionError("Bad CS or FIFO")
            self.tx.extend(data)
            op = self.tx[0]
            if op in (3, 5, 0x9f, 0x5a):
                idx = len(self.tx) - {3: 5, 0x5a: 6}.get(op, 2)
                if idx >= 0:
                    self.ready = idx
        elif self.register != 0x602:
            raise AssertionError(f"Unexpected register {self.register:#x}")


class GD80Tests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(serial, "Serial", side_effect=AssertionError("No hardware")))
        self.enterContext(patch.object(probe.time, "sleep", lambda _: None))
        self.enterContext(redirect_stdout(io.StringIO()))
        driver = lab.get_flasher()
        driver.time = SimpleNamespace(time=count(0, 10).__next__, sleep=lambda _: None)
        for name in ("FlashUnlock", "FlashEraseAll"):
            self.enterContext(patch.object(driver, name, side_effect=AssertionError(name)))
        self.enterContext(patch.object(lab, "get_flasher", return_value=driver))
        self.enterContext(patch.object(lab, "STOCK_SHA", lab.sha(STOCK[:lab.STOCK_END])))
        self.enterContext(patch.object(lab, "IMAGE_SHA", lab.sha(TEST_IMG)))
        self.logs = []
        self.uart = GD80UART(baudrate=921600)
        self.reset = GD80UART(baudrate=115200)
        self.serial = SimpleNamespace(Serial=lambda **kw: self.reset if kw["baudrate"] == 115200 else self.uart)

    def install(self, image=TEST_IMG, **opts):
        import zt3l_gd80
        with TemporaryDirectory() as folder, lab.connect(self.serial, "DATA", "RESET", STOCK,
                                                         self.logs.append) as link:
            zt3l_gd80.run(link, "install", STOCK, image, Path(folder), self.logs.append,
                           fast=True, yes=True, allow_bp=True, **opts)

    def test_lab3_install_and_bad_hash_before_bp_change(self):
        with patch.object(lab, "LAB3_SHA", lab.sha(TEST_LAB3)):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                self.install(TEST_LAB3[:-1] + b"\0")
            self.assertFalse(any(c[0] in (1, 2, 4, 6, 32) for c in self.uart.commands))
            self.install(TEST_LAB3, retries=0)
        uart = self.uart
        self.assertEqual(uart.memory, TEST_LAB3.ljust(lab.LIMIT, b"\xff") + STOCK[lab.LIMIT:])
        self.assertEqual(uart.sr1, 0)
        self.assertEqual([tx for tx in uart.commands if tx[0] == 1], [b"\x01\0"])
        writes = [tx for tx in uart.commands if tx[0] in (0x20, 2)]
        self.assertEqual(writes[-1], b"\x02\0\0\0" + TEST_LAB3[:32])
        self.assertTrue(any("lab3" in s and lab.sha(TEST_LAB3) in s for s in self.logs))

    def test_driver_retries_only_two_sectors_after_three_wrong_bits(self):
        uart = self.uart
        finish = uart.finish
        faults = {0x4c60, 0xd0ad, 0xdf60}

        def faulty(txn):
            finish(txn)
            if txn[0] != 2:
                return
            start = int.from_bytes(txn[1:4], "big")
            for addr in sorted(faults):
                if start <= addr < start + len(txn) - 4:
                    self.assertTrue(uart.memory[addr] & 1)
                    uart.memory[addr] &= 0xfe
                    faults.remove(addr)

        with patch.object(uart, "finish", new=faulty):
            self.install(retries=1)
        self.assertFalse(faults)
        self.assertTrue(uart.memory == lab.lab_region(TEST_IMG) + STOCK[lab.LIMIT:])
        erases = [int.from_bytes(tx[1:], "big") for tx in uart.commands if tx[0] == 0x20]
        self.assertEqual(erases, sorted([*range(0, lab.LIMIT, lab.SECTOR), 0x4000, 0xd000]))
        writes = [tx for tx in uart.commands if tx[0] in (0x20, 2)]
        self.assertTrue(all(len(tx) <= 36 for tx in writes))
        self.assertEqual(writes[-1], b"\x02\0\0\0" + TEST_IMG[:32])
        self.assertEqual([tx for tx in uart.commands if tx[0] == 1], [b"\x01\0"])
        self.assertEqual(uart.sr1, 0)

    def test_driver_install(self):
        self.install()
        uart = self.uart
        self.assertEqual(uart.memory, lab.lab_region(TEST_IMG) + STOCK[lab.LIMIT:])
        self.assertEqual(uart.sr1, 0)
        self.assertEqual(uart.status_history[:4], [0x1e, 0x1c, 0x1e, 0])
        self.assertEqual([tx for tx in uart.commands if tx[0] == 1], [b"\x01\0"])
        self.assertEqual([int.from_bytes(tx[1:], "big") for tx in uart.commands if tx[0] == 0x20],
                         list(range(0, lab.LIMIT, lab.SECTOR)))
        writes = [tx for tx in uart.commands if tx[0] in (0x20, 2)]
        self.assertEqual(writes[-1][:4], b"\x02\0\0\0")
        self.assertTrue(uart.closed and self.reset.closed)
        self.assertFalse(any(uart.rts_history))
        self.assertFalse(self.reset.commands)

    def test_status_unchanged_aborts(self):
        self.uart.status_stuck = True
        with self.assertRaises((ValueError, RuntimeError, probe.BadLink)):
            self.install()
        self.assertTrue(any(tx[0] == 1 for tx in self.uart.commands))
        self.assertFalse(any(tx[0] in (0x20, 2) for tx in self.uart.commands))
        self.assertEqual(self.uart.memory, STOCK)

    def test_fixture_rejects_bad_commands(self):
        for tx in (b"\x60", b"\x01\0\0", b"\x01\x80", b"\x05", b"\x20\0\0\0"):
            with self.subTest(tx=tx), self.assertRaises(AssertionError):
                self.uart.finish(tx)

    def test_refuse_other_flash_or_status(self):
        for opcode, value in [(0x9f, b"\x5e\x32\x14"), (0x5a, b"SFDP"),
                              (5, b"\x9c"), (5, b"\x5c"), (5, b"\x3c"),
                              (5, b"\x1d"), (5, b"\x10")]:
            self.uart = GD80UART(baudrate=921600)
            self.uart.replies[opcode] = value
            with self.subTest(opcode=opcode, value=value), self.assertRaises(ValueError):
                self.install()
            self.assertFalse(any(c[0] in (1, 2, 4, 6, 32) for c in self.uart.commands))

    def test_ready_waits_for_wip_and_requires_wel_clear(self):
        import zt3l_gd80 as gd
        with patch.object(diag, "spi_read", side_effect=[b"\x01", b"\x03", b"\0"]):
            self.assertTrue(gd.ready_status(None, 0, 3))
        for value in (b"\x01", b"\x02", b"\x1c"):
            with patch.object(diag, "spi_read", return_value=value), self.assertRaises(probe.BadLink):
                gd.ready_status(None, 0, 2)

    def test_cancel_and_explicit_bp_permission(self):
        import zt3l_gd80 as gd
        with self.assertRaises(ValueError):
            gd.run(None, "install", STOCK, TEST_IMG, None, self.logs.append, fast=True, yes=True)
        with lab.connect(self.serial, "DATA", "RESET", STOCK, self.logs.append) as link, \
                patch("builtins.input", return_value=""):
            gd.run(link, "install", STOCK, TEST_IMG, None, self.logs.append, fast=True, allow_bp=True)
        self.assertFalse(any(c[0] in (1, 2, 4, 6, 32) for c in self.uart.commands))

    def test_status_1c_and_restore_without_touching_code(self):
        import zt3l_gd80 as gd
        with lab.connect(self.serial, "DATA", "RESET", STOCK, self.logs.append) as link:
            gd.prepare_status(link, 0x1e, 0x1c, self.logs.append)
            self.assertEqual(self.uart.sr1, 0x1c)
            self.assertFalse(any(c[0] == 1 for c in self.uart.commands))
            gd.prepare_status(link, 0x1c, 0, self.logs.append)
            gd.prepare_status(link, 0, 0x1c, self.logs.append)
            self.assertEqual(self.uart.sr1, 0x1c)
            self.assertEqual([c for c in self.uart.commands if c[0] == 1], [b"\1\0", b"\1\x1c"])
            self.assertEqual(self.uart.memory, STOCK)


if __name__ == "__main__":
    unittest.main()
