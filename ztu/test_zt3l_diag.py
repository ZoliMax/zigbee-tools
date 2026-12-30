"""Virtual COM / MSPI tests. No device or private data required."""
import io
import unittest
from contextlib import redirect_stdout
from itertools import count
from types import SimpleNamespace
from unittest.mock import patch

import serial

import zt3l_diag as diag
import ztu_probe as probe
from test_ztu import VirtualUART
from test_zt3l_lab1 import STOCK


class ReadOnlyUART(VirtualUART):
    """Models only 03/05/9F/5A/35. Reject other opcodes before a transaction."""
    def __init__(self, source=STOCK, **kw):
        super().__init__(**kw)
        self.mem = source
        self.fifo = False
        self.tx = None
        self.operations = []
        self.ready = None
        self.replies = {0x9F: bytes.fromhex("c8 60 14"), 5: b"\x30", 0x35: b"\x00", 0x5A: b"SFDP"}
        self.bad_manual = False

    def command(self):
        packet = bytes(sum((b == 0x80) << (7-j) for j, b in enumerate(self.pending[i+1:i+9]))
                       for i in range(0, len(self.pending), 10))
        self.register = int.from_bytes(packet[1:4], "big")
        if packet[4] == 0x80:
            return
        payload = packet[5:-1]
        if self.register == 0xB2:
            self.dividers.append(payload[0])
        elif self.register == 0xB3:
            self.fifo = payload == b"\x80"
        elif self.register == 0x0D:
            if payload == b"\0" and self.tx is None:
                self.tx = bytearray()
                self.ready = None
            elif payload == b"\x01" and self.tx is not None:
                self.tx = None
            elif payload == b"\x0a" and self.fifo and self.ready == 0:
                pass
            else:
                raise AssertionError("Invalid chip select or automatic SPI read")
        elif self.register == 0x0C:
            if self.tx is None or (not self.fifo and len(payload) > 1):
                raise AssertionError("Data without CS/FIFO")
            if not self.tx:
                if payload[0] not in {3, 5, 0x9F, 0x5A, 0x35}:
                    raise AssertionError("Not a read command")
                self.operations.append(payload[0])
            self.tx.extend(payload)
            op = self.tx[0]
            idx = len(self.tx) - {3: 5, 0x5A: 6}.get(op, 2)
            if idx >= 0:
                if self.tx[-1] != 0:
                    raise AssertionError("Missing read clock")
                self.ready = idx
        elif self.register != 0x602:
            raise AssertionError("Unknown register")

    def read(self, n):
        if len(self.pending) >= 50:
            self.command()
        result = bytes(self.pending[:n])
        del self.pending[:n]
        return result

    def write(self, data):
        if bytes(data) != b"\xfe" or self.register != 0x0C:
            return super().write(data)
        if self.ready is None:
            raise AssertionError("Read before clock")
        op = self.tx[0]
        if op == 3:
            val = self.mem[int.from_bytes(self.tx[1:4], "big") + self.ready]
        else:
            val = self.replies[op][self.ready]
        if op == 5 and not self.fifo and self.bad_manual:
            val ^= 4
        self.ready = self.ready + 1 if self.fifo else None
        self.pending.extend(0x80 if val & (1 << bit) else 0xFE for bit in reversed(range(8)))
        self.pending.append(0xFE)
        return 1


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(serial, "Serial", side_effect=AssertionError("hardware forbidden")))
        self.enterContext(patch.object(probe.time, "sleep", lambda _: None))
        self.driver = diag.lab.get_flasher()
        self.driver.time = SimpleNamespace(time=count(0, 10).__next__, sleep=lambda _: None)
        self.enterContext(patch.object(diag.lab, "get_flasher", return_value=self.driver))
        self.logs = []
        self.mem = bytearray(STOCK)
        self.uart = ReadOnlyUART(source=self.mem, baudrate=921600)
        self.uart.port = "DATA"
        self.link = diag.lab.WriteLink(self.uart, self.driver)

    def verify(self, state, bp):
        self.assertEqual(diag.inspect(self.link, STOCK, self.logs.append), (state, bp))
        self.assertIsNone(self.uart.tx)
        self.assertFalse(self.uart.fifo)

    def test_stock_protected(self):
        self.verify("STOCK", "YES")
        self.assertIn(0x35, self.uart.operations)

    def test_blank_unprotected(self):
        self.mem[:4096] = b"\xff"*4096
        self.uart.replies[5] = b"\x10"
        self.verify("BLANK", "NO")

    def test_zbit_partial(self):
        self.uart.replies[0x9F] = diag.ZB
        self.uart.replies[5] = b"\x08"
        self.mem[3195] ^= 0x10
        self.verify("DIFFERENT", "YES")
        self.assertNotIn(0x5A, self.uart.operations)
        self.assertNotIn(0x35, self.uart.operations)

    def test_legacy_gd(self):
        self.uart.replies[0x5A] = bytes(4)
        self.uart.replies[5] = b"\x10"
        self.verify("STOCK", "YES")
        self.assertNotIn(0x35, self.uart.operations)

    def test_unknown_jedec(self):
        self.uart.replies[0x9F] = bytes.fromhex("eb 60 14")
        self.verify("STOCK", "UNKNOWN")
        self.assertNotIn(0x35, self.uart.operations)

    def test_unstable_sr(self):
        self.uart.bad_manual = True
        with self.assertRaisesRegex(probe.BadLink, "SR1"):
            self.verify("STOCK", "YES")

    def test_differing_sector_reads(self):
        with patch.object(diag.lab, "read_sector", side_effect=[STOCK[:4096], b"\xff"*4096]):
            with self.assertRaisesRegex(probe.BadLink, "UNSTABLE"):
                self.verify("STOCK", "YES")

    def test_wrong_board(self):
        self.mem[0xFF000] ^= 1
        with self.assertRaises(probe.BadLink):
            self.verify("STOCK", "YES")

    def test_two_ports(self):
        seen = []
        def factory(**kw):
            instance = ReadOnlyUART(**kw)
            seen.append(instance)
            return instance
        fake = SimpleNamespace(Serial=factory)
        with redirect_stdout(io.StringIO()), diag.lab.connect(fake, "DATA", "RESET", STOCK,
                                                              self.logs.append) as link:
            self.link = link
            self.uart = seen[-1]
            self.verify("STOCK", "YES")
        self.assertEqual([u.port for u in seen], ["RESET", "DATA"])
        self.assertTrue(all(u.closed for u in seen))
        self.assertIn(True, seen[0].rts_history)
        self.assertFalse(any(seen[-1].rts_history))


if __name__ == "__main__":
    unittest.main()
