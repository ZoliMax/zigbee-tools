"""Offline LAB1 integration checks with the original pvvx driver and a virtual NOR.

Run alongside test_ztu.py with python -m unittest -v test_lab1_uart.
No connected device, real dump or image file is used.
"""
import io
import unittest
from contextlib import redirect_stdout
from itertools import count
from types import SimpleNamespace
from unittest.mock import patch

import serial

import zt3l_lab1 as lab
import ztu_probe as probe
from test_ztu import IMAGE, VirtualUART


class FlashUART(VirtualUART):
    """Reassemble SWS writes at echo time, grouping SPI bytes by chip-select."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.memory = bytearray(IMAGE)
        self.spi = None
        self.wel = False
        self.fifo = False
        self.commands = []
        self.short_status_echo = False

    def finish_spi(self):
        if not self.spi:
            raise AssertionError("Empty SPI transaction")
        txn = bytes(self.spi)
        self.spi = None
        op = txn[0]
        self.commands.append(txn)
        if txn == b"\x06":
            self.wel = True
        elif txn == b"\x05" or (op == 3 and len(txn) == 5):
            return
        elif op in (0x20, 0x02) and self.wel:
            self.wel = False
            start = int.from_bytes(txn[1:4], "big")
            data = txn[4:]
            if len(txn) < 4 or start >= 0x2E000:
                raise AssertionError("Write outside the 46-sector lab image")
            if op == 0x20:
                if data or start % 4096:
                    raise AssertionError("Invalid sector erase")
                self.memory[start:start + 4096] = b"\xff" * 4096
            else:
                if not 1 <= len(data) <= 128 or start % 256 + len(data) > 256:
                    raise AssertionError("Invalid page program")
                for i, byte in enumerate(data):
                    self.memory[start + i] &= byte
        else:
            raise AssertionError(f"Forbidden or unarmed SPI command {op:#x}")

    def command(self):
        if len(self.pending) % 10:
            raise AssertionError("Incomplete SWS word")
        packet = bytes(sum((v == 0x80) << (7 - j) for j, v in enumerate(self.pending[i+1:i+9]))
                       for i in range(0, len(self.pending), 10))
        if packet[0] != 0x5A:
            raise AssertionError("Unexpected SWS header")
        self.register = int.from_bytes(packet[1:4], "big")
        if packet[4] == 0x80:
            return
        if packet[4] != 0 or packet[-1] != 0xFF:
            raise AssertionError("Unexpected SWS frame")
        payload = packet[5:-1]
        if self.register == 0xB2:
            self.dividers.append(payload[0])
        elif self.register == 0xB3:
            self.fifo = payload == b"\x80"
        elif self.register == 0x0D:
            if payload == b"\x00":
                if self.spi is not None:
                    raise AssertionError("Nested chip select")
                self.spi = bytearray()
            elif payload == b"\x0a":
                if self.spi is None or self.spi[:1] != b"\x03":
                    raise AssertionError("Auto read without READ")
                self.pos = int.from_bytes(self.spi[1:4], "big")
            elif payload == b"\x01":
                self.finish_spi()
                if self.short_status_echo and self.commands[-1] == b"\x05":
                    self.short_status_echo = False
                    self.pending.pop()
            else:
                raise AssertionError("Unknown SPI control")
        elif self.register == 0x0C:
            if self.spi is None or (len(payload) > 1 and not self.fifo):
                raise AssertionError("Invalid SPI data transfer")
            self.spi.extend(payload)
        elif self.register != 0x602:
            raise AssertionError(f"Unexpected write to register {self.register:#x}")

    def read(self, n):
        if len(self.pending) >= 50:
            self.command()
        result = bytes(self.pending[:n])
        del self.pending[:n]
        return result

    def write(self, data):
        if bytes(data) != b"\xfe" or self.register != 0x0C:
            return super().write(data)
        if self.port != "DATA" or not self.spi:
            raise AssertionError("Data read on wrong port or without SPI")
        if self.spi[0] == 3:
            value = self.memory[self.pos]
            self.pos += 1
        elif self.spi == b"\x05":
            value = 2 if self.wel else 0
        else:
            raise AssertionError("Unexpected SPI input")
        self.pending.extend(0x80 if value & (1 << bit) else 0xFE for bit in reversed(range(8)))
        # Match the known bad 52 divider in the existing read-only tests.
        if self.dividers[-1] != 52 or self.spi[0] != 3:
            self.pending.append(0xFE)
        return 1


class LabUARTTest(unittest.TestCase):
    def setUp(self):
        self.ports = []
        self.log = []
        self.serial = SimpleNamespace(Serial=self.create_uart, SerialException=serial.SerialException)
        self.enterContext(patch.object(serial, "Serial", side_effect=AssertionError("Real COM forbidden")))
        driver = lab.get_flasher()
        driver.time = SimpleNamespace(time=count(0, 10).__next__, sleep=lambda _: None)
        for name in ("FlashUnlock", "FlashEraseAll"):
            self.enterContext(patch.object(driver, name, side_effect=AssertionError(name)))
        self.enterContext(patch.object(lab, "get_flasher", return_value=driver))
        self.enterContext(patch.object(probe.time, "sleep"))
        self.enterContext(redirect_stdout(io.StringIO()))

    def create_uart(self, **kwargs):
        uart = FlashUART(**kwargs)
        self.ports.append(uart)
        return uart

    def test_driver_roundtrip(self):
        start = 0x2D000
        pos = start + 0xF00
        page = bytes(range(255, -1, -1))
        with lab.connect(self.serial, "DATA", "RESET", IMAGE, self.log.append) as link:
            reset, data = self.ports
            self.assertEqual((reset.port, reset.baudrate), ("RESET", 115200))
            self.assertEqual((data.port, data.baudrate), ("DATA", 921600))
            self.assertEqual(data.dividers[:2], [52, 53])
            self.assertTrue(any(txn[:4] == b"\x03\x03\x00\x00" for txn in data.commands))
            self.assertFalse(any(txn[0] in (6, 2, 0x20) for txn in data.commands))
            data.commands.clear()
            link.erase_sector(start)
            self.assertEqual(link.read_page(pos), b"\xff" * 256)
            link.program(pos, page[:128])
            link.program(pos + 128, page[128:])
            self.assertEqual(link.read_page(pos), page)
            # Inspect the transmitted bytes, not just the virtual flash result.
            mutations = [tx for tx in data.commands if tx[0] not in (3, 5)]
            self.assertEqual(mutations, [
                b"\x06", b"\x20\x02\xd0\x00",
                b"\x06", b"\x02\x02\xdf\x00" + page[:128],
                b"\x06", b"\x02\x02\xdf\x80" + page[128:],
            ])
            self.assertGreaterEqual(data.commands.count(b"\x05"), 3)
            self.assertEqual(data.memory, IMAGE[:start] + b"\xff" * 3840 + page + IMAGE[0x2E000:])
        self.assertIn(True, reset.rts_history)
        self.assertFalse(any(data.rts_history))
        self.assertFalse(reset.rts)
        self.assertTrue(reset.closed and data.closed)

    def test_short_final_status_echo(self):
        with lab.connect(self.serial, "DATA", "RESET", IMAGE, self.log.append) as link:
            data = self.ports[-1]
            data.short_status_echo = True
            # BUSY cleared but closing the status transaction lost an echo byte.
            with self.assertRaises((probe.BadLink, OSError, RuntimeError)):
                link.erase_sector(0x1000)
            self.assertFalse(data.short_status_echo)
            self.assertLessEqual(sum(tx[0] == 0x20 for tx in data.commands), 1)
            self.assertFalse(any(tx[0] == 2 for tx in data.commands))
        self.assertTrue(all(u.closed for u in self.ports))


if __name__ == "__main__":
    unittest.main()
