"""Офлайн-проверка обёрток с pyserial и исходным TLSR825xComFlasher.py.

Положите тест рядом со скриптами и запустите python -m unittest -v test_ztu.
Все порты виртуальные. Временные файлы содержат только искусственные данные.
"""
import io
import unittest
from contextlib import redirect_stdout
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import serial

import ztu_probe as probe
import ztu_read as reader


# Разные половины, чтобы тест отличал нормальное чтение от адресного зеркала.
HALF = bytes(range(256)) * 2048
IMAGE = HALF + HALF[::-1]


class VirtualUART:
    """Эхо UART и ответы SWS для чтения. SPI принимает только команду READ."""

    def __init__(self, *, baudrate, **kwargs):
        self.baudrate = baudrate
        self.rts_history = []
        self.pending = bytearray()
        self.dividers = []
        self.register = None
        self.pos = 0
        self.closed = False

    @property
    def rts(self):
        return self.rts_history[-1]

    @rts.setter
    def rts(self, value):
        self.rts_history.append(value)

    def open(self):
        pass

    def close(self):
        self.closed = True

    def flush(self):
        pass

    def reset_input_buffer(self):
        self.pending.clear()

    def write(self, data):
        if self.port != "DATA":
            raise AssertionError("Данные отправлены в порт сброса")
        if bytes(data) != b"\xfe":
            self.pending.extend(data)
            return len(data)

        if self.register == 0xB2:
            value = self.dividers[-1]
        elif self.register == 0x0C:
            value = IMAGE[self.pos]
            self.pos += 1
        else:
            raise AssertionError("Неожиданный регистр чтения")
        self.pending.extend(0x80 if value & (1 << bit) else 0xFE for bit in reversed(range(8)))
        # При div=52 регистр возвращает 9 символов, но для флеш приходит лишь 8.
        if self.register == 0xB2 or self.dividers[-1] != 52:
            self.pending.append(0xFE)
        return 1

    def read(self, n):
        if len(self.pending) >= 50:
            # Эхо всей команды доступно после отправки всех её фрагментов.
            packet = bytes(int("".join("1" if v == 0x80 else "0" for v in self.pending[i+1:i+9]), 2)
                           for i in range(0, len(self.pending), 10))
            self.register = int.from_bytes(packet[1:4], "big")
            if packet[4] == 0:
                payload = packet[5:-1]
                if self.register == 0xB2:
                    self.dividers.append(payload[0])
                elif self.register == 0x0C:
                    if payload[0] != 0x03:
                        raise AssertionError("Недопустимая команда SPI")
                    self.pos = int.from_bytes(payload[1:4], "big")
                elif self.register not in (0x0D, 0xB3, 0x602):
                    raise AssertionError("Неожиданная запись в регистр")
        result = bytes(self.pending[:n])
        del self.pending[:n]
        return result


class ZTUTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.log = []
        self.ports = []
        self.args = SimpleNamespace(data="DATA", reset="RESET", test=True, backup=False)
        self.serial = SimpleNamespace(Serial=self.open_uart, SerialException=serial.SerialException)
        guard = patch.object(serial, "Serial", side_effect=AssertionError("Реальный порт запрещён"))
        guard.start()
        self.addCleanup(guard.stop)
        self.driver = reader.get_flasher()
        self.driver.time = SimpleNamespace(time=count(0, 10).__next__, sleep=lambda _: None)
        for name in ("FlashWriteBlock", "FlashWriteEnable", "FlashWriteAddr", "FlashUnlock",
                     "FlashEraseAll", "FlashEraseSectors"):
            setattr(self.driver, name, Mock(side_effect=AssertionError(name)))

    def open_uart(self, **kwargs):
        uart = VirtualUART(**kwargs)
        self.ports.append(uart)
        return uart

    def test_probe_52_short_then_53_ok(self):
        with patch.object(probe, "get_flasher", return_value=self.driver), \
                patch.object(probe.time, "sleep"), redirect_stdout(io.StringIO()):
            result = probe.run(self.args, self.serial, self.folder, self.log.append)
        self.assertEqual(result, 0)
        reset, data = self.ports
        self.assertEqual((reset.port, reset.baudrate), ("RESET", 115200))
        self.assertEqual((data.port, data.baudrate), ("DATA", 921600))
        self.assertEqual(data.dividers, [52, 53])
        self.assertTrue(any("div=52" in s and "8/9" in s for s in self.log))
        self.assertTrue(any("TEST OK" in s and "div=53" in s for s in self.log))
        self.assertEqual(reset.rts_history.count(True), 1)
        self.assertFalse(any(data.rts_history))
        self.assertFalse(reset.rts)
        self.assertTrue(reset.closed and data.closed)
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ["test_1.bin", "test_2.bin"])
        for path in self.folder.iterdir():
            self.assertEqual(path.read_bytes(), IMAGE[:4096])

    def test_split_reset_and_release_on_error(self):
        with self.assertRaises(reader.ReadError):
            with reader.port(self.serial, "RESET", 115200) as reset:
                data = Mock()
                port = reader.SplitPort(data, reset)
                port.setDTR(True)
                port.setRTS(True)
                self.assertTrue(reset.rts)
                self.assertFalse(reset.dtr)
                data.setRTS.assert_not_called()
                data.setDTR.assert_not_called()
                raise reader.ReadError()
        self.assertFalse(reset.rts)
        self.assertTrue(reset.closed)

    def test_read_exact_fragments_and_timeout(self):
        uart = Mock()
        uart.read.side_effect = [b"1234", b"567", b"89"]
        self.assertEqual(probe.read_exact(uart, 9), b"123456789")
        self.assertEqual(uart.read.call_args_list, [call(9), call(5), call(2)])
        uart.read.side_effect = [b"12345678", b""]
        self.assertEqual(probe.read_exact(uart, 9), b"12345678")

    def test_block_rejects_bad_range_short_reply_and_short_tx(self):
        uart = Mock()
        link = probe.Link(uart, self.driver)
        for pos, size in [(-1, 1), (0, 0), (0, 257), (probe.FLASH - 1, 2)]:
            with self.assertRaises(ValueError):
                link.block(pos, size)
        uart.write.return_value = 1
        with self.assertRaises(OSError):
            link.write(b"ab")
        self.driver.FlashReadBlock = lambda port, buf, pos, size: buf.write(b"x") > 0
        with self.assertRaisesRegex(probe.BadLink, "1/32"):
            link.block(0, 32)

    def test_read_once_rejects_bad_images(self):
        f = Mock()
        f.set_sws_auto_speed.return_value = False
        with self.assertRaises(reader.ReadError):
            reader.read_once(f, Mock(), Mock(), 4096)
        f.FlashReadBlock.assert_not_called()
        f.set_sws_auto_speed.return_value = True
        for blob, size in [(IMAGE[:4095], 4096), (b"\xff" * 4096, 4096), (HALF * 2, probe.FLASH)]:
            f.FlashReadBlock.side_effect = lambda port, buf, pos, length: buf.write(blob)
            with self.assertRaises(reader.ReadError):
                reader.read_once(f, Mock(), Mock(), size)

    def test_reader_backup_accepts_nonconsecutive_pair(self):
        self.args.backup, self.args.test = True, False
        samples = iter([IMAGE, IMAGE[:-1] + b"\xff", IMAGE])
        f = Mock()
        f.FlashReadBlock.side_effect = lambda port, buf, pos, size: buf.write(next(samples))
        with patch.object(reader.time, "sleep"):
            self.assertEqual(reader.run(self.args, self.serial, f, self.folder, self.log.append), 0)
        self.assertEqual(len(self.ports), 6)
        self.assertTrue(all(u.closed and not u.rts for u in self.ports))
        self.assertEqual((self.folder / "dump_3.bin").read_bytes(), IMAGE)

    def run_backup(self, images):
        link = Mock()
        images = iter(images)
        current = next(images)

        def tune(div):
            nonlocal current
            self.assertEqual(div, 53)
            current = next(images)

        link.tune.side_effect = tune
        link.read_page = lambda pos: current[pos:pos + 256]
        return probe.backup(link, Mock(), 53, IMAGE[:4096], self.folder, self.log.append)

    def test_probe_backup_saves_two_copies(self):
        self.assertEqual(self.run_backup([IMAGE, IMAGE]), 0)
        for n in (1, 2):
            self.assertEqual((self.folder / f"dump_{n}.bin").read_bytes(), IMAGE)
        self.assertIn("BACKUP OK", self.log[-1])

    def test_probe_backup_rejects_four_different_images(self):
        self.assertEqual(self.run_backup(IMAGE[:-1] + bytes([i]) for i in range(4)), 1)
        self.assertEqual(len(list(self.folder.glob("dump_*.bin"))), 4)
        self.assertIn("BACKUP FAIL", self.log[-1])

    def test_probe_backup_rejects_mirror(self):
        self.assertEqual(self.run_backup([HALF * 2]), 1)
        self.assertFalse(list(self.folder.iterdir()))

    def test_reference_mismatch_retries_then_stops(self):
        link = Mock()
        link.read_page.return_value = bytes(256)
        with patch.object(probe.time, "sleep"), self.assertRaisesRegex(probe.BadLink, "0x000001"):
            probe.full_read(link, IMAGE[:4096], self.log.append)
        self.assertEqual(link.read_page.call_count, 3)


if __name__ == "__main__":
    unittest.main()
