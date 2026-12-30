#!/usr/bin/env python3
"""ZT3L S_1. Диагностика заводской flash, в том числе после ошибки стирания 0x000000.
Управляет сбросом и регистрами контроллера SWS/MSPI. Останавливает CPU.
Нет команд изменения памяти, разрешения записи или изменения статуса flash.
Только без 230 В и ST-Link, на стенде 3,3 В. Нужен zt3l_lab1.py.
"""
import argparse
import sys
from pathlib import Path

try:
    import zt3l_lab1 as lab
except ModuleNotFoundError as e:
    if e.name != "zt3l_lab1":
        raise
    import zt3l_lab1_fast as lab

from ztu_probe import BadLink
from ztu_read import com

# Telink SDK 3.7.2.0, platform/chip_8258/flash.c, flash_read_mid,
# flash_mspi_read_ram and flash/flash_mid{14325e,1460c8,011460c8}.h.
# Fixed read-only SPI requests. Values = command/args (without first read clock), n.
REQUESTS = {
    "REF": (b"\x03\x03\x00\x00", 8),  # read 8 bytes at 0x030000
    "JEDEC": (b"\x9f", 3),
    "SR1": (b"\x05", 1),
    "SFDP": (b"\x5a\x00\x00\x00\x00", 4),
    "SR2": (b"\x35", 1),
}
GD = bytes.fromhex("c8 60 14")
ZB = bytes.fromhex("5e 32 14")


def spi_read(link, name, fifo):
    """Clock the first byte explicitly. Compare FIFO and manual clocking upstream."""
    cmd, n = REQUESTS[name]
    if link.error:
        raise BadLink(link.error)
    link.base = None

    def send(reg, payload):
        if not link.f.rd_sws_wr_addr_usbcom(link, reg, payload) or link.error:
            raise BadLink(link.error or f"Ошибка эха MSPI 0x{reg:02X}")

    def receive(count):
        raw = link.read_sws(link, 0x0C, count)
        if link.error or raw is None or len(raw) != count:
            raise BadLink(link.error or f"{name} неполный ответ")
        return bytes(raw)

    try:
        send(0xB3, b"\x80" if fifo else b"\x00")
        send(0x0D, b"\x00")
        if fifo:
            send(0x0C, cmd + b"\x00")
            send(0x0D, b"\x0a")
            return receive(n)
        for value in cmd:
            send(0x0C, bytes([value]))
        result = bytearray()
        for _ in range(n):
            send(0x0C, b"\x00")
            result.extend(receive(1))
        return bytes(result)
    finally:
        try:
            send(0x0D, b"\x01")
        finally:
            send(0xB3, b"\x00")


def stable(link, name, log):
    a = spi_read(link, name, True)
    b = spi_read(link, name, False)
    c = spi_read(link, name, True)
    if a != b or a != c:
        raise BadLink(f"{name} нестабильно. FIFO/ручной/FIFO {a.hex()} / {b.hex()} / {c.hex()}")
    log(f"{name}={a.hex(' ').upper()} (3/3)")
    return a


def protection(mid, sr1, sfdp=None, sr2=None):
    """Only decode known parts and documented status patterns. Never infer writability."""
    if sr1 & 1:
        return "UNKNOWN (BUSY)"
    if mid == ZB or (mid == GD and sfdp == bytes(4)):
        return "YES" if sr1 & 0x1C else "NO"
    if mid != GD or sfdp != b"SFDP" or sr2 is None:
        return "UNKNOWN"
    bp = ((sr2 << 8) | sr1) & 0x407C
    if bp in (0x0024, 0x0028, 0x002C, 0x0030, 0x0064, 0x0068, 0x006C,
              0x0070, 0x0074, 0x007C, 0x4000, 0x4020, 0x4040, 0x4060,
              0x4004, 0x4008, 0x400C, 0x4010, 0x4044, 0x4048, 0x404C, 0x4050, 0x4054):
        return "YES"
    if bp in (0x0000, 0x0020, 0x0004, 0x0008, 0x000C, 0x0010, 0x0044,
              0x0048, 0x004C, 0x0050, 0x0054, 0x4024, 0x4028, 0x402C,
              0x4030, 0x4064, 0x4068, 0x406C, 0x4070, 0x4074, 0x407C):
        return "NO"
    return "UNKNOWN"


def identify(link, backup, log):
    for fifo in (True, False):
        lab.same(backup[lab.ANCHOR:lab.ANCHOR+8], spi_read(link, "REF", fifo),
                 lab.ANCHOR, "Контроль тактирования SPI")
    mid = stable(link, "JEDEC", log)
    if len(set(mid)) == 1:
        raise BadLink("Недостоверный JEDEC. Защита не определена.")
    sr1 = stable(link, "SR1", log)[0]
    log(f"BUSY={sr1 & 1} WEL={(sr1 >> 1) & 1}")
    sfdp = sr2 = None
    if mid == GD and not (sr1 & 1):
        sfdp = stable(link, "SFDP", log)
        if sfdp == b"SFDP":
            sr2 = stable(link, "SR2", log)[0]
    if spi_read(link, "JEDEC", False) != mid or spi_read(link, "SR1", True) != bytes([sr1]):
        raise BadLink("Изменился JEDEC или SR1. Защита не определена.")
    result = protection(mid, sr1, sfdp, sr2)
    log(f"BP_SECTOR0={result} (по таблицам SDK 8258)")
    return result


def inspect(link, backup, log):
    for pos in (lab.MAC, lab.CAL, 0x8000):
        lab.same(backup[pos:pos+lab.PAGE], link.read_page(pos), pos, "Контрольная страница")
    log("Контрольные страницы MAC, калибровки и приложения совпали с дампом.")
    log("Два чтения 0x000000–0x000FFF...")
    first = lab.read_sector(link, 0)
    second = lab.read_sector(link, 0)
    if len(first) != lab.SECTOR or first != second:
        raise BadLink("SECTOR0=UNSTABLE. Повторные чтения различаются или неполны.")
    stock = backup[:lab.SECTOR]
    diff = sum(a != b for a, b in zip(stock, first))
    state = "STOCK" if not diff else ("BLANK" if first == lab.BLANK else "DIFFERENT")
    log(f"SECTOR0={state}  diff={diff}/4096  FF={first.count(255)}/4096  "
        f"byte0=0x{first[0]:02X} stock0=0x{stock[0]:02X}  (2/2)")
    if diff:
        pos = next(i for i, (a, b) in enumerate(zip(stock, first)) if a != b)
        log(f"Первое отличие от стока 0x{pos:06X}. Установку не повторять.")
    result = identify(link, backup, log)
    log("Диагностика завершена. Проверены только указанные участки. Команд изменения flash не было.")
    return state, result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--backup", required=True, type=Path)
    parser.add_argument("--data", required=True, type=com)
    parser.add_argument("--reset", required=True, type=com)
    args = parser.parse_args(argv)
    if args.data == args.reset:
        parser.error("Нужны разные порты данных и сброса.")
    backup = args.backup.read_bytes()
    lab.validate_backup(backup)
    import serial

    def log(s):
        print(s, flush=True)

    log("DIAG. Только без сети 230 В и ST-Link. Процессор будет остановлен.")
    try:
        with lab.connect(serial, args.data, args.reset, backup, log) as link:
            inspect(link, backup, log)
    finally:
        log("Автозапуска нет. Не запускай install или restore по результату этой проверки.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (BadLink, OSError, ImportError, RuntimeError, ValueError) as exc:
        sys.exit(f"СТОП. {exc}")
