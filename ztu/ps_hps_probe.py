#!/usr/bin/env python3
"""Read-only SWS probe for stock PS-HPS ZT3L, _TZE200_v6ossqfy. Halts CPU.
Based on ZoliMax zigbee-tools / ztu. No flash write or unlock instructions.
"""
import argparse
import hashlib
import sys
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

import ztu_probe as probe
from ztu_probe import BadLink
from ztu_read import SplitPort, com, get_flasher, port

DRIVER_SHA = '2ea1b7c5266821e5d384a263daa7916bb4020fcdfb8f1ec0bed5842dcb94ca18'
SECTOR, PAGE, CAP = 4096, 256, 0x30000
ANCHOR, CAL, MAC = 0x30000, 0xFE000, 0xFF000
BLANK = b'\xff'*SECTOR
MODEL = b'_TZE200_v6ossqfy'
IEEE_POS = 0xD8214

def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_backup(b, backup_sha256):
    require(len(b) == probe.FLASH, "Need original 1 MiB dump for this sensor")
    require(sha(b) == backup_sha256.lower(), "Backup SHA-256 mismatch")
    require(b[8:12] == b'KNLT' and b[0x8008:0x800c] == b'KNLT', 'Boot markers')
    # The PS-HPS layout stores the same address twice, with the first two
    # bytes of the NV copy rotated to the end of the radio copy.
    ieee = b[IEEE_POS:IEEE_POS+8]
    require(ieee not in (bytes(8), b'\xff'*8), 'Blank backup IEEE')
    require(b[MAC:MAC+8] == ieee[2:] + ieee[:2], 'Backup IEEE and MAC disagree')
    require(MODEL in b[0xec600:0xec700] and b[CAL:MAC] != BLANK, 'Backup PID or calibration')


def same(expected, actual, pos, label):
    if expected != actual:
        n = next((i for i, (a, b) in enumerate(zip(expected, actual)) if a != b),
                 min(len(expected), len(actual)))
        raise probe.BadLink(f"{label}. Первое расхождение по адресу 0x{pos+n:06X}.")


def read_sector(link, pos):
    return b"".join(link.read_page(pos+i) for i in range(0, SECTOR, PAGE))


def tune(link, divs, backup, log):
    reference = backup[ANCHOR:ANCHOR+SECTOR]
    options = [(d, PAGE) for d in divs]
    fallback = None
    while options or fallback:
        if options:
            div, link.chunk = options.pop(0)
        else:
            div, link.chunk = fallback
            fallback = None
        label = f"{link.baudrate} div={div} блок={link.chunk}"
        short_ok = False
        try:
            link.tune(div)
            for _ in range(2):
                same(reference[:32], link.block(ANCHOR, 32), ANCHOR, "SWS 32")
            short_ok = True
            for _ in range(2):
                same(reference[:PAGE], link.read_page(ANCHOR), ANCHOR, "SWS 256")
            for _ in range(2):
                same(reference, read_sector(link, ANCHOR), ANCHOR, "SWS 4096")
        except probe.BadLink as err:
            log(f"{label}  {err}")
            if short_ok and link.chunk == PAGE and fallback is None:
                fallback = (div, 32)
            continue
        log(f"SWS OK. {label}. Совпали два чтения 4 КиБ с дампом.")
        return True
    return False


@contextmanager
def connect(serial, data, reset, backup, log, *, baud=460800, link_type=probe.Link):
    require(data != reset, "Требуются два разных COM-порта.")
    src = Path(__file__).with_name("TLSR825xComFlasher.py")
    require(sha(src.read_bytes().replace(b"\r\n", b"\n")) == DRIVER_SHA,
            "Нужен оригинальный драйвер pvvx из комплекта.")
    f = get_flasher()
    require(f.FLASH_SECTOR_SIZE == SECTOR, "Другой размер сектора в драйвере.")
    with port(serial, reset, 115200) as rst:
        for rate, divs in probe.PROFILES:
            if rate != baud:
                continue
            with port(serial, data, baud) as uart:
                log(f"SWS {data} {baud}, сброс RTS# {reset}.")
                uart.reset_input_buffer()
                f.activate(SplitPort(uart, rst), 5000)
                link = link_type(uart, f)
                if tune(link, divs, backup, log):
                    # Ошибка после yield завершает весь сеанс без нового сброса.
                    yield link
                    return
    raise probe.BadLink("Не удалось прочесть эталонный участок. Проверь плату, дамп и соединение.")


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


def identity(link, backup, log, *, passes=2):
    for pos in (MAC, CAL):
        for _ in range(passes):
            same(backup[pos:pos+SECTOR], read_sector(link, pos), pos, "MAC/CAL")
    # Use identity bytes rather than mutable counters in the neighbouring NV pages.
    for _ in range(passes):
        same(backup[IEEE_POS:IEEE_POS+8], link.read_page(0xd8200)[0x14:0x1c], IEEE_POS, "IEEE")
        require(MODEL in link.read_page(0xec600), "Unexpected PID")
    log(f"IEEE, model, MAC, CAL match ({passes}/{passes})")


def spi_id(link, backup, log):
    for fifo in (True, False):
        same(backup[ANCHOR:ANCHOR+8], spi_read(link, "REF", fifo), ANCHOR, "SPI READ reference")
    mid = stable(link, "JEDEC", log)
    require(len(set(mid)) > 1, "Invalid JEDEC")
    sr = stable(link, "SR1", log)[0]
    require(not sr & 1, "Flash busy")
    sig = stable(link, "SFDP", log) if mid in (GD, ZB) else None
    sr2 = stable(link, "SR2", log)[0] if mid == GD and sig == b'SFDP' else None
    require(spi_read(link, "JEDEC", False) == mid and spi_read(link, "SR1", True) == bytes([sr]), "Unstable JEDEC or SR1")
    log(f"WEL={(sr>>1)&1} BP_SECTOR0={protection(mid, sr, sig, sr2)}")
    return mid, sr, sig


def probe_stock(link, backup, log, *, backup_sha256):
    validate_backup(backup, backup_sha256)
    chip = spi_id(link, backup, log)
    identity(link, backup, log)
    for _ in range(2):
        same(backup[:SECTOR], read_sector(link, 0), 0, "Stock loader")
    samples = (*range(SECTOR, CAP, SECTOR), CAP-PAGE, 0x40000, 0x46500, 0x7ff00, 0x80000, 0xfc000, 0xfd000)
    for pos in samples:
        same(backup[pos:pos+PAGE], link.read_page(pos), pos, "Stock sample")
    require(chip == spi_id(link, backup, log), "Chip status changed")
    log(f"PROBE OK. Stock sector 0 twice and {len(samples)} samples match. Flash unchanged.")


def add_backup(p):
    p.add_argument('--backup', required=True, type=Path)
    p.add_argument('--backup-sha256', required=True, help="SHA-256 recorded during verified factory backup")


def add_ports(p):
    add_backup(p)
    p.add_argument('--data', required=True, type=com)
    p.add_argument('--reset', required=True, type=com)
    p.add_argument('--baud', type=int, choices=[460800, 921600], default=460800)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    add_ports(p)
    a = p.parse_args(argv)
    b = a.backup.read_bytes()
    validate_backup(b, a.backup_sha256)
    import serial
    def log(s):
        print(f"[{datetime.now():%H:%M:%S}] {s}", flush=True)
    log("Read-only probe, 3.3V bench only. CPU will halt.")
    with connect(serial, a.data, a.reset, b, log, baud=a.baud) as link:
        probe_stock(link, b, log, backup_sha256=a.backup_sha256)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, BadLink, ImportError) as err:
        sys.exit(f"STOP. {err}")
