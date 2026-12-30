#!/usr/bin/env python3
"""Wired first install of PS-HPS-ZRD 1.0.08 on stock _TZE200_v6ossqfy.

Adapted from ZoliMax zigbee-tools / ztu GD80 and verified sector installers.
Strictly bench-only. The pre-boot restore mode cannot undo runtime NV/OTA writes.
"""
import argparse
import binascii
import io
import sys
from contextlib import contextmanager, redirect_stdout
from datetime import datetime
from pathlib import Path

import ps_hps_probe as lab
from ps_hps_probe import (BLANK, CAP, PAGE, SECTOR, BadLink, read_sector,
                          require, same, sha, spi_read, stable, validate_backup)
import ztu_probe as probe

STEP = 32
S, P = SECTOR, PAGE
MAX_RETRY_BITS = 4
MAX_EXTRA_ERASES = 4
BP = 0x1C
WEL = 2
BUSY = 1
VERSION = 0x10083001
VENDOR = 0x6565
PRODUCT = 0x4850


def prepare_image(image, digest):
    require(0x20010 <= len(image) <= CAP and len(image)%16 == 4, "Not a raw PS-HPS Telink BIN")
    require(sha(image) == digest.lower(), "Image SHA-256 mismatch")
    require(image[6:12] == b'\x5d\x02KNLT', 'Boot header mismatch')
    require(int.from_bytes(image[24:28], 'little') == len(image), 'Header length mismatch')
    require(int.from_bytes(image[2:6], 'little') == VERSION, 'Firmware version mismatch')
    require(int.from_bytes(image[18:20], 'little') == VENDOR and int.from_bytes(image[20:22], 'little') == PRODUCT,
            'Unexpected make or image type')
    require(b'PS-HPS-ZRD' in image and b'v1.0.08' in image, 'PS-HPS model or build string missing')
    require(int.from_bytes(image[-4:], 'little') == (binascii.crc32(image[:-4]) ^ 0xffffffff), 'CRC32 mismatch')
    for offset in (0x8008, 0x18008, 0x20008):
        require(image[offset] != 0x4b, f'Possible boot marker alias at {offset:#x}')
    return image.ljust((len(image)+S-1)//S*S, b'\xff')


def chip_status(link, backup, log):
    mid, sr, sig = lab.spi_id(link, backup, log)
    require(mid == lab.GD and sig == bytes(4), 'Not supported. Expected C8 60 14 and all-zero SFDP')
    require(sr in (0, WEL, BP, BP | WEL), f'Unsupported GD80 status {sr:02X}')
    return sr


class WriteLink(probe.Link):
    limit = 0
    commit_enabled = False

    changing = False

    def read(self, n):
        data = super().read(n)
        if self.changing and self.error:
            raise probe.BadLink(self.error)
        return data

    def _operation(self, function, pos, arg):
        if self.error:
            raise probe.BadLink(self.error)
        self.base = None
        self.changing = True
        try:
            with redirect_stdout(io.StringIO()):
                ok = function(self, pos, arg)
            if self.error or not ok:
                raise probe.BadLink(self.error or f"Сбой flash по адресу 0x{pos:06X}.")
        finally:
            self.changing = False

    def erase_sector(self, pos):
        require(pos % SECTOR == 0 and 0 <= pos <= self.limit-SECTOR, "Недопустимый сектор.")
        self._operation(self.f.FlashEraseSectors, pos, SECTOR)  # pvvx принимает байты

    def program(self, pos, data):
        require(len(data) == STEP and pos % STEP == 0 and 0 <= pos <= self.limit-STEP
                and (pos != 0 or self.commit_enabled)
                and pos % PAGE + len(data) <= PAGE, "Недопустимый блок записи.")
        self._operation(self.f.FlashWriteAddr, pos, data)


def tx(link, command):
    # GD25LD80C datasheet sections 7.1, 7.2, 7.4. No address or extra byte.
    lab.require(command in (b"\x04", b"\x06", b"\x01\x00", b"\x01\x1c"),
                "Недопустимая команда GD80.")
    if link.error:
        raise probe.BadLink(link.error)

    def send(reg, byte):
        if not link.f.rd_sws_wr_addr_usbcom(link, reg, bytes([byte])) or link.error:
            raise probe.BadLink(link.error or "Неполное эхо контроллера SPI.")

    link.base = None
    send(0xB3, 0)
    try:
        send(0x0D, 0)
        for value in command:
            send(0x0C, value)
    finally:
        send(0x0D, 1)


def ready_status(link, expected, count=33):
    # Match the explicit read clock used by the successful diagnostic.
    for _ in range(count):
        sr = spi_read(link, "SR1", True)[0]
        if sr & BUSY:
            continue
        if sr != expected:
            raise probe.BadLink(f"После операции SR1={sr:02X}, ожидался {expected:02X}.")
        return True
    raise probe.BadLink("Таймаут ожидания WIP=0.")


def expect(link, expected, log):
    sr = stable(link, "SR1", log)[0]
    lab.require(sr == expected, f"SR1={sr:02X}, ожидался {expected:02X}.")


def prepare_status(link, initial, target, log):
    """Explicit, verified transitions between the two known operating states."""
    lab.require(initial in (0, WEL, BP, BP | WEL) and target in (0, BP), "Неизвестный SR1.")
    expect(link, initial, log)
    base = initial & BP
    if initial & WEL:
        log("Остался WEL=1. Сбрасываю флаг разрешения записи и проверяю SR1.")
        tx(link, b"\x04")
        expect(link, base, log)
    if base != target:
        log(f"Меняю постоянные биты BP. SR1 {base:02X} -> {target:02X}.")
        tx(link, b"\x06")
        expect(link, base | WEL, log)
        tx(link, bytes([1, target]))
        ready_status(link, target)
        expect(link, target, log)
    log(f"BP OK. SR1={target:02X}, BUSY=0 WEL=0.")


@contextmanager
def checked_polling(link):
    # The driver is imported privately by lab.connect. Leave other tools alone.
    original = link.f.FlashReady
    link.f.FlashReady = lambda port, count=33: ready_status(port, 0, count)
    try:
        yield
    finally:
        link.f.FlashReady = original


def differences(a, b):
    lab.require(len(a) == len(b), "Неполное чтение.")
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def explain(log, pos, wanted, actual):
    ids = differences(wanted, actual)
    if ids:
        sample = " ".join(f"{pos+i:06X}" for i in ids[:6])
        log(f"Отличий от цели {len(ids)}. Адреса {sample}")
    return len(ids)


def read_range(link, start, size, chunk):
    parts = []
    for pos in range(start, start+size, chunk):
        part = link.block(pos, min(chunk, start+size-pos))
        lab.require(len(part) == min(chunk, start+size-pos), "Неполный блок SWS.")
        parts.append(part)
    return b"".join(parts)


def stable_sector(link, pos, first):
    # Change transfer boundaries for the second pass; never vote on conflicting reads.
    chunk = 64 if link.chunk == 256 else 16
    second = read_range(link, pos, S, chunk)
    lab.same(first, second, pos, "UNSTABLE. Два чтения сектора различаются")
    return first


def verify_sector(link, pos, wanted, log):
    current = lab.read_sector(link, pos)
    if explain(log, pos, wanted, current):
        stable_sector(link, pos, current)
        raise probe.BadLink(f"Повторяемое расхождение в секторе 0x{pos:06X}. Остановка.")


def guards_before(link, backup, limit, log):
    """Check code tail, slot starts & ends, NV samples and unused sectors."""
    pages = sorted({limit, limit+S-P, 0x30000, 0x40000, 0x46500, 0x47f00, 0x70000,
                    0x7ff00, 0x80000, 0x95f00, 0x96000, 0xd8000, 0xd8200, 0xec600, 0xfc000, 0xfd000})
    guards = {}
    for pos in pages:
        page = link.read_page(pos)
        require(len(page) == P, 'Short guard page')
        if pos < 0x80000 or pos >= 0xfc000:
            same(backup[pos:pos+P], page, pos, 'Factory code tail or slot changed')
        if pos in (0xd8000, 0xd8200, 0xec600):
            # NV counters can change during an earlier boot. Guard the live values.
            same(page, link.read_page(pos), pos, 'Unstable NV')
        guards[pos] = page
    log(f"{len(guards)} guard pages saved in RAM")
    return guards


def check_guards(link, guards, backup):
    for pos, ref in guards.items():
        same(ref, link.read_page(pos), pos, 'Unexpected change outside image')
    for pos in (lab.CAL, lab.MAC):
        same(backup[pos:pos+S], read_sector(link, pos), pos, 'MAC/CAL changed')


class Budget:
    def __init__(self, link, backup, guards, log):
        self.link, self.backup, self.guards, self.log = link, backup, guards, log
        self.extra = 0

    def before_retry(self):
        require(self.extra < MAX_EXTRA_ERASES, 'Global retry budget exhausted')
        check_guards(self.link, self.guards, self.backup)
        self.extra += 1
        self.log(f'Extra erase {self.extra}/{MAX_EXTRA_ERASES}')


def program_sector(link, pos, wanted, log, *, retries=0, guard=None):
    lab.require(pos in range(0, link.limit, S) and len(wanted) == S and (pos or wanted[:STEP] == BLANK[:STEP]), "Запрещённый сектор.")
    lab.require(retries in (0, 1, 2) and (not retries or callable(guard)), "Неверные параметры повтора.")
    seen = set()
    for attempt in range(retries+1):
        log(f"Сектор {1+pos//S}/{link.limit//S} 0x{pos:06X}. Попытка {attempt+1}/{retries+1}.")
        # A communications, status, or blank check failure is never retried.
        link.erase_sector(pos)
        verify_sector(link, pos, lab.BLANK, log)
        for off in range(0, S, STEP):
            block = wanted[off:off+STEP]
            if block != b"\xff"*STEP:
                link.program(pos+off, block)
        readback = lab.read_sector(link, pos)
        count = explain(log, pos, wanted, readback)
        if not count:
            log(f"Сектор {1+pos//S}/{link.limit//S} совпал полностью.")
            return
        stable_sector(link, pos, readback)
        if attempt >= retries or count > MAX_RETRY_BITS:
            raise probe.BadLink(f"Повторяемое расхождение в секторе 0x{pos:06X}. Остановка.")
        changed = differences(wanted, readback)
        if sum((wanted[i] ^ readback[i]).bit_count() for i in changed) > MAX_RETRY_BITS:
            raise probe.BadLink("Слишком много неверных битов. Повтор запрещён.")
        if seen.intersection(changed):
            raise probe.BadLink("Ошибка повторилась по тому же адресу. Остановка.")
        seen.update(changed)
        for off in {i//STEP*STEP for i in changed}:
            if wanted[off:off+STEP] == b"\xff"*STEP:
                raise probe.BadLink("Изменился пропущенный блок. Повтор запрещён.")
        # Confirm every affected page with short reads, with no writes in between.
        third_chunk = 16 if link.chunk == 256 else 8
        for off in sorted({i//P*P for i in changed}):
            lab.same(readback[off:off+P], read_range(link, pos+off, P, third_chunk),
                     pos+off, "UNSTABLE. Короткое чтение отличается")
        guard()
        expect(link, 0, log)
        log(f"Устойчивое расхождение. Повтор только сектора {1+pos//S}.")


def validate_partial(before, src, dest):
    """Only allow images attributable to a pre-boot interrupted write, never an unknown app.

    Every sector must be stock, the candidate, erased or plausibly partially
    programmed. For a torn 32-byte transfer allow one corrupt block and up to
    four single-bit errors elsewhere. The CPU must not have booted either image.
    """
    require(len(before) == len(src) == len(dest), 'Partial restore bounds')
    for pos in range(0, len(before), S):
        page = before[pos:pos+S]
        original, candidate = src[pos:pos+S], dest[pos:pos+S]
        if page in (original, candidate, BLANK):
            continue
        def plausibility(target):
            bits = []
            for off in range(0, S, STEP):
                chunk = page[off:off+STEP]
                if chunk == BLANK[:STEP]:
                    continue
                bits.append(sum((a^b).bit_count() for a,b in zip(chunk, target[off:off+STEP])))
            return sum(bits) - max(bits, default=0) <= MAX_RETRY_BITS
        require(plausibility(original) or plausibility(candidate), f'Unrecognized partial sector at {pos:#x}')


def read_area(link, limit, log, *, expected=None):
    """Read each byte without synthetic fill. If given a reference, stop on a bad sector."""
    collected = bytearray()
    for pos in range(0, limit, S):
        data = read_sector(link, pos)
        require(len(data) == S, "Short sector")
        if expected is not None:
            same(expected[pos:pos+S], data, pos, "Failed full-area compare")
        collected.extend(data)
        if len(collected) % (4*S) == 0 or len(collected) == limit:
            log(f'Checked {len(collected)//1024}/{limit//1024} KiB')
    return bytes(collected)


def run(link, mode, backup, image, digest, log, *, backup_sha256, allow_bp=False, confirmed=False,
        before_first_boot=False, retries=1, initial_bp=BP, folder=None):
    validate_backup(backup, backup_sha256)
    candidate = prepare_image(image, digest)
    limit = len(candidate)
    require(mode in ('install','restore','resume','inspect'), 'Unknown mode')
    require(0 < limit <= CAP and limit % S == 0, 'Invalid write bounds')
    require(retries in (0,1,2) and initial_bp in (BP,0), 'Invalid retry limit or original BP')
    require(before_first_boot == (mode in ('restore','resume')), 'Check --before-first-boot')
    require(mode == "inspect" and not allow_bp and not confirmed or mode != "inspect" and allow_bp and confirmed,
            'Write mode needs --allow-bp-change and --yes')
    original = backup[:limit]
    desired = original if mode == 'restore' else candidate
    link.limit = 0
    link.commit_enabled = False
    initial = chip_status(link, backup, log)
    if mode == 'install':
        require(initial & BP == initial_bp, 'Stock BP does not match the probe')
    elif mode == 'resume':
        require(initial == 0, 'Only resume from an interrupted install with SR1=00')
    lab.identity(link, backup, log)
    guards = guards_before(link, backup, limit, log)
    log(f"Reading whole source range 0..{limit-1:#x} before any changes")
    before = read_area(link, limit, log, expected=original if mode=='install' else None)
    if mode != 'install':
        for pos in range(0, limit, S):
            page = before[pos:pos+S]
            if page != original[pos:pos+S] and page != candidate[pos:pos+S]:
                stable_sector(link, pos, page)
        validate_partial(before, original, candidate)
    staged = BLANK[:STEP]+desired[STEP:]
    if mode == 'resume':
        require(before[:STEP] == BLANK[:STEP] and before[STEP:S] == staged[STEP:S],
                'Resume requires a fully staged first sector, no marker')
    if mode == 'inspect':
        log(f'INSPECT OK. Matches stock: {before == original}. Matches candidate: {before == candidate}. '
            f'No header: {before[:STEP] == BLANK[:STEP]}.')
        return
    require(initial == chip_status(link, backup, log), 'GD80 status changed')
    check_guards(link, guards, backup)
    same(before[:S], read_sector(link, 0), 0, 'Header changed')
    goal = initial_bp if mode == 'restore' else 0
    if before == desired:
        require(mode == 'restore', 'Bootable candidate already present')
        prepare_status(link, initial, goal, log)
        require(chip_status(link,backup,log) == goal, 'Unexpected SR1 after recovery')
        log(f'RESTORE OK. No flash sectors changed. SR1={goal:02X}.')
        return

    # Sector zero is always staged first. The Tuya second marker is removed
    # immediately afterwards on install. No new boot marker is committed yet.
    order = [0, 0x8000] + [p for p in range(S, limit, S) if p != 0x8000]
    plan = [p for p in order if before[p:p+S] != staged[p:p+S]]
    budget = Budget(link, backup, guards, log)
    log(f'{mode.upper()}. {len(plan)} sectors to erase. SR1={initial:02X}, target BP={goal:02X}. '
        'This replaces the bootloader. Keep power and contacts stable.')
    prepare_status(link, initial, 0, log)
    link.limit = limit
    try:
        with checked_polling(link):
            for pos in plan:
                same(before[pos:pos+P], link.read_page(pos), pos, 'Unexpected change before erase')
                program_sector(link, pos, staged[pos:pos+S], log, retries=retries, guard=budget.before_retry)
            log('Full verification before enabling boot')
            actual = bytearray(read_area(link, limit, log, expected=staged))
            check_guards(link, guards, backup)
            verify_sector(link, 0, staged[:S], log)
            require(chip_status(link,backup,log) == 0, 'GD80 status before header')
            log('All staged sectors verified. Committing header once.')
            link.commit_enabled = True
            try:
                link.program(0, desired[:STEP])
            finally:
                link.commit_enabled = False
            actual[:S] = read_sector(link, 0)
            same(desired, actual, 0, 'Final image verification')
            log(f"Verified region SHA-256 {sha(actual)}")
            if mode != 'restore' and folder is not None:
                probe.save(folder, f"readback_00000-{limit-1:05X}.bin", bytes(actual), log)
            check_guards(link, guards, backup)
            expect(link, 0, log)
            if goal:
                prepare_status(link, 0, goal, log)
            require(chip_status(link,backup,log) == goal, 'Incorrect final status')
            log(f'{mode.upper()} OK. Verified {len(actual)} bytes, guard pages, MAC/CAL. SR1={goal:02X}.')
    finally:
        link.limit = 0
        link.commit_enabled = False


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('mode', choices=['plan','inspect','install','resume','restore'])
    p.add_argument('--image', type=Path, required=True)
    p.add_argument('--image-sha256', required=True)
    lab.add_backup(p)
    p.add_argument('--data', type=lab.com)
    p.add_argument('--reset', type=lab.com)
    p.add_argument('--baud', type=int, choices=[460800], default=460800)
    p.add_argument('--sector-retries', type=int, choices=[0,1,2], default=1)
    p.add_argument('--stock-bp', type=lambda v:int(v,0), choices=[0,BP], help='Original BP value recorded before installation')
    p.add_argument('--allow-bp-change', action='store_true')
    p.add_argument('--yes', action='store_true')
    p.add_argument('--before-first-boot', action='store_true', help='mandatory for pre-boot recovery only')
    a = p.parse_args(argv)
    changing = a.mode not in ('plan','inspect')
    require(changing == a.allow_bp_change == a.yes, 'Check --allow-bp-change and --yes')
    require(a.before_first_boot == (a.mode in ('restore','resume')), 'Check --before-first-boot')
    require(changing == (a.stock_bp is not None), 'Supply --stock-bp only for install, resume or restore')
    backup = a.backup.read_bytes()
    validate_backup(backup, a.backup_sha256)
    image = a.image.read_bytes()
    result = prepare_image(image, a.image_sha256)
    print(f'PS-HPS v1.0.08 SHA-256 {sha(image)} {len(image)} bytes. Region {len(result)} SHA-256 {sha(result)}')
    if a.mode == 'plan':
        print('PLAN OK. No ports opened.')
        return
    require(a.data and a.reset and a.reset != a.data, 'Need --data and --reset on different ports')
    import serial
    folder = Path.cwd()/datetime.now().strftime('HPS_'+a.mode+'_%Y%m%d_%H%M%S_%f')
    folder.mkdir()
    print(f'Journal in {folder}', flush=True)
    with (folder/'session.log').open('x',encoding='utf-8') as journal:
        def log(s):
            line = f"[{datetime.now():%H:%M:%S}] {s}"
            print(line,file=journal,flush=True)
            print(line,flush=True)
        log('Isolated 3.3V bench. CPU will halt. No automatic reboot.')
        try:
            with lab.connect(serial, a.data, a.reset, backup, log, baud=a.baud, link_type=WriteLink) as link:
                run(link, a.mode, backup, image, a.image_sha256, log,
                    backup_sha256=a.backup_sha256, allow_bp=a.allow_bp_change,
                    confirmed=a.yes, before_first_boot=a.before_first_boot, retries=a.sector_retries,
                    initial_bp=a.stock_bp if changing else 0, folder=folder)
        except (OSError, ValueError, BadLink, RuntimeError, KeyboardInterrupt) as e:
            log(f'STOP. {e or type(e).__name__}. Check status before taking any further action. No automatic retry.')
            return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, BadLink, RuntimeError, ImportError) as e:
        sys.exit(f'STOP. {e}')
