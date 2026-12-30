#!/usr/bin/env python3
"""ZT3L S_1 lab1 или lab3 / GD25LD80. Диагностика и продолжение прерванной записи.
inspect не пишет во flash. Для resume нужны тот же BIN и SR1=00.
Плата должна быть отключена от 230 В и ST-Link, CPU будет остановлен.
"""
import argparse
import sys
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

import zt3l_gd80 as gd
import ztu_probe as probe
from ztu_read import com

lab = gd.lab
S, P, LIMIT = lab.SECTOR, lab.PAGE, lab.LIMIT
STEP = 32
MAX_RETRY_BITS = 4
MAX_EXTRA_ERASES = 4
POSITIONS = range(0, LIMIT, S)


def differences(a, b):
    lab.require(len(a) == len(b), "Неполное чтение.")
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def explain(log, pos, wanted, actual):
    ids = differences(wanted, actual)
    if ids:
        sample = " ".join(f"{pos+i:06X}={actual[i]:02X}/{wanted[i]:02X}" for i in ids[:6])
        log(f"Отличий от цели {len(ids)}. Адрес=считано/ожидалось {sample}")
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


def header_gap(page, region):
    # This is the size left blank in the *previous* session, not the new write size.
    for n in (128, 96, 64, 32):
        if page == b"\xff"*n + region[n:P]:
            return n
    raise probe.BadLink("STOP. Первая страница не соответствует незавершённой записи этого BIN. Запись запрещена.")


def identity(link, backup, log):
    sr = gd.identify(link, backup, log)
    for pos in (lab.MAC, lab.CAL):
        lab.same(backup[pos:pos+S], lab.read_sector(link, pos), pos, "Несовпадение MAC/CAL")
    log("MAC/CAL OK.")
    return sr


def inspect(link, addr, backup, region, log):
    sr = identity(link, backup, log)
    start = addr // S * S
    base = addr // P * P
    first = link.read_page(0)
    lab.same(first, read_range(link, 0, P, 32), 0, "UNSTABLE. Заголовок")
    log(f"HEADER[8:12]={first[8:12].hex().upper()} SR1={sr:02X}")
    values = []
    for count in (link.chunk, 32, 16):
        page = read_range(link, base, P, count)
        values.append(page)
        log(f"READ{len(values)} 0x{addr:06X}={page[addr-base]:02X} "
            f"BIN={region[addr]:02X} STOCK={backup[addr]:02X} блок={count}")
    for page in values[1:]:
        lab.same(values[0], page, base, "UNSTABLE. Разные чтения страницы")
    sector = stable_sector(link, start, lab.read_sector(link, start))
    lab.same(values[0], sector[base-start:base-start+P], base, "UNSTABLE. Страница/сектор")
    delta = explain(log, start, region[start:start+S], sector)
    log(f"SECTOR {1+start//S} STABLE 2/2  diff={delta}/4096  FF={sector.count(255)}/4096")
    gap = header_gap(first, region)
    # Version bytes are in the deferred header. The rest of page 0 can be
    # identical across releases, so verify all of immutable sector 0 here.
    lab.same(lab.BLANK[:gap] + region[gap:S], lab.read_sector(link, 0), 0,
             "Первый сектор не совпадает с выбранным BIN")
    log(f"STAGED. В начале оставлено {gap} байт FF. Загрузочная метка не записана.")
    lab.require(sr == 0, "Для продолжения нужен SR1=00. Ничего не меняю.")
    return gap, sector


def guards_before(link, backup):
    guards = {}
    for pos in lab.GUARD_PAGES:
        page = link.read_page(pos)
        lab.require(len(page) == P, "Неполная контрольная страница.")
        if pos < 0x80000 or pos >= 0xFC000:
            lab.same(backup[pos:pos+P], page, pos, "Не совпала область вне записи")
        guards[pos] = page
    return guards


def scan(link, backup, staged, addr, sample, log):
    plan = []
    old = bytearray()
    for pos in POSITIONS:
        data = lab.read_sector(link, pos)
        lab.require(len(data) == S, "Неполное чтение сектора.")
        old.extend(data)
        if pos == addr // S * S:
            lab.same(sample, data, pos, "UNSTABLE. Контрольный сектор изменился")
        target = staged[pos:pos+S]
        if data == target:
            state = "OK, пропуск"
        elif data == backup[pos:pos+S] and pos != 0:
            state = "сток"
            plan.append(pos)
        else:
            stable_sector(link, pos, data)
            count = explain(log, pos, target, data)
            # Other than the unprogrammed gap, sector 0 is never repaired here.
            lab.require(pos != 0, "Повреждён сектор 0. Автоматическая перезапись исключена.")
            lab.require(data == lab.BLANK or count <= P,
                        f"0x{pos:06X} не распознан. Остановка до стирания.")
            state = "пустой" if data == lab.BLANK else f"стабильно отличается на {count} байт"
            plan.append(pos)
        log(f"Сканирование {1+pos//S}/46 0x{pos:06X} — {state}.")
    return bytes(old), plan


def program_sector(link, pos, wanted, log, *, retries=0, guard=None):
    lab.require(pos in POSITIONS and pos > 0 and len(wanted) == S, "Запрещённый сектор.")
    lab.require(retries in (0, 1, 2) and (not retries or callable(guard)), "Неверные параметры повтора.")
    seen = set()
    for attempt in range(retries+1):
        log(f"Сектор {1+pos//S}/46 0x{pos:06X}. Попытка {attempt+1}/{retries+1}.")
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
            log(f"Сектор {1+pos//S}/46 совпал полностью.")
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
        gd.expect(link, 0, log)
        log(f"Устойчивое расхождение. Повтор только сектора {1+pos//S}.")


class VerifiedSectors:
    """Optional GD80 installation strategy. The installer owns sector zero."""
    def __init__(self, link, log, retries, guards, backup):
        self.link, self.log, self.retries = link, log, retries
        self.guards, self.backup = guards, backup
        self.extra_erases = 0

    def before_retry(self):
        if self.extra_erases >= MAX_EXTRA_ERASES:
            raise probe.BadLink("Исчерпан лимит повторных стираний за сеанс.")
        lab.check_guards(self.link, self.guards, self.backup)
        self.extra_erases += 1
        self.log(f"Дополнительное стирание {self.extra_erases}/{MAX_EXTRA_ERASES} за сеанс.")

    def program(self, pos, wanted):
        program_sector(self.link, pos, wanted, self.log, retries=self.retries, guard=self.before_retry)

    def before_header(self):
        lab.check_guards(self.link, self.guards, self.backup)
        gd.expect(self.link, 0, self.log)


def commit(link, region, gap, log):
    # Complete the reserved space from high addresses down to 32. The boot
    # marker resides in the final 32-byte operation. Never erase sector zero.
    lab.require(gap in (128, 96, 64, 32), "Неизвестный отступ заголовка.")
    for off in range(gap-STEP, 0, -STEP):
        link.program(off, region[off:off+STEP])
    verify_sector(link, 0, lab.BLANK[:STEP] + region[STEP:S], log)
    gd.expect(link, 0, log)
    log("Все 46 секторов проверены. Записываю последние 32 байта в начало, включая KNLT.")
    link.program(0, region[:STEP])
    head = lab.read_sector(link, 0)
    lab.same(region[:S], head, 0, "Итоговая проверка заголовка и первого сектора")
    return head


def run(link, mode, addr, backup, image, folder, log, *, yes=False, retries=0):
    lab.require(mode in ("inspect", "resume") and (not yes or mode == "resume"), "Неверный режим.")
    lab.require(retries in (0, 1, 2) and (not retries or mode == "resume"), "Некорректный режим повтора.")
    lab.require(S <= addr < LIMIT, "Адрес проверки должен быть внутри секторов 2–46.")
    lab.validate_backup(backup)
    region = lab.lab_region(image)
    gap, sample = inspect(link, addr, backup, region, log)
    if mode == "inspect":
        log("INSPECT OK. Только чтение, команды изменения flash и BP не отправлялись.")
        return
    staged = lab.BLANK[:gap] + region[gap:]
    guards = guards_before(link, backup)
    before, plan = scan(link, backup, staged, addr, sample, log)
    probe.save(folder, "partial_00000-2DFFF.bin", before, log)
    ids = ", ".join(str(p//S+1) for p in plan) or "нет"
    log(f"План стирания, номера секторов от 1 до 46 — {ids}.")
    log("Сектор 1 не стирается. Запись заголовка только после проверки. BP не меняется.")
    if not yes and input("Введи RESUME для продолжения, пустой Enter для отмены. ").strip() != "RESUME":
        log("Отмена до записи.")
        return
    lab.require(identity(link, backup, log) == 0, "Статус изменился после проверки.")
    lab.same(staged[:S], lab.read_sector(link, 0), 0, "Сектор 1 изменился")
    with gd.checked_polling(link):
        writer = VerifiedSectors(link, log, retries, guards, backup)
        for pos in plan:
            # Catch a changed target before erasing that particular sector.
            lab.same(before[pos:pos+P], link.read_page(pos), pos, "Сектор изменился до стирания")
            writer.program(pos, region[pos:pos+S])
        log("Сплошное чтение всех 184 КиБ перед активацией заголовка.")
        actual = bytearray()
        for pos in POSITIONS:
            data = lab.read_sector(link, pos)
            if explain(log, pos, staged[pos:pos+S], data):
                stable_sector(link, pos, data)
                raise probe.BadLink(f"Повторяемое расхождение 0x{pos:06X}. Заголовок не записан.")
            actual.extend(data)
            if len(actual) % (4*S) == 0 or len(actual) == LIMIT:
                log(f"Проверено {len(actual)//1024}/184 КиБ.")
        lab.check_guards(link, guards, backup)
        actual[:S] = commit(link, region, gap, log)
    lab.same(region, actual, 0, "Проверка образа с заголовком")
    probe.save(folder, lab.FAST_FILE, bytes(actual), log)
    lab.check_guards(link, guards, backup)
    lab.require(gd.identify(link, backup, log) == 0, "Неожиданный конечный статус.")
    log("RESUME OK. Все 184 КиБ, выборки и MAC/CAL совпали. SR1=00.")


@contextmanager
def connection(serial, args, backup, log):
    original = probe.PROFILES
    try:
        # A forced profile never silently switches to the other baud rate.
        if args.baud:
            probe.PROFILES = tuple(pair for pair in original if pair[0] == args.baud)
        with lab.connect(serial, args.data, args.reset, backup, log) as link:
            yield link
    finally:
        probe.PROFILES = original


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=["inspect", "resume"])
    parser.add_argument("--data", type=com, required=True)
    parser.add_argument("--reset", type=com, required=True)
    parser.add_argument("--backup", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--address", type=lambda s: int(s, 0), required=True, help="например 0xD0AD")
    parser.add_argument("--baud", type=int, choices=[460800, 921600], help="ограничить подбор одной скоростью")
    parser.add_argument("--yes", action="store_true", help="продолжить после проверок без слова RESUME")
    parser.add_argument("--sector-retries", type=int, choices=[0, 1, 2], default=0,
                        help="лимит повторных записей одного сектора при стабильном расхождении")
    args = parser.parse_args(argv)
    if args.mode == "inspect" and args.sector_retries:
        parser.error("inspect не поддерживает повторы записи.")
    if args.reset == args.data or not S <= args.address < LIMIT or (args.yes and args.mode != "resume"):
        parser.error("Нужны разные порты, адрес в секторах 2–46, --yes только для resume.")
    if not hasattr(lab, "fast_baseline"):
        parser.error("Нужен прежний комплект GD80 с поддержкой --fast.")
    backup, image = args.backup.read_bytes(), args.image.read_bytes()
    lab.validate_backup(backup)
    lab.lab_region(image)
    import serial
    folder = Path.cwd() / datetime.now().strftime("ZTU_resume_%Y%m%d_%H%M%S_%f")
    folder.mkdir()
    print(f"Журнал в {folder}")
    with (folder / "resume.log").open("x", encoding="utf-8") as journal:
        def log(s):
            line = f"[{datetime.now():%H:%M:%S}] {s}"
            print(line, flush=True)
            print(line, file=journal, flush=True)
        log(f"GD80 {args.mode}. Только без 230 В и ST-Link. Процессор будет остановлен.")
        log(f"{args.image.name} SHA-256 {lab.sha(image)}. Адрес 0x{args.address:06X}.")
        try:
            with connection(serial, args, backup, log) as link:
                run(link, args.mode, args.address, backup, image, folder, log, yes=args.yes,
                    retries=args.sector_retries)
        except (probe.BadLink, OSError, RuntimeError, EOFError, ValueError, KeyboardInterrupt) as err:
            log(f"СТОП. {err or type(err).__name__}. Не подавай 230 В. Сохрани журнал.")
            return 1
        finally:
            log("Автозапуска нет. Сначала отсоедини SWS, затем питание стенда.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ImportError, OSError, ValueError) as exc:
        sys.exit(f"СТОП. {exc}")
