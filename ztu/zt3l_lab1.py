#!/usr/bin/env python3
"""Проводная установка ZT3L S_1 lab1 или lab3 со стока. См. ZT3L-lab1.md.
plan работает с файлами, check делает сброс и читает. Только install и
restore меняют flash. Нужен исходный полный дамп именно этого модуля.
Вариант install --fast --image FILE проверяет все 184 КиБ записи и выборки вне них.
"""
import argparse
import hashlib
import io
import sys
from contextlib import contextmanager, redirect_stdout
from datetime import datetime
from pathlib import Path

import ztu_probe as probe
from ztu_read import SplitPort, com, get_flasher, port

IMAGE = Path(__file__).resolve().parents[2] / "zy-m100-s1-zt3l" / "ZY-M100-S_1_sxm7l9xa_ZT3L-lab1.bin"
IMAGE_SIZE = 184996
IMAGE_SHA = "07a81a46494512081535621738d7fa97ac817e2c0288df07eacb4920de9741ac"
# lab3 v1.0.08 (0x10083001), raw BIN only.
LAB3_SIZE = 185924
LAB3_SHA = "2d7aa12421d64de27c6059c524bbe1dabc913aff273af309f47225d2d350ff13"
# Только заводской код и выравнивание. Индивидуальные данные сюда не входят.
STOCK_END = 0x48000
STOCK_SHA = "f03d8b2b9bd9e569cefdfe0863df665bf755693310632baa648430de4d97316f"
DRIVER_SHA = "2ea1b7c5266821e5d384a263daa7916bb4020fcdfb8f1ec0bed5842dcb94ca18"
SECTOR = 4096
PAGE = 256
LIMIT = 0x2E000
ANCHOR = 0x30000  # Заводской код выше зоны записи, доступен и после прерывания.
CAL = 0xFE000
MAC = 0xFF000
BLANK = b"\xff" * SECTOR
# Включая действующий конец стокового приложения, границы слотов и
# середину интервала [LIMIT, FLASH). MAC и CAL читаются целиком отдельно.
GUARD_PAGES = (LIMIT, LIMIT + SECTOR - PAGE, ANCHOR, 0x40000, 0x47400,
               0x70000, 0x7FF00, 0x80000, 0x95F00, 0x96000,
               (LIMIT + probe.FLASH) // 2, 0xD8000, 0xEC000, 0xFC000, 0xFD000)
FAST_FILE = "readback_00000-2DFFF.bin"
SUPPORTS_VERIFIED_SECTORS = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_backup(backup):
    require(len(backup) == probe.FLASH, "Требуется исходный дамп ZT3L 1 МиБ.")
    require(sha(backup[:STOCK_END]) == STOCK_SHA, "Другая или повреждённая заводская версия ZT3L.")
    require(b"_TZE204_sxm7l9xa" in backup[STOCK_END:], "Не найден ID S_1 в исходном дампе.")
    require(len(set(backup[MAC:MAC+8])) > 1, "Пустой идентификатор модуля.")
    require(len(set(backup[CAL:MAC])) > 1, "Пустая область калибровки.")


def image_profile(image):
    # Match the complete pair, regardless of filename. No user-supplied digests.
    accepted = {(IMAGE_SIZE, IMAGE_SHA): "lab1", (LAB3_SIZE, LAB3_SHA): "lab3"}
    profile = accepted.get((len(image), sha(image)))
    require(profile, "Размер или SHA-256 не совпадает с BIN lab1 или lab3 для S_1.")
    require((len(image) + SECTOR - 1) // SECTOR * SECTOR == LIMIT, "Ошибка границы записи.")
    return profile


def lab_region(image):
    image_profile(image)
    return image.ljust(LIMIT, b"\xff")


def same(expected, actual, pos, label):
    if expected != actual:
        n = next((i for i, (a, b) in enumerate(zip(expected, actual)) if a != b),
                 min(len(expected), len(actual)))
        raise probe.BadLink(f"{label}. Первое расхождение по адресу 0x{pos+n:06X}.")


class WriteLink(probe.Link):
    """Фиксированные границы. Не повторять изменяющую команду после сбоя."""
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
        require(pos % SECTOR == 0 and 0 <= pos <= LIMIT-SECTOR, "Недопустимый сектор.")
        self._operation(self.f.FlashEraseSectors, pos, SECTOR)  # pvvx принимает байты

    def program(self, pos, data):
        require(0 < len(data) <= 128 and 0 <= pos <= LIMIT-len(data)
                and pos % PAGE + len(data) <= PAGE, "Недопустимый блок записи.")
        self._operation(self.f.FlashWriteAddr, pos, data)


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
def connect(serial, data, reset, backup, log):
    require(data != reset, "Требуются два разных COM-порта.")
    src = Path(__file__).with_name("TLSR825xComFlasher.py")
    require(sha(src.read_bytes().replace(b"\r\n", b"\n")) == DRIVER_SHA,
            "Нужен оригинальный драйвер pvvx из комплекта.")
    f = get_flasher()
    require(f.FLASH_SECTOR_SIZE == SECTOR, "Другой размер сектора в драйвере.")
    with port(serial, reset, 115200) as rst:
        for baud, divs in probe.PROFILES:
            with port(serial, data, baud) as uart:
                log(f"SWS {data} {baud}, сброс RTS# {reset}.")
                uart.reset_input_buffer()
                f.activate(SplitPort(uart, rst), 5000)
                link = WriteLink(uart, f)
                if tune(link, divs, backup, log):
                    # Ошибка после yield завершает весь сеанс без нового сброса.
                    yield link
                    return
    raise probe.BadLink("Не удалось прочесть эталонный участок. Проверь плату, дамп и соединение.")


def check_board(link, backup, log):
    for pos in (MAC, CAL):
        for _ in range(2):
            same(backup[pos:pos+SECTOR], read_sector(link, pos), pos, "Идентификатор или калибровка")
    first = link.read_page(0)
    same(first, link.read_page(0), 0, "Первая страница")
    log("CHECK OK. Контрольный участок, идентификатор и калибровка совпали.")
    log("Первая страница совпадает с заводской." if first == backup[:PAGE]
        else "Первая страница отличается от заводской. Установка со стока недоступна.")
    return first


def fast_baseline(link, backup, first, log):
    """Сверяем первые страницы всех секторов, не подменяем текущую flash старым дампом."""
    same(backup[:PAGE], first, 0, "Быстрая установка возможна только со стока")
    for pos in (*range(SECTOR, LIMIT, SECTOR), LIMIT-PAGE):
        same(backup[pos:pos+PAGE], link.read_page(pos), pos, "Выборка заводского кода")
    guards = {}
    for pos in GUARD_PAGES:
        page = link.read_page(pos)
        require(len(page) == PAGE, "Неполная контрольная страница.")
        if pos < 0x80000 or pos >= 0xFC000:
            same(backup[pos:pos+PAGE], page, pos, "Контрольная страница вне записи")
        # NV может измениться между созданием старого дампа и этим сеансом.
        guards[pos] = page
    log(f"FAST CHECK OK. Проверены пробы 46 секторов, {len(guards)} страниц вне записи и MAC/CAL.")
    return guards


def check_guards(link, guards, backup):
    for pos, original in guards.items():
        same(original, link.read_page(pos), pos, "Изменение вне зоны записи")
    for pos in (CAL, MAC):
        same(backup[pos:pos+SECTOR], read_sector(link, pos), pos, "Калибровка или MAC после записи")


def target_region(mode, before, backup, image):
    validate_backup(backup)
    require(len(before) == probe.FLASH, "Неполное чтение с платы.")
    same(backup[CAL:], before[CAL:], CAL, "Идентификатор или калибровка")
    same(backup[LIMIT:0x80000], before[LIMIT:0x80000], LIMIT, "Хвост заводского кода или второй слот")
    same(backup[0xFC000:CAL], before[0xFC000:CAL], 0xFC000, "Секторы у калибровки")
    # Не менять NV, в частности данные сети, даже если они обновились с момента копирования.
    if mode == "install":
        same(backup[:LIMIT], before[:LIMIT], 0, "Для install нужна заводская программа")
        return lab_region(image)
    require(mode == "restore", "Неизвестный режим записи.")
    return backup[:LIMIT]


def write_region(link, before, region, log, *, fast=False, verified_sector=None):
    require(len(region) == LIMIT and (before is None if fast else len(before) == probe.FLASH),
            "Неверный размер области или исходного чтения.")
    require(region[8:12] == b"KNLT", "Неверный заголовок.")
    if verified_sector is not None:
        require(fast and callable(verified_sector.program) and callable(verified_sector.before_header),
                "Обработка секторов доступна только в быстром режиме.")
    step = 32 if verified_sector is not None else min(128, link.chunk)
    require(step in (32, 128), "Неподдерживаемый размер блока.")
    if not fast and before[:LIMIT] == region:
        log("Целевая область уже совпадает. Стирание пропущено.")
        return
    # Пока проверяются секторы, первый блок с загрузочной меткой остаётся пустым.
    # Его запись отдельной последней командой уменьшает риск запуска неполного образа.
    for pos in range(0, LIMIT, SECTOR):
        want = region[pos:pos+SECTOR]
        if not fast and pos and before[pos:pos+SECTOR] == want:
            continue
        if pos and verified_sector is not None:
            verified_sector.program(pos, want)
            continue
        log(f"Сектор {1+pos//SECTOR}/{LIMIT//SECTOR} 0x{pos:06X}. Стирание и проверка.")
        link.erase_sector(pos)
        if fast and pos:
            same(BLANK[:PAGE], link.read_page(pos), pos, "Начало сектора не стёрто")
        else:
            same(BLANK, read_sector(link, pos), pos, "Сектор не стёрт")
        if pos == 0:
            want = BLANK[:step] + want[step:]
        for offset in range(0, SECTOR, step):
            chunk = want[offset:offset+step]
            if chunk != BLANK[:step]:
                link.program(pos+offset, chunk)
        if fast and verified_sector is None:
            same(want[:PAGE], link.read_page(pos), pos, "Проверка начала сектора")
        else:
            same(want, read_sector(link, pos), pos, "Проверка сектора")
    if fast:
        # Один сплошной проход после всех операций с телом образа ловит и
        # повреждения предыдущих секторов при записи последующих. Заголовка ещё нет.
        log("Побайтовая проверка всех 46 секторов перед записью загрузочной метки.")
        observed = bytearray()
        for pos in range(0, LIMIT, SECTOR):
            part = read_sector(link, pos)
            expected = region[pos:pos+SECTOR]
            if not pos:
                expected = BLANK[:step] + expected[step:]
            same(expected, part, pos, "Сплошная проверка образа")
            observed.extend(part)
            if len(observed) % (4 * SECTOR) == 0 or len(observed) == LIMIT:
                log(f"Проверено {len(observed)//1024}/{LIMIT//1024} КиБ.")
    if verified_sector is not None:
        verified_sector.before_header()
    log("Секторы проверены. Запись первого блока с заголовком.")
    link.program(0, region[:step])
    if fast:
        observed[:SECTOR] = read_sector(link, 0)
        same(region, observed, 0, "Проверка всей области с заголовком")
        return bytes(observed)
    same(region[:PAGE], link.read_page(0), 0, "Проверка заголовка")


def run(link, mode, backup, image, folder, log, *, fast=False, yes=False):
    require(not fast or mode in ("install", "check"), "Быстрый режим не поддерживает восстановление.")
    require(not yes or mode == "install", "Параметр --yes доступен только для установки.")
    first = check_board(link, backup, log)
    if fast:
        validate_backup(backup)
        region = lab_region(image)
        guards = fast_baseline(link, backup, first, log)
        before = None
    if mode == "check":
        log("Только выборочное чтение. Flash не изменялась.")
        return
    if not fast:
        log("Читаю перед записью весь 1 МиБ. Сеанс может занять десятки минут.")
        before = probe.full_read(link, b"", log)
        probe.save(folder, "before.bin", before, log)
        region = target_region(mode, before, backup, image)
        if before[:LIMIT] == region:
            log("Программа уже совпадает с целевой. Записи не было.")
            return
    if mode == "install":
        log(f"ВНИМАНИЕ. Установка {image_profile(image)} ЗАМЕНИТ заводской загрузчик ZT3L.")
    else:
        log("ВНИМАНИЕ. Возврат заводского кода ZT3L. Данные NV сохраняются как есть.")
    log("Диапазон записи 0x00000–0x2DFFF. Не отключай питание и не двигай контакты.")
    if yes:
        log("Установка подтверждена параметром --yes.")
    elif input(f"Введи {mode.upper()} для записи или Enter для отмены. ").strip() != mode.upper():
        log("Отмена. Flash не изменялась.")
        return
    # После ожидания ещё раз убедиться в связи с той же платой.
    reference = backup if fast else before
    same(reference[MAC:MAC+PAGE], link.read_page(MAC), MAC, "Плата после подтверждения")
    same(reference[:PAGE], link.read_page(0), 0, "Первая страница после подтверждения")
    try:
        if fast:
            verified = write_region(link, None, region, log, fast=True)
            probe.save(folder, FAST_FILE, verified, log)
            log("Сверяю контрольные страницы выше 0x2DFFF и оба последних сектора.")
            check_guards(link, guards, backup)
            log("INSTALL OK. FAST. Совпали все 188416 байт записи, выборки выше неё и MAC/CAL.")
            return
        write_region(link, before, region, log)
        log("Обратное чтение всего 1 МиБ без перезапуска.")
        after = probe.full_read(link, b"", log)
        probe.save(folder, "readback.bin", after, log)
        same(region + before[LIMIT:], after, 0, "Итоговая проверка 1 МиБ")
    except (Exception, KeyboardInterrupt):
        log("ЗАПИСЬ НЕ ПОДТВЕРЖДЕНА. Не подключай к 230 В. См. раздел восстановления.")
        raise
    log(f"{mode.upper()} OK. Проверен 1 МиБ. Всё с 0x2E000 совпало с before.bin.")
    if mode == "restore":
        log("Весь 1 МиБ совпадает с исходным дампом." if after == backup
            else "Заводской код совпал. Вне него остались отличия от исходного дампа.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=("plan", "check", "install", "restore"))
    parser.add_argument("--backup", required=True, type=Path, help="дамп заводского ZT3L с этой платы")
    parser.add_argument("--image", type=Path, help="BIN lab3 или lab1. По умолчанию lab1 из соседнего репозитория zy-m100-s1-zt3l")
    parser.add_argument("--fast", action="store_true", help="без проходов по 1 МиБ, проверка 184 КиБ целиком")
    parser.add_argument("--yes", action="store_true", help="подтвердить install без ввода INSTALL")
    parser.add_argument("--data", type=com, help="SWS, например COM4")
    parser.add_argument("--reset", type=com, help="RTS# второго адаптера, например COM5")
    args = parser.parse_args(argv)
    if args.mode != "plan" and (not args.data or not args.reset or args.data == args.reset):
        parser.error("Нужны два разных порта --data и --reset.")
    if args.mode == "restore" and args.image:
        parser.error("Для restore используется только заводской --backup.")
    if args.fast and args.mode == "restore":
        parser.error("restore требует полной проверки, убери --fast.")
    if args.yes and args.mode != "install":
        parser.error("--yes применим только к install.")
    if args.mode == "install" and (args.fast or args.yes) and not args.image:
        parser.error("Для --fast или --yes при установке явно укажи --image FILE.")
    backup = args.backup.read_bytes()
    validate_backup(backup)
    image = None
    profile = "lab1"  # Preserve the historical log path for restore.
    if args.mode != "restore":
        path = (args.image or IMAGE).resolve()
        image = path.read_bytes()
        profile = image_profile(image)
        print(f"Файл образа {path}")
        print(f"{profile} {len(image)} байт. SHA-256 {sha(image)}")
    print("Проверен файл исходного ZT3L. Диапазон 0x00000–0x2DFFF, до 46 секторов.")
    if args.fast:
        print("FAST. Два прохода по 1 МиБ пропускаются. Вне 184 КиБ проверяются выборки и MAC/CAL.")
    if args.mode == "plan":
        print("PLAN OK. Проверены только файлы. COM-порты не открывались.")
        return 0
    import serial
    folder = Path.cwd() / datetime.now().strftime(f"ZTU_{profile}_%Y%m%d_%H%M%S_%f")
    folder.mkdir()
    print(f"Журнал и личные файлы в {folder}")
    with (folder / (profile + ".log")).open("x", encoding="utf-8") as journal:
        def log(message):
            line = f"[{datetime.now():%H:%M:%S}] {message}"
            print(line, flush=True)
            print(line, file=journal, flush=True)

        log(f"Режим {args.mode}. Только без 230 В и ST-Link. Процессор будет остановлен.")
        if image is not None:
            log(f"Образ {profile} {path.name}. SHA-256 {sha(image)}. FAST={args.fast}, --yes={args.yes}.")
        try:
            with connect(serial, args.data, args.reset, backup, log) as link:
                run(link, args.mode, backup, image, folder, log, fast=args.fast, yes=args.yes)
        except (probe.BadLink, OSError, ValueError, RuntimeError, EOFError) as err:
            log(f"СТОП. {err}")
            return 1
        finally:
            log("Автозапуска нет. Сохрани дампы локально. Отсоедини SWS перед снятием питания.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (ImportError, OSError, ValueError) as exc:
        sys.exit(f"СТОП. {exc}")
