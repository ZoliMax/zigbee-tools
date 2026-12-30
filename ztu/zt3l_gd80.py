#!/usr/bin/env python3
"""Wired ZT3L lab1 / lab3 installer for GD25LD80C/E, S_1 only.

Requires zt3l_lab1.py and zt3l_diag.py. Only pinned S_1 images
and the known stock code family are accepted. SR1 block protection is
nonvolatile. install uses BP=0 for Zigbee NV, restore returns stock BP=111
after verification. No generic status writer, hardware override or chip erase.
"""
import argparse
import sys
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

try:
    import zt3l_lab1 as lab
except ModuleNotFoundError as e:
    if e.name != "zt3l_lab1":
        raise
    import zt3l_lab1_fast as lab
if not hasattr(lab, "fast_baseline"):
    import zt3l_lab1_fast as lab
import zt3l_diag as diag
import ztu_probe as probe
from ztu_read import com

BP = 0x1C
WEL = 0x02
BUSY = 0x01


def identify(link, backup, log):
    """Match the two-method readout to the 8-bit part in Telink SDK 3.7.2.0."""
    for fifo in (True, False):
        lab.same(backup[lab.ANCHOR:lab.ANCHOR+8], diag.spi_read(link, "REF", fifo),
                 lab.ANCHOR, "Контроль тактирования SPI")
    lab.require(diag.stable(link, "JEDEC", log) == diag.GD, "Неожиданный JEDEC ID.")
    sr = diag.stable(link, "SR1", log)[0]
    lab.require(sr in (0, WEL, BP, BP | WEL),
                f"SR1={sr:02X}. Ожидался свободный контроллер без SRP, BP=000 или 111.")
    lab.require(diag.stable(link, "SFDP", log) == bytes(4),
                "Этот вариант flash не поддерживается. Нужен SFDP 00 00 00 00.")
    lab.require(diag.spi_read(link, "SR1", False)[0] == sr, "SR1 изменился.")
    return sr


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
        sr = diag.spi_read(link, "SR1", True)[0]
        if sr & BUSY:
            continue
        if sr != expected:
            raise probe.BadLink(f"После операции SR1={sr:02X}, ожидался {expected:02X}.")
        return True
    raise probe.BadLink("Таймаут ожидания WIP=0.")


def expect(link, expected, log):
    sr = diag.stable(link, "SR1", log)[0]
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


def run(link, mode, backup, image, folder, log, *, fast=False, yes=False, allow_bp=False, retries=None):
    lab.require(mode in ("check", "install", "restore"), "Неизвестный режим.")
    lab.require(not fast or mode != "restore", "Откат требует полного чтения.")
    lab.require(not yes or mode == "install", "--yes только при установке.")
    lab.require(mode == "check" or allow_bp, "Для изменения BP нужен --allow-bp-change.")
    if retries is not None:
        lab.require(mode == "install" and fast and retries in (0, 1, 2), "Нужен install --fast.")
        lab.require(getattr(lab, "SUPPORTS_VERIFIED_SECTORS", False), "Нужен полный комплект с повторами.")
        from zt3l_resume import VerifiedSectors
    lab.validate_backup(backup)
    if mode == "install":
        region = lab.lab_region(image)
    first = lab.check_board(link, backup, log)
    initial = identify(link, backup, log)
    if mode == "check":
        log("GD80 CHECK OK. Только чтение. Статус и память flash не изменялись.")
        return
    if fast:
        lab.same(backup[:lab.SECTOR], lab.read_sector(link, 0), 0, "Первый сектор не совпал со стоком")
        guards = lab.fast_baseline(link, backup, first, log)
        before = None
    else:
        log("Считываю 1 МиБ до операции.")
        before = probe.full_read(link, b"", log)
        probe.save(folder, "before.bin", before, log)
        region = lab.target_region(mode, before, backup, image)

    target = BP if mode == "restore" else 0
    need_code = fast or before[:lab.LIMIT] != region
    log(f"Исходный SR1={initial:02X}. После {mode} BP=0x{target:02X}. Изменение энергонезависимое.")
    if mode == "install":
        profile = lab.image_profile(image) if hasattr(lab, "image_profile") else "lab1"
        log(f"Образ {profile}. SHA-256 {lab.sha(image)}.")
        log("Установка заменит загрузчик Tuya. Вся flash останется без защиты BP после отключения питания.")
    else:
        log("Возвращаю заводской код и BP=111. Текущие данные NV остаются на месте.")
    if not yes and input(f"Введи {mode.upper()} для подтверждения или Enter для отмены. ").strip() != mode.upper():
        log("Отмена до изменения SR1 и flash.")
        return
    # Re-check the board and JEDEC after any pause, before changing anything.
    lab.same(backup[lab.MAC:lab.MAC+lab.PAGE], link.read_page(lab.MAC), lab.MAC, "Смена платы")
    lab.same(first, link.read_page(0), 0, "Первая страница изменилась")
    lab.require(identify(link, backup, log) == initial, "Изменение SR1 до начала операции.")
    try:
        if need_code:
            prepare_status(link, initial, 0, log)
            lab.same(first, link.read_page(0), 0, "Проверка чтения после настройки BP")
            with checked_polling(link):
                if retries is None:
                    actual = lab.write_region(link, before, region, log, fast=fast)
                else:
                    writer = VerifiedSectors(link, log, retries, guards, backup)
                    actual = lab.write_region(link, before, region, log, fast=True, verified_sector=writer)
            if fast:
                lab.same(region, actual, 0, "Итоговые 184 КиБ")
                probe.save(folder, lab.FAST_FILE, actual, log)
                lab.check_guards(link, guards, backup)
            else:
                log("Полная проверка 1 МиБ.")
                actual = probe.full_read(link, b"", log)
                probe.save(folder, "readback.bin", actual, log)
                lab.same(region + before[lab.LIMIT:], actual, 0, "Итоговый образ 1 МиБ")
            expect(link, 0, log)
        if mode == "restore":
            prepare_status(link, 0 if need_code else initial, BP, log)
            log("Заводской код проверен. NV может отличаться от исходного дампа.")
        lab.require(identify(link, backup, log) == target, "Итоговый SR1 не совпал.")
    except (Exception, KeyboardInterrupt):
        log("Операция не подтверждена. BP мог измениться. Не подключай к 230 В и не повторяй запись.")
        log("Сохрани журнал. Для прерванной установки используй zt3l_resume.py inspect с тем же BIN.")
        raise
    scope = "184 КиБ, выборки и MAC/CAL" if fast else "1 МиБ"
    log(f"{mode.upper()} OK. GD80. Проверены {scope}. SR1={target:02X}.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=["check", "install", "restore"])
    parser.add_argument("--data", type=com, required=True)
    parser.add_argument("--reset", type=com, required=True)
    parser.add_argument("--backup", required=True, type=Path)
    parser.add_argument("--image", type=Path)
    parser.add_argument("--fast", action="store_true", help="установка с полной проверкой 184 КиБ и выборками вне записи")
    parser.add_argument("--allow-bp-change", action="store_true", help="подтвердить изменение постоянных битов BP")
    parser.add_argument("--yes", action="store_true", help="не запрашивать слово INSTALL")
    parser.add_argument("--sector-retries", type=int, choices=[0, 1, 2],
                        help="проверять каждый сектор целиком, разрешить до N повторов для секторов 2–46")
    parser.add_argument("--baud", type=int, choices=[460800, 921600], help="ограничить подбор одной скоростью")
    args = parser.parse_args(argv)
    if args.reset == args.data:
        parser.error("Нужны два разных порта.")
    if args.mode == "install" and not args.image:
        parser.error("Для install укажи --image FILE.")
    if args.sector_retries is not None and not (args.mode == "install" and args.fast):
        parser.error("--sector-retries применим только к install --fast.")
    if args.mode != "install" and (args.image or args.fast or args.yes):
        parser.error("--image, --fast и --yes применимы только к install.")
    if args.allow_bp_change != (args.mode != "check"):
        parser.error("--allow-bp-change нужен только для install и restore.")
    if not hasattr(lab, "fast_baseline"):
        parser.error("Нужен zt3l_lab1_fast.py либо новый комплект с --fast.")
    backup = args.backup.read_bytes()
    lab.validate_backup(backup)
    image = None
    if args.image:
        image = args.image.read_bytes()
        lab.lab_region(image)
        print(f"BIN {args.image.resolve()}  SHA-256 {lab.sha(image)}")
    import serial
    folder = Path.cwd() / datetime.now().strftime("ZTU_gd80_%Y%m%d_%H%M%S_%f")
    folder.mkdir()
    print(f"Журнал в {folder}")
    with (folder / "gd80.log").open("x", encoding="utf-8") as journal:
        def log(s):
            line = f"[{datetime.now():%H:%M:%S}] {s}"
            print(line, flush=True)
            print(line, file=journal, flush=True)

        log(f"GD80 {args.mode}. FAST={args.fast}, --yes={args.yes}. Только без 230 В и ST-Link.")
        try:
            if args.baud:
                from zt3l_resume import connection
                session = connection(serial, args, backup, log)
            else:
                session = lab.connect(serial, args.data, args.reset, backup, log)
            with session as link:
                run(link, args.mode, backup, image, folder, log,
                    fast=args.fast, yes=args.yes, allow_bp=args.allow_bp_change, retries=args.sector_retries)
        except (probe.BadLink, OSError, RuntimeError, EOFError, ValueError) as err:
            log(f"СТОП. {err}")
            return 1
        finally:
            log("Автозапуска нет. Сначала отсоедини SWS, затем питание стенда.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (ImportError, OSError, ValueError) as exc:
        sys.exit(f"СТОП. {exc}")
