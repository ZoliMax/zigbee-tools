#!/usr/bin/env python3
"""Диагностика линии SWS и чтение Tuya ZTU, два USB-адаптера.

Положите рядом ztu_read.py и TLSR825xComFlasher.py версии 29.11.24.
Проверено программно с имитацией COM. Физические уровни проверяют отдельно!
Плата отсоединена от всей проводки 230 В. Питание только от синего FT232RL.
Пример для Windows, Python 3.11 и pyserial 3.5
  python ztu_probe.py --data COM4 --reset COM5
  python ztu_probe.py --data COM4 --reset COM5 --test
  python ztu_probe.py --data COM4 --reset COM5 --backup
Обычный режим после проверки предлагает продолжить. --test завершает работу
после проверки. --backup сразу продолжает при её успехе. Процессор останавливается
на время чтения. После окончания отключите CH340G, затем FT232RL.
Нет команд стирания, разблокировки и записи флеш-памяти.
"""
import argparse
import hashlib
import io
import sys
import time
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path

try:
    from ztu_read import SplitPort, com, get_flasher, port
except ImportError as err:
    sys.exit(f"Положите рядом исходный ztu_read.py. {err}")

# Первая точка совпадает с результатом автоподбора ~24,0 МГц при 921600.
PROFILES = ((921600, (52, 53, 54, 51, 50, 55, 49, 48, 56)),
            (460800, (104, 106, 102, 108, 100, 110, 98, 105, 103, 107, 101, 109, 99, 96, 112)))
KIB = 1024
FLASH = KIB * KIB


class BadLink(Exception):
    pass


class MirrorError(BadLink):
    pass


def read_exact(uart, n):
    """Дочитываем фрагменты с конечным числом ожиданий, не захватываем следующий кадр."""
    buf = uart.read(n)
    if len(buf) == n:
        return buf
    deadline = time.monotonic() + 0.15
    while len(buf) < n and time.monotonic() < deadline:
        part = uart.read(n - len(buf))
        if not part:
            break
        buf += part
    return buf


class Link:
    """Наблюдаем эхо команд. В исходнике результаты некоторых проверок теряются."""
    def __init__(self, uart, flasher):
        self.uart = uart
        self.f = flasher
        self.error = ""
        self.base = None
        self.chunk = 256
        self.short_candidate = False
        # Подмена только внутри приватно импортированного модуля, на время процесса.
        self.f.sws_read_data = self.read_sws

    def __getattr__(self, name):
        return getattr(self.uart, name)

    def write(self, data):
        sent = self.uart.write(data)
        if sent != len(data):
            raise OSError(f"Неполная передача UART {sent}/{len(data)}")
        return sent

    def read(self, n):
        # Эхо переданной команды. Не сравниваем форму каждого импульса с TX.
        buf = read_exact(self.uart, n)
        if len(buf) != n and not self.error:
            self.error = f"короткое эхо UART {len(buf)}/{n}"
        return buf

    def read_sws(self, serialPort, addr, size=1):
        # Тайминг штатного sws_read_data. При недоборе дочитываем ровно до 9.
        time.sleep(0.05)
        serialPort.reset_input_buffer()
        self.f.rd_wr_usbcom_blk(serialPort, self.f.sws_rd_addr(addr))
        out = []
        try:
            if self.error:
                return None
            for i in range(size):
                self.write(b'\xfe')
                raw = read_exact(self.uart, 9)
                val = self.f.sws_decode_blk(raw)
                if val is None:
                    place = (f"FLASH 0x{self.base+i:06X} (+{i})" if self.base is not None
                             else f"регистр 0x{addr:04X}")
                    self.error = f"{place}, SWS {len(raw)}/9, raw={raw.hex(' ') or 'пусто'}"
                    return None
                out.append(val)
            return out
        finally:
            self.f.rd_wr_usbcom_blk(serialPort, self.f.sws_code_end())

    def tune(self, div):
        self.error = ""
        self.base = None
        self.uart.reset_input_buffer()
        self.f.rd_sws_wr_addr_usbcom(self, 0xB2, bytes([div]))
        if self.error:
            raise BadLink(self.error)
        for _ in range(3):
            value = self.read_sws(self, 0xB2)
            if self.error:
                raise BadLink(self.error)
            if value != [div]:
                raise BadLink(f"0xB2 ожидался 0x{div:02X}, прочитано 0x{value[0]:02X}")

    def block(self, pos, count):
        if not (0 < count <= 256 and 0 <= pos <= FLASH - count):
            raise ValueError("Недопустимый диапазон флеш")
        self.base = pos
        self.error = ""
        stream = io.BytesIO()
        # Штатная операция чтения pvvx. Печать прогресса заменена журналом.
        with redirect_stdout(io.StringIO()):
            ok = self.f.FlashReadBlock(self, stream, pos, count)
        if self.error or not ok or stream.tell() != count:
            raise BadLink(self.error or f"FLASH 0x{pos:06X} получено {stream.tell()}/{count}")
        return stream.getvalue()


    def read_page(self, pos):
        return b"".join(self.block(pos + i, self.chunk) for i in range(0, 256, self.chunk))


def compare(a, b, pos=0):
    if a != b:
        i = next(i for i, (x, y) in enumerate(zip(a, b)) if x != y)
        raise BadLink(f"расхождение FLASH 0x{pos+i:06X}, {a[i]:02X} и {b[i]:02X}")


def save(folder, name, data, log):
    file = folder / name
    with file.open("xb") as target:
        target.write(data)
    if file.read_bytes() != data:
        raise OSError(f"Не совпала копия на диске {name}")
    log(f"{name}   SHA-256 {hashlib.sha256(data).hexdigest()}")
    return file


def probe(link, log):
    first = link.block(0, 32)
    compare(first, link.block(0, 32))
    link.short_candidate = True
    log(f"  Первые 32 байта совпали. Читаю 256 байт блоками по {link.chunk}.")
    sample = link.read_page(0)
    compare(first, sample[:32])
    compare(sample, link.read_page(0))
    if len(set(sample)) == 1:
        raise BadLink("все первые 256 байт одинаковые, сомнительное чтение")
    log("  Дважды совпали 256 байт. Проверяю 2 × 4 КиБ.")
    test = []
    for attempt in (1, 2):
        data = bytearray()
        for addr in range(0, 4096, 256):
            block = link.read_page(addr)
            if addr == 0:
                compare(sample, block)
            if test:
                compare(test[0][addr:addr+256], block, addr)
            data.extend(block)
        test.append(bytes(data))
        log(f"  Проверка {attempt}/2 завершена.")
    return test


def full_read(link, reference, log):
    data = bytearray()
    retries = 0
    start = time.monotonic()
    for pos in range(0, FLASH, 256):
        for retry in range(3):
            try:
                block = link.read_page(pos)
                if pos < len(reference):
                    compare(reference[pos:pos+256], block, pos)
                break
            except BadLink as exc:
                retries += 1
                if retry == 2 or retries > 24:
                    raise
                log(f"Повтор блока 0x{pos:06X}. {exc}")
                time.sleep(0.1)
                link.uart.reset_input_buffer()
        data.extend(block)
        if len(data) % (16 * KIB) == 0:
            dt = time.monotonic() - start
            eta = dt * (FLASH - len(data)) / len(data) / 60
            log(f"  {len(data)//KIB}/1024 КиБ, до конца прохода примерно {eta:.1f} мин.")
    if data[:FLASH//2] == data[FLASH//2:]:
        raise MirrorError("Половины по 512 КиБ совпали. Нужно уточнить ёмкость флеш.")
    return bytes(data)


def backup(link, reset, div, reference, folder, log):
    copies = []
    for attempt in range(1, 5):
        log(f"Полное чтение с адреса 0, попытка {attempt}/4.")
        try:
            if attempt > 1:
                link.f.activate(SplitPort(link.uart, reset), 5000)
                link.tune(div)
            image = full_read(link, reference, log)
        except BadLink as err:
            log(f"Сбой чтения. {err}")
            if isinstance(err, MirrorError):
                break
            continue
        file = save(folder, f"dump_{attempt}.bin", image, log)
        for old in copies:
            if old.read_bytes() == image:
                log(f"BACKUP OK. Совпали побайтно {old.name} и {file.name}.")
                return 0
        if copies:
            log("Дампы различаются. Совпадающей пары пока нет.")
        copies.append(file)
    log("BACKUP FAIL. Подтверждённой пары дампов нет.")
    return 1


def run(args, serial, folder, log):
    f = get_flasher()
    log(f"CH340G {args.data}, FT232RL {args.reset} RTS#, pvvx {f.__version__}.")
    with port(serial, args.reset, 115200) as reset:
        for baud, divs in PROFILES:
            with port(serial, args.data, baud) as uart:
                log(f"UART {baud}. Сброс и активация SWS.")
                uart.reset_input_buffer()
                f.activate(SplitPort(uart, reset), 5000)
                link = Link(uart, f)
                candidates = [(div, 256) for div in divs]
                # Если короткая посылка проходила, но длиннее связь сорвалась,
                # проверяем один такой режим малыми блоками после основных.
                fallback = None
                while candidates or fallback:
                    if candidates:
                        div, link.chunk = candidates.pop(0)
                    else:
                        div, link.chunk = fallback
                        fallback = None
                    link.short_candidate = False
                    label = f"{baud} div={div} блок={link.chunk}"
                    try:
                        link.tune(div)
                        log(f"{label}  0xB2=0x{div:02X} совпал 3/3.")
                        a, b = probe(link, log)
                    except BadLink as exc:
                        log(f"{label}  Сбой. {exc}")
                        if link.short_candidate and link.chunk == 256 and fallback is None:
                            fallback = (div, 32)
                        continue
                    save(folder, "test_1.bin", a, log)
                    save(folder, "test_2.bin", b, log)
                    log(f"TEST OK. {label}. Совпали 2 × 4096 байт. Это только тест.")
                    if args.test:
                        return 0
                    if not args.backup:
                        if not sys.stdin.isatty():
                            return 0
                        reply = input("Читать полный дамп дважды? 1 и Enter — да, Enter — закончить тест. ")
                        if reply.strip() != "1":
                            return 0
                    return backup(link, reset, div, a, folder, log)
    log("TEST FAIL. Устойчивый режим не найден. Сохрани probe.log для диагностики.")
    return 1


def main():
    parser = argparse.ArgumentParser(description="Чтение ZTU с подбором делителя SWS")
    parser.add_argument("--data", type=com, required=True, help="CH340G, например COM4")
    parser.add_argument("--reset", type=com, required=True, help="FT232RL, например COM5")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--test", action="store_true", help="только подбор и проверка двух чтений 4 КиБ")
    mode.add_argument("--backup", action="store_true", help="после успешной проверки сразу читать два дампа")
    args = parser.parse_args()
    if args.reset == args.data:
        parser.error("Нужны два разных COM-порта.")
    import serial
    folder = Path.cwd() / datetime.now().strftime("ZTU_probe_%Y%m%d_%H%M%S_%f")
    folder.mkdir()
    print(f"Журнал и файлы в {folder}")
    with (folder / "probe.log").open("x", encoding="utf-8") as journal:
        def log(message):
            line = f"[{datetime.now():%H:%M:%S}] {message}"
            print(line, flush=True)
            print(line, file=journal, flush=True)
        try:
            return run(args, serial, folder, log)
        except (KeyboardInterrupt, EOFError):
            log("Остановлено пользователем.")
            return 130
        except (RuntimeError, OSError, ImportError, ValueError, AttributeError) as err:
            log(f"Остановка. {type(err).__name__} {err}")
            return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ImportError, OSError) as exc:
        sys.exit(f"Ошибка запуска. {exc}")
