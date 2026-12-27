#!/usr/bin/env python3
"""Чтение ZTU через CH340G с отдельным RTS# адаптера FT232RL.

Python 3.11, pyserial 3.5. Положите рядом оригинал TLSR825xComFlasher.py
версии 29.11.24 из https://github.com/pvvx/TlsrComSwireWriter
Плата реле полностью отсоединена от сети 230 В и проводки. Только 3,3 В.
Сначала --check с отключёнными от ZTU проводами. Порты в примере условные.
  python ztu_read.py --data COM4 --reset COM7 --check
  python ztu_read.py --data COM4 --reset COM7 --test
  python ztu_read.py --data COM4 --reset COM7 --backup

Во время чтения CPU останавливается. Скрипт не стирает и не записывает флеш.
Выход из программы сам по себе не запускает приложение ZTU.
"""
import argparse
import hashlib
import importlib.util
import io
import re
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path


def com(value):
    if not re.fullmatch(r"COM[1-9][0-9]*", value.upper()):
        raise argparse.ArgumentTypeError("Укажите порт в формате COM4")
    return value.upper()


def get_flasher():
    src = Path(__file__).resolve().with_name("TLSR825xComFlasher.py")
    if not src.is_file():
        raise RuntimeError(f"Положите файл {src.name} рядом со скриптом.")
    spec = importlib.util.spec_from_file_location("pvvx_local", src)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if getattr(mod, "__version__", None) != "29.11.24":
        raise RuntimeError("Эта обёртка рассчитана на TLSR825xComFlasher.py версии 29.11.24.")
    return mod


@contextmanager
def port(serial, name, baud):
    uart = serial.Serial(port=None, baudrate=baud, timeout=0.1, write_timeout=3,
                         rtscts=False, dsrdtr=False, xonxoff=False)
    uart.port = name
    uart.rts = uart.dtr = False
    uart.open()
    try:
        uart.rts = uart.dtr = False
        yield uart
    finally:
        try:
            uart.rts = False
        finally:
            uart.close()


class SplitPort:
    """Все данные идут через CH340G. Для сброса используется только RTS# FT232RL."""
    def __init__(self, data, reset):
        self.data = data
        self.reset = reset

    def setDTR(self, asserted):
        pass  # В оригинале DTR дублирует RTS.

    def setRTS(self, asserted):
        self.reset.rts = asserted

    def __getattr__(self, name):
        return getattr(self.data, name)


def check(reset):
    print("Чёрный щуп на общий GND. Каждый уровень держится до Enter. Ctrl+C для выхода.")
    input("Проверьте VCC синей платы, RTS# и узел SWS делителя. Ожидается около 3,3 В. ")
    reset.rts = True
    input("RTS# должен опуститься почти до 0 В. ")
    reset.rts = False
    input("RTS# должен вернуться к 3,3 В. ")
    print("Проверка завершена. При неверных уровнях ZTU подключать нельзя.")


class ReadError(Exception):
    pass


def read_once(flasher, data, reset, size):
    data.reset_input_buffer()
    flasher.activate(SplitPort(data, reset), 5000)
    if not flasher.set_sws_auto_speed(data):
        raise ReadError("Нет синхронизации SWS.")
    buf = io.BytesIO()
    if not flasher.FlashReadBlock(data, buf, 0, size) or buf.tell() != size:
        raise ReadError(f"Получено {buf.tell()} из {size} байт.")
    blob = buf.getvalue()
    if blob == blob[:1] * size:
        raise ReadError("Весь файл состоит из одного повторяющегося байта.")
    if size == 0x100000 and blob[:0x80000] == blob[0x80000:]:
        raise ReadError("Совпали половины по 512 КиБ. Проверьте фактический объём флеш.")
    return blob


def run(args, serial, flasher, folder, log):
    size = 0x100000 if args.backup else 4096
    limit = 4 if args.backup else 2
    log(f"Данные {args.data} 921600, сброс {args.reset} RTS#, чтение от 0, {size} байт.")
    samples = []
    for attempt in range(1, limit + 1):
        log(f"Попытка {attempt} из {limit}. Сброс и чтение.")
        try:
            with port(serial, args.reset, 115200) as reset, port(serial, args.data, 921600) as data:
                blob = read_once(flasher, data, reset, size)
        except (ReadError, serial.SerialException) as exc:
            log(f"Ошибка связи или проверки. {exc}")
        else:
            name = ("dump" if args.backup else "test_4k") + f"_{attempt}.bin"
            path = folder / name
            with path.open("xb") as file:
                file.write(blob)
            if path.read_bytes() != blob:
                raise RuntimeError(f"Ошибка проверки сохранённого файла {name}.")
            log(f"{name}   SHA-256 {hashlib.sha256(blob).hexdigest()}")
            if not args.backup:
                log("Первые 4 КиБ прочитаны. Это только проверка связи.")
                return 0
            for old in samples:
                if old.read_bytes() == blob:
                    log(f"Два чтения совпали побайтно. Сохраните {old.name} и {name}.")
                    return 0
            if samples:
                log("Данные отличаются от предыдущих чтений. Проверенной пары пока нет.")
            samples.append(path)
        if attempt != limit:
            time.sleep(1)
    log("Лимит попыток исчерпан. Подтверждённой копии нет.")
    return 1


def main():
    parser = argparse.ArgumentParser(description="Сброс через FT232RL и чтение ZTU через CH340G.")
    parser.add_argument("--data", type=com, required=True, help="CH340G, например COM4")
    parser.add_argument("--reset", type=com, required=True, help="FT232RL, например COM7")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="проверка мультиметром без ZTU")
    mode.add_argument("--test", action="store_true", help="первые 4 КиБ, до 2 попыток")
    mode.add_argument("--backup", action="store_true", help="два совпадающих чтения 1 МиБ, до 4 попыток")
    args = parser.parse_args()
    if args.reset == args.data:
        parser.error("Нужны два разных COM-порта.")
    try:
        import serial
    except ImportError:
        raise RuntimeError("Установите pyserial командой python -m pip install pyserial") from None
    if not hasattr(serial, "Serial"):
        raise RuntimeError("Для запуска нужен пакет pyserial. Проверьте наличие файла serial.py рядом.")
    if args.check:
        input("Полностью отсоедините ZTU от стенда и 230 В. Оставьте делитель. Нажмите Enter. ")
        with port(serial, args.reset, 115200) as reset, port(serial, args.data, 921600):
            check(reset)
        return 0

    flasher = get_flasher()
    folder = Path.cwd() / datetime.now().strftime("ZTU_%Y%m%d_%H%M%S_%f")
    folder.mkdir()
    print(f"Файлы и журнал в {folder}")
    with (folder / "read.log").open("x", encoding="utf-8") as journal:
        def log(message):
            line = f"[{datetime.now():%H:%M:%S}] {message}"
            print("\n" + line, flush=True)
            print(line, file=journal, flush=True)
        try:
            return run(args, serial, flasher, folder, log)
        except (KeyboardInterrupt, Exception) as exc:
            log(f"Остановлено. {type(exc).__name__} {exc}")
            raise


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit("Остановлено пользователем.")
    except (OSError, RuntimeError, ImportError) as error:
        sys.exit(f"Ошибка. {error}")
