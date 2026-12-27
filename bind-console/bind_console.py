"""Клиент Bind Console 1.1.0 для Zigbee2MQTT. Python 3.11+, paho-mqtt 2.x."""
import argparse
import getpass
import json
import os
import queue
import secrets
import sys
import threading
import time
import unicodedata
import warnings


def user_password():
    """Запрашиваем только MQTT_PASSWORD текущего пользователя, без записи в реестр."""
    if sys.platform != "win32":
        return None, "недоступно на этой ОС"
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            value, kind = winreg.QueryValueEx(key, "MQTT_PASSWORD")
    except FileNotFoundError:
        return None, "нет"
    except OSError:
        return None, "ошибка доступа"
    if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) or not isinstance(value, str):
        return None, "значение не является строкой"
    # Пароль берём буквально, в том числе пробелы, проценты и символы Unicode.
    return (value, "есть") if value else (None, "пусто")


def find_password():
    current = os.environ.get("MQTT_PASSWORD")
    if current:
        return current, "окружение процесса"
    value, _ = user_password()
    return (value, "переменные пользователя Windows") if value else (None, "ручной ввод")


def check_environment():
    current = os.environ.get("MQTT_PASSWORD")
    print("MQTT_PASSWORD  ·  проверка без подключения к MQTT")
    print("Окружение Python —", "есть" if current else "нет" if current is None else "пусто")
    if sys.platform == "win32":
        user, status = user_password()
        print("Переменные пользователя Windows —", status)
        if current and user and current != user:
            print("Значения различаются. Приоритет у процесса. Для ручного ввода укажи --ask-password.")
    _, source = find_password()
    print("Источник пароля при запуске с --user —", source)


def visible(text):
    """Сохраняем переносы и табуляцию, удаляем коды управления терминалом."""
    return "".join(c for c in text if c in "\n\t" or unicodedata.category(c) not in {"Cc", "Cf", "Cs"})


def notify_check(enabled, command, answer):
    """Сигнал только для check. Звук никогда не подтверждает изменения."""
    if not enabled or command.lower().split() not in (["check"], ["check", "all"]):
        return
    done = "\nТаблица устройства сверена с кешем Z2M.\n" in answer
    warning = any(") ! " in line for line in answer.splitlines())
    if sys.platform == "win32":
        try:
            import winsound
            for i in range(2 if done and warning else 1):
                winsound.Beep(900 if done else 350, 130 if done else 460)
                if done and warning and i == 0:
                    time.sleep(0.10)
            return
        except (ImportError, OSError, RuntimeError):
            pass
    print("\a", end="", flush=True)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--host", help="Брокер в формате имя или имя:порт. Без --host используется MQTT_HOST")
    parser.add_argument("--port", type=int, help="По умолчанию 1883 или 8883 для TLS")
    parser.add_argument("--base", default="zigbee2mqtt", help="Базовый топик Z2M, например zigbee2mqtt.2")
    parser.add_argument("--user", help="Логин MQTT. Пароль запрашивается отдельно или читается из MQTT_PASSWORD")
    parser.add_argument("--check-env", action="store_true", help="Проверить наличие MQTT_PASSWORD без вывода значения и без подключения")
    parser.add_argument("--ask-password", action="store_true", help="Ввести пароль вручную, пропустив MQTT_PASSWORD")
    parser.add_argument("--beep", action="store_true", help="Звук после check, при ошибке или таймауте проверки")
    parser.add_argument("--tls", action="store_true", help="Подключиться по TLS с проверкой сертификата")
    parser.add_argument("--ca", help="Файл сертификата собственного центра сертификации в PEM для --tls")
    parser.add_argument("--timeout", type=int, default=90, help="Ожидание ответа на команду, секунд (90)")
    args = parser.parse_args()
    if args.check_env:
        return args
    if args.host is None:
        args.host = os.environ.get("MQTT_HOST")
        if args.user is None:
            args.user = os.environ.get("MQTT_USER")
    if args.ask_password and not args.user:
        parser.error("Для --ask-password нужен --user")
    if not args.host or any(c in args.host for c in "/@") or any(c.isspace() for c in args.host):
        parser.error("Укажи --host с адресом брокера без схемы, логина и пути")
    if args.host.count(":") == 1:
        host, port = args.host.rsplit(":", 1)
        if not host or not port.isascii() or not port.isdigit() or len(port) > 5:
            parser.error("Ожидается --host имя:порт или --host имя --port порт")
        if args.port is not None and args.port != int(port):
            parser.error("В --host и --port указаны разные порты")
        args.host, args.port = host, int(port)
    args.port = args.port if args.port is not None else (8883 if args.tls else 1883)
    if not 1 <= args.port <= 65535 or not 1 <= args.timeout <= 3600:
        parser.error("Допустимый порт 1–65535, время ожидания 1–3600 секунд")
    if args.ca and not args.tls:
        parser.error("Для --ca укажи --tls")
    if not args.base.strip("/") or any(c in args.base for c in "+#\r\n\t") or visible(args.base) != args.base:
        parser.error("Проверь базовый топик MQTT")
    return args


def run(args, mqtt):
    session = "cli-" + secrets.token_hex(6)
    request = f"{args.base}/bind-console/request/{session}"
    result = f"{args.base}/bind-console/result/{session}"
    subscribed = threading.Event()
    lost = threading.Event()
    replies = queue.Queue()
    failure = None
    expected = None

    def abort(message):
        nonlocal failure
        if not lost.is_set():
            failure = message
            lost.set()
            subscribed.set()
            replies.put(None)

    def connected(client, userdata, flags, reason, properties):
        if reason.is_failure:
            abort(f"Брокер отклонил подключение ({reason})")
            return
        rc, _ = client.subscribe(result, qos=0)
        if rc != mqtt.MQTT_ERR_SUCCESS:
            abort(f"Ошибка подписки ({mqtt.error_string(rc)})")

    def ready(client, userdata, mid, reasons, properties):
        if len(reasons) != 1 or reasons[0].is_failure:
            abort(f"Брокер не разрешил подписку на {result}")
        else:
            subscribed.set()

    def disconnected(client, userdata, flags, reason, properties):
        abort(f"Соединение с брокером закрыто ({reason}). После входа проверь результат через check.")

    def receive(client, userdata, message):
        if message.topic != result or message.retain:
            return
        header, sep, body = message.payload.partition(b"\n")
        if sep and header == expected:
            replies.put((header, body))

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=session, clean_session=True,
                         protocol=mqtt.MQTTv311, reconnect_on_failure=False)
    client.on_connect, client.on_subscribe = connected, ready
    client.on_disconnect, client.on_message = disconnected, receive
    if args.tls:
        client.tls_set(ca_certs=args.ca)
    if args.user:
        password, source = (None, "ручной ввод") if args.ask_password else find_password()
        if password is None:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                try:
                    password = getpass.getpass("Пароль MQTT: ")
                except getpass.GetPassWarning:
                    raise RuntimeError("Скрытый ввод недоступен. Используй терминал или MQTT_PASSWORD.") from None
        else:
            print("MQTT_PASSWORD  ·  источник —", source)
        client.username_pw_set(args.user, password)

    def submit(command, timeout):
        nonlocal expected
        if lost.is_set():
            raise ConnectionError(failure)
        key = secrets.token_hex(12)
        expected = key.encode("ascii")
        payload = json.dumps({"id": key, "cmd": command}, ensure_ascii=False).encode("utf-8")
        try:
            sent = client.publish(request, payload, qos=0, retain=False)
            if sent.rc != mqtt.MQTT_ERR_SUCCESS:
                raise ConnectionError(f"Ошибка отправки ({mqtt.error_string(sent.rc)})")
            while True:
                answer = replies.get(timeout=timeout)
                if answer is None:
                    raise ConnectionError(failure)
                if answer[0] == expected:
                    body = visible(answer[1].decode("utf-8", errors="replace"))
                    print(body)
                    notify_check(args.beep, command, body)
                    return
        except queue.Empty:
            notify_check(args.beep, command, "")
            print("Нет ответа. Проверь расширение, --base и права MQTT. Повторной отправки не было.\n"
                  "Если команда меняла привязки, сначала проверь результат через check.", file=sys.stderr)
        finally:
            expected = None

    rc = client.connect(args.host, args.port, keepalive=45)
    if rc != mqtt.MQTT_ERR_SUCCESS:
        raise ConnectionError(mqtt.error_string(rc))
    client.loop_start()
    try:
        if not subscribed.wait(15):
            raise TimeoutError("Не удалось дождаться подтверждения подписки MQTT")
        if lost.is_set():
            raise ConnectionError(failure)
        print(f"Сеть {args.base}  ·  Сеанс {session}  ·  Выход — exit или quit")
        submit("help", min(12, args.timeout))
        while True:
            if lost.is_set():
                raise ConnectionError(failure)
            command = input(f"{args.base}> ").strip()
            if command.lower() in {"exit", "quit"}:
                break
            if command:
                submit(command, args.timeout)
    finally:
        client.disconnect()
        client.loop_stop()


def main():
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = arguments()
    if args.check_env:
        check_environment()
        return 0
    try:
        import paho.mqtt.client as mqtt
    except ImportError:
        mqtt = None
    if not hasattr(mqtt, "CallbackAPIVersion"):
        print('Установи зависимость: python -m pip install "paho-mqtt>=2,<3"', file=sys.stderr)
        return 2
    try:
        run(args, mqtt)
    except (KeyboardInterrupt, EOFError):
        print()
    except (OSError, RuntimeError, ValueError) as exc:
        print(visible(f"Ошибка MQTT. {exc}"), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
