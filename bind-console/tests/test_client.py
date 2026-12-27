"""Offline Windows password/diagnostic tests. All secret values are synthetic."""
from contextlib import contextmanager, redirect_stdout, redirect_stderr
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import os
import subprocess
import sys
import types
import unittest

CLIENT = Path(__file__).resolve().parents[1] / "bind_console.py"
PROCESS = "ExampleProc-55-X"
USER = "  Пароль-Пример-8537 !%+   "
MACHINE = "ExampleMachine-44-Y"


@contextmanager
def pc(proc=None, user=None, kind=1):
    """Make HKLM usable to catch an unintended machine-level fallback."""
    reg = types.ModuleType("winreg")
    reg.HKEY_CURRENT_USER = 1
    reg.HKEY_LOCAL_MACHINE = 2
    reg.REG_SZ, reg.REG_EXPAND_SZ, reg.KEY_READ = 1, 2, 0x20019
    reg.opened = []

    @contextmanager
    def open_key(hive, path, *args, **kwargs):
        reg.opened.append((hive, path))
        if hive == reg.HKEY_CURRENT_USER:
            assert path.lower() == "environment", path
        else:
            assert hive == reg.HKEY_LOCAL_MACHINE, hive
        yield hive

    def query(hive, key):
        assert key == "MQTT_PASSWORD", key
        if hive == reg.HKEY_LOCAL_MACHINE:
            return MACHINE, reg.REG_SZ
        if isinstance(user, OSError):
            raise user
        if user is None:
            raise FileNotFoundError("missing")
        return user, kind

    reg.OpenKey = open_key
    reg.QueryValueEx = query
    reg.ExpandEnvironmentStrings = lambda s: s
    with patch.dict(os.environ), patch.dict(sys.modules, {"winreg": reg}), patch.object(sys, "platform", "win32"):
        os.environ.pop("MQTT_PASSWORD", None)
        if proc is not None:
            os.environ["MQTT_PASSWORD"] = proc
        spec = spec_from_file_location("bind_client_test", CLIENT)
        client = module_from_spec(spec)
        spec.loader.exec_module(client)
        yield client, reg


class Lookup(unittest.TestCase):
    def test_priority(self):
        with pc(PROCESS, USER) as (cli, reg):
            password, source = cli.find_password()
            self.assertEqual(password, PROCESS)
            self.assertTrue(source)
            self.assertEqual(reg.opened, [])

    def test_fallback_unmodified(self):
        for val in (None, ""):
            with self.subTest(proc=val), pc(val, USER) as (cli, reg):
                password, source = cli.find_password()
                self.assertEqual(password, USER)
                self.assertTrue(source)
                self.assertEqual([x[0] for x in reg.opened], [reg.HKEY_CURRENT_USER])

    def test_no_machine_fallback(self):
        for user in (None, "", PermissionError("locked")):
            with self.subTest(user=user), pc(user=user) as (cli, reg):
                self.assertIsNone(cli.find_password()[0])
                self.assertNotIn(reg.HKEY_LOCAL_MACHINE, [x[0] for x in reg.opened])

    def test_windows_diagnostic_does_not_expose_values(self):
        for proc, user in [(PROCESS, USER), (None, USER), (None, None)]:
            out = StringIO()
            with pc(proc, user) as (cli, _), patch.object(sys, "argv", [str(CLIENT), "--check-env"]), \
                 redirect_stdout(out), redirect_stderr(out):
                try:
                    code = cli.main()
                except SystemExit as exc:
                    code = exc.code
            if proc or user:
                self.assertIn(code, (0, None))
            self.assertTrue(out.getvalue().strip())
            for value in (PROCESS, USER.strip(), MACHINE):
                self.assertNotIn(value, out.getvalue())

    def test_real_cli_no_host_no_paho(self):
        p = subprocess.run([sys.executable, "-S", str(CLIENT), "--check-env"],
                           capture_output=True, timeout=5, stdin=subprocess.DEVNULL,
                           env={**os.environ, "MQTT_PASSWORD": PROCESS})
        self.assertEqual(p.returncode, 0)
        self.assertTrue(p.stdout.strip())
        self.assertNotIn(PROCESS.encode(), p.stdout + p.stderr)


class ClientOptions(unittest.TestCase):
    def test_host_port(self):
        with pc() as (cli, _), patch.object(sys, "argv", ["cli", "--host", "mqtt.example:1884"]):
            args = cli.arguments()
            self.assertEqual((args.host, args.port), ("mqtt.example", 1884))

    def test_env_only_when_no_host_passed(self):
        with pc() as (cli, _), patch.dict(os.environ, {"MQTT_HOST":"mqtt.example:1884", "MQTT_USER":"demo"}):
            with patch.object(sys, "argv", ["cli", "--beep"]):
                opts = cli.arguments()
                self.assertEqual((opts.host, opts.user, opts.port, opts.beep), ("mqtt.example", "demo", 1884, True))
            with patch.object(sys, "argv", ["cli", "--host", "other.example"]):
                self.assertIsNone(cli.arguments().user)

    def test_beep(self):
        sound = types.SimpleNamespace(Beep=unittest.mock.Mock())
        ok = "Пульт\nТаблица устройства сверена с кешем Z2M.\n  1) "
        with pc() as (cli, _), patch.dict(sys.modules, {"winsound":sound}), patch.object(cli.time, "sleep"):
            for command, reply, expected in [
                    ("check", ok, [(900,130)]), ("check all", ok+"! EP1", [(900,130)]*2),
                    ("check", "Ошибка", [(350,460)]), ("check", "", [(350,460)]),
                    ("rm 1", ok, []), ("confirm 123", ok, [])]:
                sound.Beep.reset_mock()
                cli.notify_check(True, command, reply)
                cli.notify_check(False, command, reply)
                self.assertEqual([x.args for x in sound.Beep.call_args_list], expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
