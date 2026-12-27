"""Проверка сгенерированных YAML и Jinja-шаблонов без запуска Home Assistant."""

import json
from pathlib import Path
import subprocess
import unittest

import jinja2
import yaml


def ieee(n):
    return f"0x{n:016d}"


def render(template, **context):
    return jinja2.Template(template, undefined=jinja2.StrictUndefined).render(**context).strip()


class RestoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test = Path(__file__).with_name("restore.cjs")
        output = subprocess.check_output(["node", str(test), "--yaml"], encoding="utf-8")
        cls.samples = json.loads(output)

    def test_requests(self):
        def bind(src, ep, dst, target_ep):
            return ("device/bind", {
                "from": ieee(src), "from_endpoint": ep, "to": ieee(dst),
                "to_endpoint": target_ep, "clusters": ["genOnOff"]
            })

        expected = {
            "paired": [bind(2, 1, 3, 4), bind(3, 4, 2, 1)],
            "grouped": [
                ("group/members/add", {"device": ieee(5), "endpoint": 3, "group": "17"}),
                ("device/bind", {
                    "from": ieee(4), "from_endpoint": 2, "to": 17, "clusters": ["genOnOff"]
                }),
            ]
        }
        for kind, samples in self.samples.items():
            for mode, source in samples.items():
                with self.subTest(kind=kind, mode=mode):
                    doc = yaml.safe_load(source)
                    if mode == "script":
                        steps = doc["sequence"]
                    else:
                        steps = [s for a in doc["actions"] if "then" in a for s in a["then"]]
                    self.assertEqual(len(steps), 3)
                    self.assertEqual(steps[1], {"delay": "00:00:02"})
                    transactions = set()
                    for step, (route, payload) in zip(steps[::2], expected[kind]):
                        self.assertEqual(step["action"], "mqtt.publish")
                        data = step["data"]
                        self.assertEqual(data["topic"], f"zigbee2mqtt.2/bridge/request/{route}")
                        self.assertIs(data["retain"], False)
                        self.assertEqual(data["qos"], 0)
                        body = json.loads(data["payload"])
                        tx = body.pop("transaction")
                        self.assertTrue(tx)
                        self.assertNotIn(tx, transactions)
                        transactions.add(tx)
                        self.assertEqual(body, payload)

    def test_interview(self):
        for kind, allowed in [("paired", [{2, 3}, {2, 3}]), ("grouped", [{5}, {4}])]:
            doc = yaml.safe_load(self.samples[kind]["automation"])
            trigger, = doc["triggers"]
            self.assertEqual(trigger["topic"], "zigbee2mqtt.2/bridge/event")
            self.assertEqual(trigger["trigger"], "mqtt")
            template = trigger["value_template"]
            variables, delay, *rules = doc["actions"]
            self.assertEqual(delay, {"delay": "00:00:10"})
            joined = variables["variables"]["joined"]
            filters = [rule["if"][0]["value_template"] for rule in rules]
            self.assertEqual(len(filters), len(allowed))
            self.assertNotEqual(render(template), trigger["payload"])
            for expr in filters:
                self.assertEqual(render(expr, joined=render(joined)), "True")
            for n in (2, 3, 4, 5, 9):
                for event, status in [("device_interview", "successful"),
                                      ("device_interview", "failed"),
                                      ("device_announce", "successful")]:
                    msg = {"type": event, "data": {"status": status, "ieee_address": ieee(n)}}
                    matches = render(template, value_json=msg) == trigger["payload"]
                    should_run = (event == "device_interview" and status == "successful"
                                  and any(n in ids for ids in allowed))
                    self.assertEqual(matches, should_run, (kind, msg))
                    if matches:
                        who = render(joined, trigger={"platform": "mqtt", "payload_json": msg})
                        for expr, ids in zip(filters, allowed):
                            self.assertEqual(render(expr, joined=who) == "True", n in ids)


if __name__ == "__main__":
    unittest.main()
