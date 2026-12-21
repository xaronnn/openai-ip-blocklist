import unittest
from unittest.mock import Mock
from build import normalize
from cloudflare_waf import sync, REF


class Rules(unittest.TestCase):
    def test_invalid(self):
        for value in ["0.0.0.0/0", "::/0", "127.0.0.1", "8.8.8.1/24", "bad", "ff00::/8"]:
            with self.assertRaises(ValueError):
                normalize([value])

    def test_merge(self):
        self.assertEqual(normalize(["8.8.8.0/24", "8.8.8.8"]), ["8.8.8.0/24"])

    def test_lifecycle(self):
        state = {"id": "set", "rules": [{"id": "other"}]}
        api = Mock(return_value=state)
        sync(api, "z", "all", "plan")
        self.assertEqual(api.call_count, 1)
        api.reset_mock()
        sync(api, "z", "all", "apply")
        method, url, rule = api.call_args_list[1].args
        self.assertEqual(method, "POST")
        state["rules"].extend(dict(call.args[2], id=str(i)) for i, call in enumerate(api.call_args_list[2:]))
        state["rules"].append(dict(rule, id="managed"))
        api.reset_mock()
        self.assertEqual(sync(api, "z", "all", "apply"), "Unchanged")
        sync(api, "z", "crawlers", "apply")
        self.assertEqual(api.call_args_list[2].args[:2], ("PATCH", url + "/managed"))
        if len(state["rules"]) > 2:
            self.assertEqual(api.call_args.args[0], "DELETE")
        sync(api, "z", "all", "remove")
        api.assert_any_call("DELETE", url + "/managed")

    def test_empty_zone(self):
        api = Mock(return_value=None)
        sync(api, "z", "all", "apply")
        self.assertEqual(api.call_args.args[2]["rules"][0]["ref"], REF)

    def test_duplicate(self):
        api = Mock(return_value={"rules": [{"ref": REF}] * 2})
        with self.assertRaises(ValueError):
            sync(api, "z", "all", "remove")
