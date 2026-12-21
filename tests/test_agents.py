import unittest
from unittest.mock import Mock
from cloudflare_waf import sync
from build import http_rules


class Agents(unittest.TestCase):
    def test_cloudflare_modes(self):
        for profile in ("crawlers", "all"):
            for mode in ("ua", "ip", "both"):
                api = Mock(return_value={"id": "entry"})
                sync(api, "zone", profile, "apply", mode)
                expr = api.call_args_list[1].args[2]["expression"]
                self.assertEqual("ip.src" in expr, mode != "ua")
                self.assertEqual("lower(http.user_agent)" in expr, mode != "ip")
                self.assertEqual("chatgpt-user" in expr,
                                 mode == "ua" or (mode == "both" and profile == "all"))
                if mode == "both":
                    self.assertIn(") or lower(", expr)

    def test_limit(self):
        with self.assertRaises(ValueError):
            http_rules(["GPTBot"] * 200)
