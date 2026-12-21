import re
import unittest
from build import ROOT, FEEDS, normalize


class Coverage(unittest.TestCase):
    def test_exact_coverage(self):
        for profile in ("crawlers", "all"):
            expected = normalize(
                net for agent in FEEDS if agent != "ChatGPT-User" or profile == "all"
                for net in (ROOT / "data" / (agent.lower() + ".txt")).read_text().splitlines()
            )
            for directory in [ROOT / profile, ROOT / profile / "combined"]:
                lines = (directory / "cloudflare.txt").read_text().splitlines()
                networks = []
                for line in lines:
                    self.assertLessEqual(len(line), 4096)
                    networks.extend(re.search(r"ip.src in \{([^}]+)\}", line)[1].split())
                self.assertEqual(networks, expected)
                for name in ["nginx.conf", "apache.conf", "Caddyfile", "haproxy.cfg"]:
                    text = (directory / name).read_text()
                    if name == "haproxy.cfg":
                        self.assertTrue(all(len(line.split()) < 64 for line in text.splitlines()))
                    self.assertEqual(re.findall(r"[0-9a-f:.]+/\d+", text), expected)
