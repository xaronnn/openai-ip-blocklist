"""Build deterministic access rules from the reviewed network inventory."""
import argparse
import ipaddress as ip
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "data/openai.json"


def normalize(values):
    nets = set()
    for raw in values:
        if not isinstance(raw, str) or "%" in raw:
            raise ValueError(raw)
        net = ip.ip_network(raw)
        if not net.is_global or net.is_multicast or net.prefixlen < {4: 16, 6: 32}[net.version]:
            raise ValueError(f"Unsafe network {raw}")
        nets.add(net)
    if not nets:
        raise ValueError("Missing network data")
    return [str(n) for v in (4, 6)
            for n in ip.collapse_addresses(x for x in nets if x.version == v)]


FEEDS = {"GPTBot": "https://openai.com/gptbot.json",
         "OAI-SearchBot": "https://openai.com/searchbot.json",
         "OAI-AdsBot": "https://openai.com/adsbot.json",
         "ChatGPT-User": "https://openai.com/chatgpt-user.json"}


def networks(data, agent):
    feed = data["feeds"][agent]
    if feed["url"] != FEEDS[agent]:
        raise ValueError("Unexpected feed URL")
    values = []
    for row in feed["prefixes"]:
        (field, cidr), = row.items()
        if field != f"ipv{ip.ip_network(cidr).version}Prefix":
            raise ValueError(field)
        values.append(cidr)
    return normalize(values)


def profiles(data):
    bots = [net for a in FEEDS if a != "ChatGPT-User" for net in networks(data, a)]
    return {"crawlers": normalize(bots), "all": normalize(bots + networks(data, "ChatGPT-User"))}


def exports(name, nets):
    addresses = " ".join(nets)
    groups = []
    for net in nets:
        if not groups or len(groups[-1]) + len(net) > 3500:
            groups.append(net)
        else:
            groups[-1] += " " + net
    expression = "\n".join(f"(ip.src in {{{group}}})" for group in groups)
    acl_groups = [" ".join(nets[i:i + 48]) for i in range(0, len(nets), 48)]
    table = f"openai_{name}"
    nft = [f"add table inet {table}", f"delete table inet {table}",
           f"table inet {table} {{", "  chain input {",
           "    type filter hook input priority -10; policy accept;"]
    for family in ("ip", "ip6"):
        group = [n for n in nets if (":" in n) == (family == "ip6")]
        if group:
            nft.append(f"    {family} saddr {{ {', '.join(group)} }} counter drop")
    return {
        "ips.txt": "\n".join(nets),
        "nginx.conf": "\n".join(f"deny {n};" for n in nets),
        "apache.conf": "<RequireAll>\n    Require all granted\n"
                       f"    Require not ip {addresses}\n</RequireAll>",
        "Caddyfile": f"@openai remote_ip {addresses}\nrespond @openai 403",
        "haproxy.cfg": "".join(f"acl openai_src src {g}\n" for g in acl_groups) + "http-request deny if openai_src",
        "cloudflare.txt": expression,
        "openai.nft": "\n".join(nft + ["  }", "}"]),
    }


def http_rules(tokens, base=None):
    base = base or {}
    pattern = "|".join(tokens)
    cloud = " or ".join(f'lower(http.user_agent) contains "{t.lower()}"' for t in tokens)
    lines = base.get("cloudflare.txt", "").splitlines()
    if lines:
        lines[0] = f"({lines[0]} or {cloud})"
    else:
        lines = [f"({cloud})"]
    if any(len(line) > 4096 for line in lines):
        raise ValueError("Combined Cloudflare expression too long")
    apache = base.get("apache.conf", "<RequireAll>\n    Require all granted\n</RequireAll>")
    return {
        "nginx.conf": (f'if ($http_user_agent ~* "({pattern})") {{ return 403; }}\n'
                       + base.get("nginx.conf", "")).strip(),
        "apache.conf": apache.replace("</RequireAll>",
            f'    Require expr "%{{HTTP_USER_AGENT}} !~ m#({pattern})#i"\n</RequireAll>'),
        "Caddyfile": (f"@openaiUA header_regexp User-Agent (?i)({pattern})\n"
                      "respond @openaiUA 403\n" + base.get("Caddyfile", "")).strip(),
        "haproxy.cfg": (f"acl openai_ua req.hdr(user-agent) -m sub -i {' '.join(tokens)}\n"
                        "http-request deny if openai_ua\n" + base.get("haproxy.cfg", "")).strip(),
        "cloudflare.txt": "\n".join(lines),
    }


def build(check=False):
    agents = list(FEEDS)
    data = json.loads(SOURCE.read_text())
    output = {ROOT / "user-agents" / "tokens.txt": ("\n".join(agents) + "\n").encode()}
    for agent in agents:
        output[ROOT / "data" / (agent.lower() + ".txt")] = ("\n".join(networks(data, agent)) + "\n").encode()
    for file, body in http_rules(agents).items():
        output[ROOT / "user-agents" / file] = (body + "\n").encode()
    for name, nets in profiles(data).items():
        base = exports(name, nets)
        for file, body in http_rules(agents if name == "all" else agents[:3], base).items():
            output[ROOT / name / "combined" / file] = (body + "\n").encode()
        for file, body in base.items():
            output[ROOT / name / file] = (body + "\n").encode()
    output[ROOT / "data/ips.txt"] = output[ROOT / "all/ips.txt"]
    for path, content in output.items():
        if check:
            if not path.exists() or path.read_bytes() != content:
                raise SystemExit(f"Out of date: {path.name}")
        else:
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(content)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    build(parser.parse_args().check)
