"""Manage zone-wide Cloudflare WAF rule."""
import argparse
import getpass
import json
import os
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from build import ROOT, build
from cf_settings import ask, choose, credentials, settings, zone_name

PHASE = "http_request_firewall_custom"
REF = "openai_ip_blocklist_v1"


def client(headers):
    def api(method, path, body=None):
        request = Request("https://api.cloudflare.com/client/v4" + path,
                          data=json.dumps(body).encode() if body else None,
                          headers={"Content-Type": "application/json", **headers}, method=method)
        try:
            with urlopen(request, timeout=30) as response:
                if response.status == 204:
                    return None
                payload = json.load(response)
        except HTTPError as exc:
            if exc.code == 404 and path.endswith("/entrypoint"):
                return None
            hints = {401: "Check the credential and authentication method.",
                     403: "Check the zone scope, Zone Read and Zone WAF Edit permissions.",
                     429: "Rate limited. Wait before retrying."}
            raise RuntimeError(f"Cloudflare HTTP {exc.code}. " +
                               hints.get(exc.code, "Check the zone and custom rule quota.")) from None
        if not payload["success"]:
            raise RuntimeError("Cloudflare rejected the request. Check the token scope and rule quota.")
        return payload["result"]
    return api


def sync(api, zone, profile, operation, match="ip"):
    base = f"/zones/{zone}/rulesets"
    current = api("GET", f"{base}/phases/{PHASE}/entrypoint")
    owned = {}
    for item in (current or {}).get("rules", []):
        ref = item.get("ref", "")
        if ref == REF or re.fullmatch(REF + r"_[1-9][0-9]*", ref):
            if ref in owned:
                raise ValueError("Duplicate managed rule reference")
            owned[ref] = item
    desired = {}
    if operation != "remove":
        build(check=True)
        directory = {"ip": profile, "both": profile + "/combined", "ua": "user-agents"}[match]
        lines = (ROOT / directory / "cloudflare.txt").read_text().splitlines()
        for index, expression in enumerate(lines):
            ref = REF if index == 0 else f"{REF}_{index + 1}"
            desired[ref] = dict(ref=ref, action="block", enabled=True,
                                description=f"OpenAI IP Blocklist ({directory}) {index+1}/{len(lines)}",
                                expression=expression)
    changed = [r for ref, r in desired.items()
               if any(owned.get(ref, {}).get(k) != v for k, v in r.items())]
    obsolete = owned.keys() - desired.keys()
    if not changed and not obsolete:
        return "Already absent" if operation == "remove" else "Unchanged"
    if operation == "plan":
        label = "update" if owned else "create"
        return (f"Would {label} policy ({len(desired)} rules, {len(obsolete)} to remove)\n"
                + "\n".join(lines))
    if not current:
        api("POST", base, dict(name="Zone custom rules", kind="zone", phase=PHASE,
                               rules=list(desired.values())))
    else:
        path = f"{base}/{current['id']}/rules"
        for rule in changed:
            old = owned.get(rule["ref"])
            if old:
                api("PATCH", path + "/" + old["id"], rule)
            else:
                api("POST", path, rule)
        for ref in sorted(obsolete):
            api("DELETE", path + "/" + owned[ref]["id"])
    if operation == "remove":
        return "Removed"
    return "Updated" if owned else "Created"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", nargs="?")
    parser.add_argument("--profile", choices=["crawlers", "all"], default="crawlers")
    parser.add_argument("--match", choices=["ip", "ua", "both"], default="ip",
                        help="IP only (default), all four User-Agent names, or IP OR profile agents")
    parser.add_argument("--email", help="Use Global API Key authentication with this account email")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--remove", action="store_true")
    mode.add_argument("--preview", action="store_true", help="Show changes without applying")
    args = parser.parse_args()
    cfg = settings()
    wizard = len(sys.argv) == 1 and sys.stdin.isatty()
    if wizard:
        print("Cloudflare WAF setup | Preview first. Secrets are never saved by this command.")
    domain = zone_name(args.domain or cfg["CF_DOMAIN"] or ask("Zone domain (example.com)"))
    if wizard:
        print(f"Zone: {domain} (all proxied hostnames)")
        selection = choose("What should be blocked?", [
            "Crawler IPs + three robot names (recommended for websites)",
            "All listed IPs + four names (may interrupt integrations)",
            "Four User-Agent names only",
            "Crawler IPs only",
            "All listed IPs only"])
        args.profile, args.match = [("crawlers", "both"), ("all", "both"),
                                    ("crawlers", "ua"), ("crawlers", "ip"), ("all", "ip")][selection - 1]
    api = client(credentials(cfg, args.email))
    zones = api("GET", "/zones?name=" + domain)
    if len(zones) != 1:
        raise ValueError("Expected one accessible zone. Check CF_DOMAIN and token scope.")
    zone = zones[0]
    if zone["name"] != domain or not re.fullmatch("[a-f0-9]{32}", zone["id"]):
        raise ValueError("Zone mismatch")
    operation = "remove" if args.remove else "apply" if args.apply else "plan"
    result = sync(api, zone["id"], args.profile, operation, args.match)
    print(domain, result)
    if wizard and result.startswith("Would"):
        answer = input(f"Apply this Block policy to all proxied hosts in {domain}? [y/N] ")
        if answer.strip().lower() in ("yes", "y"):
            print(domain, sync(api, zone["id"], args.profile, "apply", args.match))
        else:
            print("No changes made.")


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nCancelled.")
    except (RuntimeError, ValueError, KeyError, OSError, URLError) as error:
        sys.exit(f"Cloudflare setup failed: {error}")
