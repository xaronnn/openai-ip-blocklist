"""Download the four public OpenAI bot feeds before updating local files."""
import json
import subprocess
from datetime import datetime, timezone

from build import FEEDS, SOURCE, profiles, build


def refresh():
    data = {"feeds": {}}
    for agent, url in FEEDS.items():
        raw = subprocess.check_output(["curl", "-q", "-fsSL", "--proto", "=https",
                                       "--proto-redir", "=https", "--retry", "2",
                                       "--max-time", "45", url])
        feed = json.loads(raw)
        data["feeds"][agent] = {"url": url, "creationTime": feed["creationTime"],
                                "prefixes": feed["prefixes"]}
    data["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    profiles(data)
    SOURCE.write_bytes((json.dumps(data, indent=2) + "\n").encode())
    build()


if __name__ == "__main__":
    refresh()
