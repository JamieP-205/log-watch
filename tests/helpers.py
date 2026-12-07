"""Build made-up requests for the tests. Every IP is from the documentation ranges."""

from datetime import datetime, timedelta, timezone

START = datetime(2026, 12, 7, 9, 0, 0, tzinfo=timezone.utc)

WEBSITE = {"worker": "example-site", "name": "site.example.test", "kind": "website"}
APP = {"worker": "example-app", "name": "Example app", "kind": "app"}
STREAM = {"worker": "example-stream", "name": "Example stream", "kind": "stream",
          "expected": {"paths": ["/stream"], "label": "Radio listener"}}


def make_entry(ip="198.51.100.1", seconds=0, method="GET", path="/", status=200, agent="Mozilla/5.0",
               site="example-site", country="GB", bot_category=""):
    """One request in the shape cloudflare.event_to_entry gives back."""
    return {"ip": ip, "time": START + timedelta(seconds=seconds), "method": method, "path": path,
            "status": status, "agent": agent, "site": site, "host": "site.example.test",
            "country": country, "asn": 64500, "as_org": "Example Broadband", "bot_category": bot_category}
