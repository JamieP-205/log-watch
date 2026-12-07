"""The sites log-watch watches, and what normal traffic looks like on each.

"worker" is the Cloudflare Worker name, "name" is what the dashboard shows.
"account" picks the Cloudflare login: "main" is wrangler's normal login,
anything else is looked up in accounts.json (gitignored, see the README).

"kind" changes a few checks:
    website  a normal site. Scanner tools and odd methods are worth a look.
    app      a backend with real logic. Scanner tools hitting it mean act now.
    stream   the radio stream. Players connect all day.
    api      a small API that pages poll all day.

"expected" describes traffic that is normal for that site, so it is labelled
Expected and never raises anything: a GET or HEAD that worked (status below 400)
on a path starting with one of "paths".

"quiet_minutes" (optional) says a site always gets traffic, so no requests at all
for that many minutes is treated as the site being down.
"""

SITES = [
    {"worker": "jamie-parr", "name": "jamieparr.dev", "account": "main", "kind": "website"},
    {"worker": "ringpull-site", "name": "ringpull.app", "account": "coast", "kind": "website"},
    {"worker": "ringpull-deposit", "name": "Ringpull Shopify app", "account": "main", "kind": "app"},
    {"worker": "coast-stream", "name": "Coast radio stream", "account": "coast", "kind": "stream",
     "expected": {"paths": ["/stream", "/live", "/"], "label": "Radio listener"}},
    {"worker": "coast-history", "name": "Coast song history", "account": "coast", "kind": "api",
     "expected": {"paths": ["/"], "label": "Song history request"}},
    {"worker": "coast-metadata", "name": "Coast now playing", "account": "coast", "kind": "api",
     "expected": {"paths": ["/"], "label": "Now-playing poller"}},
]

def find_site(worker):
    """Return the settings for one Worker, or a plain website entry if it is not in SITES."""
    for site in SITES:
        if site["worker"] == worker:
            return site
    return {"worker": worker, "name": worker, "account": "main", "kind": "website"}


def site_name(worker):
    """Return the friendly name for a Worker."""
    return find_site(worker)["name"]
