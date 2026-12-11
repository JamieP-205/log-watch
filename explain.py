"""Turn an incident into plain English: what happened, is it a problem, and what to do.

Nothing here is saved. The text is worked out each time a page shows an
incident, so changing a sentence here changes every incident, old and new.
"""

from incidents import FAMILY, TIER_NAMES
from sites import site_name


def list_text(items, limit=4):
    """Join a few items into readable text: a, b and c (and 3 more)."""
    items = list(items)
    if len(items) == 0:
        return ""
    shown = items[:limit]
    text = ", ".join(shown[:-1]) + " and " + shown[-1] if len(shown) > 1 else shown[0]
    if len(items) > limit:
        text = text + f" (and {len(items) - limit} more)"
    return text


def status_text(statuses):
    """Describe the answers the site gave, most common first, such as 404 x 41, 403 x 2."""
    ordered = sorted(statuses.items(), key=lambda item: -item[1])
    return ", ".join(f"{code} x {count}" for code, count in ordered)


def all_turned_away(statuses):
    """True if every answer was a redirect or a 4xx, so nothing was handed over."""
    for code in statuses:
        if not (300 <= int(code) < 500):
            return False
    return True


def check_link(incident, path):
    """Return the full address of a path on the incident's site, for 'open it yourself' advice."""
    host = incident.get("host") or site_name(incident["site"])
    if "." not in host:
        return path
    return f"https://{host}{path}"


def families(incident):
    """Return the incident's category families, such as ["Probe", "Scanner"], most serious first."""
    order = sorted(incident["signals"].items(), key=lambda item: -["noise", "look", "act"].index(item[1]))
    names = []
    for category, tier in order:
        name = FAMILY.get(category, category)
        if name not in names:
            names.append(name)
    return names


def sender(incident):
    """Name who sent the requests: their IP, or a visitor whose IP a proxy hid."""
    if incident.get("via"):
        return f"A visitor coming through {incident['via']} (real IP hidden by the proxy)"
    return incident["ip"]


def headline(incident):
    """Return a short title for the incident."""
    signals = incident["signals"]
    site = site_name(incident["site"])
    ip = incident["ip"] if not incident.get("via") else f"a visitor via {incident['via']}"
    if "unwatched" in signals:
        return f"log-watch is not watching {site}"
    if "down" in signals:
        return f"{site} may be down"
    if "quiet" in signals:
        return f"No traffic reaching {site}"
    if "errors" in signals:
        return f"Spike of server errors on {site}"
    if "spike" in signals:
        return f"Traffic spike on {site}"
    if "new-country" in signals:
        return f"First visits from new countries on {site}"
    if "exposed" in signals:
        return f"A probe got a real answer: {incident['exposed'][0]}"
    if "brute-force" in signals:
        return f"Password guessing on {site}"
    if "injection" in signals and signals["injection"] == "act":
        return f"Attack-looking request made {site} fail"
    if "scanner" in signals:
        return f"Scanning tool aimed at {site}"
    if "injection" in signals:
        return f"Injection attempt on {site}"
    if "404-burst" in signals:
        return f"Burst of missing pages from {ip}"
    if "unusual-method" in signals:
        return f"Unusual {list_text(incident['methods'], 2)} requests to {site}"
    return f"Routine bot probe on {site}"


def describe(incident):
    """Return {"title", "what", "problem", "todo", "tier_name", "families"} for one incident."""
    signals = incident["signals"]
    site = site_name(incident["site"])
    ip = sender(incident)
    answers = status_text(incident["statuses"])
    paths = list_text(incident["paths"])
    notes = list_text(incident["notes"], 3)

    if "unwatched" in signals:
        minutes = incident.get("unwatched_minutes", 0)
        what = f"log-watch has not been able to connect to {site} for {minutes} minutes."
        problem = "Yes. Nothing sent to this site is being checked until it reconnects."
        todo = "Open Sites to see the reason. If it says you are not logged in, run npx wrangler login for that account."
    elif "down" in signals or "errors" in signals:
        errors = sum(count for code, count in incident["statuses"].items() if int(code) >= 500)
        what = f"{errors} requests to {site} got server errors ({answers})."
        if paths != "":
            what = what + f" Paths: {paths}."
        problem = "Yes. Visitors are getting error pages instead of the site."
        todo = (f"Open the site and check it loads. Then look at the Worker's logs in the Cloudflare dashboard "
                f"(Workers and Pages, {incident['site']}, Logs). If you deployed recently, roll back.")
    elif "quiet" in signals:
        minutes = incident.get("quiet_minutes", 0)
        what = f"{site} normally gets requests all day, but none have arrived for {minutes} minutes."
        problem = "Maybe. Either the site has stopped, or whatever normally calls it has."
        todo = "Open the site and check it answers. If it does, nothing is wrong with the Worker itself."
    elif "spike" in signals:
        what = f"{site} got {incident['count']} requests in a short burst, several times its usual rate."
        problem = "Usually not. Shares on social media, crawlers and bots all cause bursts."
        todo = ("Check Top sources on the Overview. If one IP sent most of it and it is not a known crawler, "
                "a Cloudflare rate-limiting rule will stop it.")
    elif "new-country" in signals:
        what = f"Requests from {list_text(incident['notes'], 8)} reached {site} for the first time since log-watch started watching it."
        problem = "Usually not. New readers and listeners show up this way."
        todo = "Nothing, unless the same visitors also appear in other incidents."
    elif "exposed" in signals:
        exposed = list_text(incident["exposed"])
        what = f"{ip} asked {site} for {paths}, and the site answered 200 OK for {exposed}."
        problem = ("Possibly. A 200 means the site sent something back for a path that is normally only "
                   "asked for by attackers. It is harmless if that page is just your normal page.")
        todo = (f"Open {check_link(incident, incident['exposed'][0])} yourself. If it shows a file, settings or an "
                f"admin page, take it out of the site and redeploy, then change any password or key it contained.")
    elif "brute-force" in signals:
        what = f"{ip} failed to log in {incident['flagged']} times in a few minutes on {site} ({paths})."
        problem = "Only if one of the attempts worked. Look for a 200 or 302 on the login page in the answers below."
        todo = ("Check the answers below. If a login worked, change that password now. Otherwise you can block "
                "the IP in Cloudflare (Security, WAF, Tools) if it keeps going.")
    elif "injection" in signals and signals["injection"] == "act":
        what = f"{ip} sent attack-looking requests ({notes}) and {site} answered with a server error ({answers})."
        problem = "Possibly. The input reached your code and broke it, so it may not be handled safely."
        todo = ("Find the request in Requests, try it against a local copy, and make sure the code checks that "
                "input before using it. The Worker's logs in Cloudflare will show the error.")
    elif "scanner" in signals:
        what = f"{ip} pointed a scanning tool at {site} ({notes}), {incident['count']} requests so far."
        if all_turned_away(incident["statuses"]):
            problem = "Probably not. Every request it made was turned away."
            todo = "Nothing needed. Blocking the IP in Cloudflare is optional."
        else:
            problem = "Possibly. Some of its requests got a real answer, so check what it reached."
            todo = "Look at the paths that got a 2xx answer in Requests (filter by this IP) and make sure none of them should be private."
    elif "injection" in signals:
        what = f"{ip} sent requests with attack patterns in them ({notes})."
        problem = f"Probably not. The site answered {answers}, so the input did not break anything."
        todo = "Nothing, unless one of the answers was a 200 on a page that uses that input; then check it is validated."
    elif "404-burst" in signals:
        what = f"{ip} asked {site} for {incident['count']} pages in a short time, mostly ones that do not exist ({paths})."
        problem = "Usually not. This is what automated scanning looks like, and the pages were not there."
        todo = "Nothing, unless it keeps going. Then block the IP in Cloudflare."
    elif "unusual-method" in signals:
        what = f"{ip} sent {list_text(incident['methods'])} requests to {site}, which it does not normally get."
        if all_turned_away(incident["statuses"]):
            problem = "No. The site refused them."
            todo = "Nothing."
        else:
            problem = "Maybe. The site accepted a method it does not normally use."
            todo = "Check that the site only accepts the methods it needs."
    else:
        what = f"{ip} asked {site} for {paths}. The site answered {answers}."
        problem = "No. Every public site gets these. The paths do not exist on your site."
        todo = "Nothing. It is listed so you can see it was turned away."

    if incident.get("via") and "IP" in todo:
        todo = todo + (f" The IP shown is Cloudflare's own, used by the {incident['via']} proxy, "
                       "so do not block it: that would block every visitor.")

    return {
        "title": headline(incident),
        "what": what,
        "problem": problem,
        "todo": todo,
        "tier_name": TIER_NAMES[incident["tier"]],
        "families": families(incident),
    }
