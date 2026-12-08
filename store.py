"""Save every request and incident to a local SQLite database with SQLAlchemy.

The database lives in output/ (gitignored), so real traffic never goes near
the repo. Old requests are deleted after the retention period in Settings.

Times are saved in UTC without a time zone, because SQLite has no time zone
type, and turned back into UTC datetimes when read.
"""

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import (Column, DateTime, Integer, String, Text, case, create_engine, delete, event,
                        func, or_, select)
from sqlalchemy.orm import DeclarativeBase, Session

from incidents import TIER_LEVEL


class Base(DeclarativeBase):
    pass


class Request(Base):
    __tablename__ = "requests"
    id = Column(Integer, primary_key=True)
    time = Column(DateTime, nullable=False, index=True)
    site = Column(String(60), nullable=False, index=True)
    ip = Column(String(45), nullable=False, index=True)
    method = Column(String(16))
    path = Column(Text)
    status = Column(Integer)
    agent = Column(Text)
    country = Column(String(4))
    asn = Column(Integer)
    as_org = Column(String(120))
    kind = Column(String(20), index=True)
    note = Column(String(200))
    incident_id = Column(Integer, index=True)


class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True)
    fingerprint = Column(String(200), index=True)
    site = Column(String(60), index=True)
    ip = Column(String(45))
    tier = Column(String(10), index=True)
    state = Column(String(14), index=True)
    first_seen = Column(DateTime)
    last_seen = Column(DateTime, index=True)
    data = Column(Text)     # everything else about the incident, as JSON


class Setting(Base):
    __tablename__ = "settings"
    key = Column(String(50), primary_key=True)
    value = Column(Text)


class ExpectedRule(Base):
    __tablename__ = "expected"
    id = Column(Integer, primary_key=True)
    kind = Column(String(10))       # ip, prefix, agent or path
    value = Column(String(300))
    label = Column(String(100))
    site = Column(String(60), default="")


engine = None


def open_db(path):
    """Open (or create) the database file. Every other function uses this one connection pool."""
    global engine
    if engine is not None:
        engine.dispose()
    engine = create_engine(f"sqlite:///{path}")

    @event.listens_for(engine, "connect")
    def fast_and_safe(connection, record):
        # WAL lets the dashboard read while the monitor writes
        cursor = connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()

    Base.metadata.create_all(engine)


def close_db():
    """Let go of the database file, so Windows can delete or move it."""
    global engine
    if engine is not None:
        engine.dispose()
        engine = None


def to_db_time(time):
    """Turn an aware datetime into naive UTC for SQLite."""
    if time.tzinfo is not None:
        time = time.astimezone(timezone.utc).replace(tzinfo=None)
    return time


def from_db_time(time):
    """Turn a naive UTC datetime from SQLite back into an aware one."""
    if time is None:
        return None
    return time.replace(tzinfo=timezone.utc)


# ---------- requests ----------

def add_request(entry, label, incident_id=None):
    """Save one request with its label."""
    with Session(engine) as session:
        session.add(Request(
            time=to_db_time(entry["time"]), site=entry.get("site", ""), ip=entry["ip"],
            method=entry["method"][:16], path=entry["path"][:4000], status=entry["status"],
            agent=entry.get("agent", "")[:1000], country=entry.get("country", ""),
            asn=entry.get("asn"), as_org=entry.get("as_org", "")[:120],
            kind=label["kind"], note=label["note"][:200], incident_id=incident_id,
        ))
        session.commit()


def request_dict(row):
    """Turn a Request row into a dictionary for the pages."""
    return {
        "id": row.id, "time": from_db_time(row.time), "site": row.site, "ip": row.ip, "method": row.method,
        "path": row.path, "status": row.status, "agent": row.agent or "", "country": row.country or "",
        "as_org": row.as_org or "", "kind": row.kind, "note": row.note or "", "incident_id": row.incident_id,
    }


def search_requests(text="", site="", kind="", status="", ip="", incident_id=None, page=1, per_page=100):
    """Return (rows, total) for the Requests page, newest first.

    status can be "2xx", "3xx", "4xx" or "5xx". text searches the path, the user agent and the IP.
    """
    query = select(Request)
    if text != "":
        like = f"%{text}%"
        query = query.where(or_(Request.path.like(like), Request.agent.like(like), Request.ip.like(like),
                                Request.note.like(like), Request.as_org.like(like)))
    if site != "":
        query = query.where(Request.site == site)
    if kind == "flagged":
        query = query.where(Request.kind.not_in(["normal", "expected"]))
    elif kind != "":
        query = query.where(Request.kind == kind)
    if len(status) == 3 and status[0].isdigit():
        low = int(status[0]) * 100
        query = query.where(Request.status >= low, Request.status < low + 100)
    if ip != "":
        query = query.where(Request.ip == ip)
    if incident_id is not None:
        query = query.where(Request.incident_id == incident_id)
    with Session(engine) as session:
        total = session.scalar(select(func.count()).select_from(query.subquery()))
        rows = session.scalars(query.order_by(Request.id.desc()).limit(per_page).offset((page - 1) * per_page))
        return [request_dict(row) for row in rows], total


def timeline(since, bucket_minutes=15):
    """Count requests per site per time bucket since a time, split into the four lines the chart draws.

    Returns {site: {bucket_number: {"expected": n, "normal": n, "flagged": n, "errors": n}}}
    where bucket_number is minutes since 1970 divided by bucket_minutes.
    """
    seconds = bucket_minutes * 60
    bucket = func.cast(func.strftime("%s", Request.time) / seconds, Integer)
    group = case(
        (Request.status >= 500, "errors"),
        (Request.kind == "expected", "expected"),
        (Request.kind == "normal", "normal"),
        else_="flagged",
    )
    query = (select(Request.site, bucket, group, func.count())
             .where(Request.time >= to_db_time(since)).group_by(Request.site, bucket, group))
    result = {}
    with Session(engine) as session:
        for site, number, name, count in session.execute(query):
            buckets = result.setdefault(site, {})
            counts = buckets.setdefault(number, {"expected": 0, "normal": 0, "flagged": 0, "errors": 0})
            counts[name] = count
    return result


def totals(since):
    """Return {site: {"requests", "flagged", "errors", "last"}} since a time."""
    flagged = func.sum(case((Request.kind.not_in(["normal", "expected"]), 1), else_=0))
    errors = func.sum(case((Request.status >= 500, 1), else_=0))
    query = (select(Request.site, func.count(), flagged, errors, func.max(Request.time))
             .where(Request.time >= to_db_time(since)).group_by(Request.site))
    result = {}
    with Session(engine) as session:
        for site, count, flagged_count, error_count, last in session.execute(query):
            result[site] = {"requests": count, "flagged": flagged_count or 0, "errors": error_count or 0,
                            "last": from_db_time(last)}
    return result


def top_sources(since, limit=8):
    """Return the IPs that sent the most flagged requests, then the most requests, not counting expected traffic."""
    flagged = func.sum(case((Request.kind.not_in(["normal", "expected"]), 1), else_=0))
    query = (select(Request.ip, func.count(), flagged, func.count(func.distinct(Request.site)),
                    func.max(Request.country), func.max(Request.as_org), func.max(Request.site))
             .where(Request.time >= to_db_time(since), Request.kind != "expected")
             .group_by(Request.ip).order_by(flagged.desc(), func.count().desc()).limit(limit))
    rows = []
    with Session(engine) as session:
        for ip, count, flagged_count, site_count, country, as_org, site in session.execute(query):
            rows.append({"ip": ip, "requests": count, "flagged": flagged_count or 0, "sites": site_count,
                         "country": country or "", "as_org": as_org or "", "site": site})
    return rows


def first_seen_ip(ip):
    """Return when an IP was first seen on any site, or None."""
    with Session(engine) as session:
        return from_db_time(session.scalar(select(func.min(Request.time)).where(Request.ip == ip)))


def site_history():
    """Return {site: (first request time, set of countries)} so the engine can carry on after a restart."""
    result = {}
    with Session(engine) as session:
        for site, first in session.execute(select(Request.site, func.min(Request.time)).group_by(Request.site)):
            result[site] = (from_db_time(first), set())
        query = select(Request.site, Request.country).where(Request.country != "").distinct()
        for site, country in session.execute(query):
            if site in result:
                result[site][1].add(country)
    return result


# ---------- incidents ----------

LIST_FIELDS = ["signals", "statuses", "paths", "exposed", "notes", "methods"]
DATA_FIELDS = LIST_FIELDS + ["scope", "host", "count", "flagged", "agent", "country", "as_org",
                             "notified", "snooze_tier", "returned", "quiet_minutes", "via"]


def save_incident(incident):
    """Insert or update an incident. A new one gets its id filled in."""
    data = {field: incident.get(field) for field in DATA_FIELDS}
    with Session(engine) as session:
        row = session.get(Incident, incident["id"]) if incident["id"] is not None else None
        if row is None:
            row = Incident()
            session.add(row)
        row.fingerprint = incident["fingerprint"]
        row.site = incident["site"]
        row.ip = incident["ip"]
        row.tier = incident["tier"]
        row.state = incident["state"]
        row.first_seen = to_db_time(incident["first_seen"])
        row.last_seen = to_db_time(incident["last_seen"])
        row.data = json.dumps(data)
        session.commit()
        incident["id"] = row.id
    return incident


def incident_dict(row):
    """Turn an Incident row back into the dictionary incidents.py works with."""
    incident = json.loads(row.data)
    incident.update({
        "id": row.id, "fingerprint": row.fingerprint, "site": row.site, "ip": row.ip, "tier": row.tier,
        "state": row.state, "first_seen": from_db_time(row.first_seen), "last_seen": from_db_time(row.last_seen),
    })
    return incident


def get_incident(incident_id):
    with Session(engine) as session:
        row = session.get(Incident, incident_id)
        return incident_dict(row) if row is not None else None


def list_incidents(tiers=(), states=(), site="", since=None, limit=200):
    """Return incidents, most serious first, then newest first."""
    level = case(*[(Incident.tier == tier, value) for tier, value in TIER_LEVEL.items()], else_=0)
    query = select(Incident)
    if tiers:
        query = query.where(Incident.tier.in_(tiers))
    if states:
        query = query.where(Incident.state.in_(states))
    if site != "":
        query = query.where(Incident.site == site)
    if since is not None:
        query = query.where(Incident.last_seen >= to_db_time(since))
    query = query.order_by(level.desc(), Incident.last_seen.desc()).limit(limit)
    with Session(engine) as session:
        return [incident_dict(row) for row in session.scalars(query)]


def count_incidents(since):
    """Return {(tier, state): count} for incidents active since a time."""
    query = (select(Incident.tier, Incident.state, func.count())
             .where(Incident.last_seen >= to_db_time(since)).group_by(Incident.tier, Incident.state))
    with Session(engine) as session:
        return {(tier, state): count for tier, state, count in session.execute(query)}


# ---------- settings and the expected list ----------

DEFAULT_SETTINGS = {
    "paused": False,
    "notifications": True,
    "quiet_start": "23:00",
    "quiet_end": "08:00",
    "retention_days": 30,
}


def get_settings():
    """Return every setting, filling in the defaults for any not saved yet."""
    settings = dict(DEFAULT_SETTINGS)
    with Session(engine) as session:
        for row in session.scalars(select(Setting)):
            settings[row.key] = json.loads(row.value)
    return settings


def set_setting(key, value):
    with Session(engine) as session:
        row = session.get(Setting, key)
        if row is None:
            row = Setting(key=key)
            session.add(row)
        row.value = json.dumps(value)
        session.commit()


def list_rules():
    with Session(engine) as session:
        return [{"id": row.id, "kind": row.kind, "value": row.value, "label": row.label, "site": row.site or ""}
                for row in session.scalars(select(ExpectedRule).order_by(ExpectedRule.id))]


def add_rule(kind, value, label, site=""):
    with Session(engine) as session:
        session.add(ExpectedRule(kind=kind, value=value, label=label, site=site))
        session.commit()


def delete_rule(rule_id):
    with Session(engine) as session:
        session.execute(delete(ExpectedRule).where(ExpectedRule.id == rule_id))
        session.commit()


# ---------- tidying up ----------

def prune(days, now=None):
    """Delete requests older than the retention period, and closed incidents too. Returns rows deleted."""
    now = now or datetime.now(timezone.utc)
    cutoff = to_db_time(now - timedelta(days=days))
    with Session(engine) as session:
        gone = session.execute(delete(Request).where(Request.time < cutoff)).rowcount
        gone = gone + session.execute(delete(Incident).where(Incident.last_seen < cutoff)).rowcount
        session.commit()
    return gone
