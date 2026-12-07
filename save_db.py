"""Optional: save findings to a SQLite database with SQLAlchemy, the CMP328 way."""

from sqlalchemy import create_engine, Column, Integer, String, select
from sqlalchemy.orm import DeclarativeBase, Session

from report import format_time


class Base(DeclarativeBase):
    pass


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    log_file = Column(String(200), nullable=False)
    rule = Column(String(50), nullable=False)
    ip = Column(String(45), nullable=False)
    count = Column(Integer, nullable=False)
    first_seen = Column(String(19))
    detail = Column(String(500))


def save_findings(db_path, log_name, findings):
    """Add each finding as a row in the findings table and return how many were saved."""
    engine = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        for finding in findings:
            row = Finding(
                log_file=log_name,
                rule=finding["rule"],
                ip=finding["ip"],
                count=finding["count"],
                first_seen=format_time(finding["first_seen"]),
                detail=finding["detail"],
            )
            session.add(row)
        session.commit()
    # Close the connection so Windows lets go of the file
    engine.dispose()
    return len(findings)


def findings_for_ip(db_path, ip):
    """Read back every saved finding for one IP, oldest first."""
    engine = create_engine(f"sqlite:///{db_path}")
    results = []
    with Session(engine) as session:
        stmt = select(Finding).where(Finding.ip == ip).order_by(Finding.id)
        for row in session.scalars(stmt):
            results.append({"rule": row.rule, "count": row.count, "log_file": row.log_file})
    engine.dispose()
    return results


def all_findings(db_path):
    """Read back every saved finding, newest first, for the dashboard's History page."""
    engine = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(engine)
    results = []
    with Session(engine) as session:
        stmt = select(Finding).order_by(Finding.id.desc())
        for row in session.scalars(stmt):
            results.append({
                "log_file": row.log_file,
                "rule": row.rule,
                "ip": row.ip,
                "count": row.count,
                "first_seen": row.first_seen,
                "detail": row.detail,
            })
    engine.dispose()
    return results
