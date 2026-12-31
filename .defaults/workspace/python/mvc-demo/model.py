"""MODEL - the data layer for the MVC sample (Python).

Uses SQLAlchemy Core (a lightweight query builder / data-mapper, not the full ORM) over the kit's
MariaDB. Core keeps the SQL visible while still giving you parameter binding, table metadata and a
connection pool - a good teaching middle ground between raw cursors and a heavy ORM.

Install the libraries first:  python stack.py deps python
"""
import json
import os

from sqlalchemy import (Column, Integer, MetaData, String, Table, create_engine,
                        delete, insert, select)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _json(rel):
    try:
        with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _engine():
    # Build a MariaDB URL from the kit's generated password + configured port (same source as PHP).
    pw = _json("data/secrets.json").get("mysqlRootPassword", "")
    port = int(_json("config/settings.json").get("mysqlPort", 3306))
    url = "mysql+pymysql://root:%s@127.0.0.1:%d/app_demo?charset=utf8mb4" % (pw, port)
    # create the database first via a server-level connection, so the demo is self-seeding
    root = create_engine("mysql+pymysql://root:%s@127.0.0.1:%d/?charset=utf8mb4" % (pw, port))
    with root.begin() as c:
        c.exec_driver_sql("CREATE DATABASE IF NOT EXISTS app_demo")
    return create_engine(url, pool_pre_ping=True)


engine = _engine()
meta = MetaData()
users = Table(
    # own table (app_users), separate from the OWASP web-demo's 2-column `users` table
    "app_users", meta,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("name", String(64), nullable=False),
    Column("email", String(120), nullable=False, server_default=""),
)
meta.create_all(engine)   # CREATE TABLE IF NOT EXISTS, from the table definition above


# --- repository functions: the only place that touches the database ---
def all_users():
    with engine.connect() as c:
        return [dict(r._mapping) for r in c.execute(select(users).order_by(users.c.id))]


def add_user(name, email):
    with engine.begin() as c:                       # parameterised - no SQL injection
        c.execute(insert(users).values(name=name, email=email))


def delete_user(user_id):
    with engine.begin() as c:
        c.execute(delete(users).where(users.c.id == user_id))


def seed_if_empty():
    if not all_users():
        add_user("Alice Tan", "alice@example.sg")
        add_user("Bob Lim", "bob@example.sg")
