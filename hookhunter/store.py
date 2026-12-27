"""SQLite storage. Each visitor only sees a history of their own analyses."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from . import config


def _connect():
    path = Path(config.DATABASE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE IF NOT EXISTS analyses (id TEXT PRIMARY KEY, owner TEXT NOT NULL, created TEXT NOT NULL, "
               "kind TEXT, name TEXT, title TEXT, verdict TEXT, confidence REAL, data TEXT NOT NULL)")
    db.execute("CREATE INDEX IF NOT EXISTS by_owner ON analyses(owner, created)")
    return db


def save(result, owner):
    title = (result["email"] or {}).get("subject") or result["name"]
    with closing(_connect()) as db, db:
        db.execute("INSERT INTO analyses VALUES (?,?,?,?,?,?,?,?,?)",
                   (result["id"], owner, result["created"], result["kind"], result["name"], title,
                    result["verdict"], result["confidence"], json.dumps(result)))


def get(ident):
    with closing(_connect()) as db:
        row = db.execute("SELECT data, owner FROM analyses WHERE id=?", (ident,)).fetchone()
    return (json.loads(row["data"]), row["owner"]) if row else (None, None)


def history(owner, limit=100):
    with closing(_connect()) as db:
        return [dict(r) for r in db.execute("SELECT id, created, kind, name, title, verdict, confidence FROM analyses "
                                            "WHERE owner=? ORDER BY rowid DESC LIMIT ?", (owner, limit))]


def delete(ident, owner):
    with closing(_connect()) as db, db:
        return db.execute("DELETE FROM analyses WHERE id=? AND owner=?", (ident, owner)).rowcount
