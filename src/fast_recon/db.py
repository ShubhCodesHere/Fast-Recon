import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class Store:

    def __init__(self, db_path):
        self.path = Path(db_path)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self._migrate()

    def _migrate(self):
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS subdomains ("
            "host TEXT PRIMARY KEY, "
            "domain TEXT NOT NULL, "
            "first_seen TEXT NOT NULL, "
            "last_seen TEXT NOT NULL, "
            "source TEXT)"
        )
        self.conn.commit()

    def known(self, domain=None):
        if domain:
            rows = self.conn.execute(
                "SELECT host FROM subdomains WHERE domain = ?", (domain,)
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT host FROM subdomains").fetchall()
        return {r["host"] for r in rows}

    def upsert(self, host, domain, source=None):
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT INTO subdomains (host, domain, first_seen, last_seen, source) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(host) DO UPDATE SET last_seen = ?, source = COALESCE(?, source)",
            (host, domain, now, now, source, now, source),
        )
        self.conn.commit()

    def touch(self, host):
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "UPDATE subdomains SET last_seen = ? WHERE host = ?", (now, host)
        )
        self.conn.commit()

    def stats(self):
        total = self.conn.execute(
            "SELECT COUNT(*) as c FROM subdomains"
        ).fetchone()["c"]
        by_domain = self.conn.execute(
            "SELECT domain, COUNT(*) as c FROM subdomains "
            "GROUP BY domain ORDER BY c DESC"
        ).fetchall()
        return {
            "total": total,
            "by_domain": {r["domain"]: r["c"] for r in by_domain},
        }

    def delete_subdomains(self, hosts):
        placeholders = ",".join("?" for _ in hosts)
        self.conn.execute(
            f"DELETE FROM subdomains WHERE host IN ({placeholders})", list(hosts)
        )
        self.conn.commit()

    def delete_domain(self, domain):
        self.conn.execute("DELETE FROM subdomains WHERE domain = ?", (domain,))
        self.conn.commit()

    def purge(self):
        self.conn.execute("DELETE FROM subdomains")
        self.conn.commit()

    def close(self):
        self.conn.close()
