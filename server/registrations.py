"""Saves the download form of the website (name, email, profession) in a SQLite file. Python 3.9+, nothing to install.

    python3 registrations.py serve --db /var/lib/gitprotector/registrations.db     listens on 127.0.0.1:8090 only
    python3 registrations.py export --db ... > downloads.csv
    python3 registrations.py delete --db ... someone@example.com                   when a person asks for it

The web server passes /api/register on to it. See README.md in this folder.
"""
import argparse
import csv
import json
import re
import sqlite3
import sys
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FILES = {"GitProtector-Setup.exe", "gitprotector_amd64.deb", "GitProtector-linux-x86_64.tar.gz", "GitProtector-source.zip"}
LIMITS = {"name": 100, "email": 254, "profession": 100}
EMAIL = re.compile(r"[^\s@<>\"',;:]{1,64}@(?:[^\s@<>\"',;:.]{1,63}\.){1,8}[^\s@<>\"',;:.]{2,63}")
CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069]")
MAX_BODY = 4096
PER_HOUR = 20  # from one address


def connect(path):
    db = sqlite3.connect(path, timeout=10)
    db.execute("CREATE TABLE IF NOT EXISTS registrations (id INTEGER PRIMARY KEY, time TEXT NOT NULL, name TEXT NOT NULL, "
               "email TEXT NOT NULL, profession TEXT NOT NULL, file TEXT NOT NULL)")
    return db


def check(form) -> tuple:
    """(clean values, {field: problem})"""
    if not isinstance(form, dict):
        return {}, {"form": "Not a form."}
    values, wrong = {}, {}
    for field, limit in LIMITS.items():
        text = form.get(field)
        text = " ".join(CONTROL.sub(" ", text).split()) if isinstance(text, str) else ""
        values[field] = text
        if not text:
            wrong[field] = f"Enter your {field}."
        elif len(text) > limit:
            wrong[field] = f"Use at most {limit} characters."
    if "email" not in wrong and not EMAIL.fullmatch(values["email"]):
        wrong["email"] = "Enter an email address such as name@example.com."
    values["file"] = form.get("file")
    if values["file"] not in FILES:
        wrong["file"] = "Unknown download."
    return values, wrong


class Limiter:
    """At most ``limit`` requests per hour from one address. Addresses are kept in memory only, never saved."""

    def __init__(self, limit=PER_HOUR):
        self.limit, self.lock, self.seen = limit, threading.Lock(), defaultdict(deque)

    def allow(self, who, now=None):
        now = time.monotonic() if now is None else now
        with self.lock:
            if len(self.seen) > 10_000:
                self.seen = defaultdict(deque, {k: v for k, v in self.seen.items() if v and v[-1] > now - 3600})
            times = self.seen[who]
            while times and times[0] <= now - 3600:
                times.popleft()
            if len(times) >= self.limit:
                return False
            times.append(now)
            return True


def handler(db_path, limiter):
    class Handler(BaseHTTPRequestHandler):
        timeout = 10
        server_version, sys_version = "registrations", ""

        def answer(self, status, **body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if self.path != "/api/register":
                return self.answer(404, ok=False)
            # JSON only: a form on another website cannot send that here without this server's permission.
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                return self.answer(415, ok=False)
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self.answer(411, ok=False)
            if not 0 < length <= MAX_BODY:
                self.rfile.read(max(0, min(length, 65536)))  # otherwise the sender may never see the answer
                return self.answer(413, ok=False)
            if not limiter.allow(self.headers.get("X-Real-IP") or self.client_address[0]):
                return self.answer(429, ok=False)
            try:
                form = json.loads(self.rfile.read(length))
            except (ValueError, RecursionError):
                return self.answer(400, ok=False)
            values, wrong = check(form)
            if wrong:
                return self.answer(422, ok=False, errors=wrong)
            if not form.get("website"):  # people do not see this field; only spam robots fill it in
                db = connect(db_path)
                try:
                    with db:
                        db.execute("INSERT INTO registrations (time, name, email, profession, file) VALUES (?, ?, ?, ?, ?)",
                                   (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()), values["name"], values["email"],
                                    values["profession"], values["file"]))
                finally:
                    db.close()
            self.answer(200, ok=True)

        def log_message(self, *args):  # no personal data in the system log
            pass
    return Handler


def server(db_path, port=8090, limiter=None):
    connect(db_path).close()
    return ThreadingHTTPServer(("127.0.0.1", port), handler(db_path, limiter or Limiter()))


def cell(text):
    """A spreadsheet runs a cell that starts with one of these as a formula."""
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def export(db_path, out):
    db = connect(db_path)
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["time (UTC)", "name", "email", "profession", "file"])
    for row in db.execute("SELECT time, name, email, profession, file FROM registrations ORDER BY id"):
        writer.writerow([cell(v) for v in row])
    db.close()


def delete(db_path, email):
    db = connect(db_path)
    with db:
        count = db.execute("DELETE FROM registrations WHERE lower(email) = lower(?)", (email,)).rowcount
    db.close()
    return count


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("op", choices=["serve", "export", "delete"])
    p.add_argument("email", nargs="?")
    p.add_argument("--db", required=True)
    p.add_argument("--port", type=int, default=8090)
    args = p.parse_args()
    if args.op == "serve":
        server(args.db, args.port).serve_forever()
    elif args.op == "export":
        sys.stdout.reconfigure(encoding="utf-8")
        export(args.db, sys.stdout)
    elif not args.email:
        p.error("give the email address")
    else:
        print(f"{delete(args.db, args.email)} deleted")


if __name__ == "__main__":
    main()
