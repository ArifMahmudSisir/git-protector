"""The website's download form: what is saved, and what is refused."""

import http.client
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "server"))
import registrations  # noqa: E402

GOOD = {"name": "Ada", "email": "ada@example.com", "profession": "Student", "file": "GitProtector-Setup.exe"}


class Form(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="gp-form-")
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "r.db")
        self.server = registrations.server(self.db, 0, registrations.Limiter(8))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def post(self, body, path="/api/register", kind="application/json", ip="1.1.1.1"):
        c = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        c.request("POST", path, body if isinstance(body, bytes) else json.dumps(body), {"Content-Type": kind, "X-Real-IP": ip})
        r = c.getresponse()
        data = json.loads(r.read())
        c.close()
        return r.status, data

    def rows(self):
        out = io.StringIO()
        registrations.export(self.db, out)
        return out.getvalue().splitlines()[1:]

    def test_saved_exported_and_deleted(self):
        self.assertEqual((200, {"ok": True}), self.post({**GOOD, "name": "  Ada \n Løvelace'); DROP TABLE registrations;-- "}))
        self.assertIn("Ada Løvelace'); DROP TABLE registrations;--,ada@example.com,Student,GitProtector-Setup.exe", self.rows()[0])
        self.assertEqual(1, registrations.delete(self.db, "ADA@example.com"))
        self.assertEqual([], self.rows())

    def test_wrong_answers_are_refused(self):
        for change in ({"name": " "}, {"email": "ada"}, {"email": "a@b"}, {"email": "a@b.com, c@d.com"}, {"profession": 5},
                       {"name": "x" * 101}, {"file": "../../etc/passwd"}):
            status, data = self.post({**GOOD, **change}, ip=str(change))
            self.assertEqual((422, list(change)), (status, list(data["errors"])))
        self.assertEqual([], self.rows())

    def test_broken_requests_are_refused(self):
        self.assertEqual(400, self.post(b"{")[0])
        self.assertEqual(422, self.post(b"[]")[0])
        self.assertEqual(413, self.post(b"x" * 5000)[0])
        self.assertEqual(415, self.post(GOOD, kind="text/plain")[0])
        self.assertEqual(404, self.post(GOOD, path="/other")[0])

    def test_robots_and_floods(self):
        self.assertEqual(200, self.post({**GOOD, "website": "spam"})[0])
        self.assertEqual([], self.rows())
        self.assertEqual([200] * 7 + [429], [self.post(GOOD)[0] for _ in range(8)])
        self.assertEqual(200, self.post(GOOD, ip="2.2.2.2")[0])

    def test_spreadsheet_formulas_are_defused(self):
        self.post({**GOOD, "name": "=HYPERLINK(1)"})
        self.assertIn("'=HYPERLINK(1)", self.rows()[0])


if __name__ == "__main__":
    unittest.main()
