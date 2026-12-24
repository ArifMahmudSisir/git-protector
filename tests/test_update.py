"""Updates: only what the author signed, only newer, and only the exact file."""

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gitprotector import ed25519, update

ROOT = Path(__file__).resolve().parent.parent
SEED = bytes(range(32))
KEY = ed25519.public_key(SEED).hex()
FILE = b"installer" * 1000


def info(version="99.0.0", content=FILE):
    return {"version": version, "notes": "New things", "files": {
        update.WINDOWS: {"sha256": hashlib.sha256(content).hexdigest(), "size": len(content)}}}


class Signature(unittest.TestCase):
    def test_rfc_8032_examples(self):
        for seed, public, message, signature in (
            ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
             "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
             "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
             "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
             "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")):
            seed, public, message, signature = map(bytes.fromhex, (seed, public, message, signature))
            self.assertEqual(public, ed25519.public_key(seed))
            self.assertEqual(signature, ed25519.sign(seed, message))
            self.assertTrue(ed25519.verify(public, message, signature))
            self.assertFalse(ed25519.verify(public, message + b"x", signature))
            for i in (0, 31, 32, 63):
                bad = bytearray(signature)
                bad[i] ^= 1
                self.assertFalse(ed25519.verify(public, message, bytes(bad)))

    def test_forgeries(self):
        sig = ed25519.sign(SEED, b"m")
        larger = (int.from_bytes(sig[32:], "little") + ed25519.Q).to_bytes(32, "little")
        self.assertFalse(ed25519.verify(bytes.fromhex(KEY), b"m", sig[:32] + larger))
        weak = (1).to_bytes(32, "little")  # with this "key" one signature would fit every message
        self.assertFalse(ed25519.verify(weak, b"anything", weak + bytes(32)))
        self.assertFalse(ed25519.verify(b"", b"m", sig))


class Updates(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gp-update-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.served = {}
        for p in (mock.patch.dict(os.environ, {"GITPROTECTOR_HOME": str(self.tmp)}),
                  mock.patch.object(update, "PUBLIC_KEY", KEY),
                  mock.patch.object(update, "_open", lambda url: io.BytesIO(self.served[url.rsplit("/", 1)[-1]]))):
            p.start()
            self.addCleanup(p.stop)

    def offer(self, **kw):
        self.served["update.json"] = update.make(info(**kw), SEED)

    def test_newer_version_is_offered_and_downloaded(self):
        self.offer()
        self.served[update.WINDOWS] = FILE
        found = update.check()
        self.assertEqual(("99.0.0", "New things"), (found.version, found.notes))
        self.assertEqual(FILE, update.download(found, update.WINDOWS).read_bytes())

    def test_same_or_older_version_is_not_offered(self):
        for version in ("0.0.1", update.__version__):
            self.offer(version=version)
            self.assertIsNone(update.check())

    def test_other_key_changed_text_and_garbage_are_refused(self):
        good = json.loads(update.make(info(), SEED))
        changed = dict(good, payload=good["payload"].replace("99.0.0", "99.0.1"))
        for data in (update.make(info(), bytes(32)), json.dumps(changed).encode(), json.dumps(dict(good, signature="")).encode()):
            self.served["update.json"] = data
            with self.assertRaisesRegex(update.UpdateError, "NOT signed"):
                update.check()
        for data in (b"", b"[]", b"{}", b'{"payload": 1, "signature": "00"}', b"[" * 100_000):
            self.served["update.json"] = data
            with self.assertRaises(update.UpdateError):
                update.check()

    def test_signature_for_another_purpose_is_refused(self):
        payload = json.dumps(info())
        data = json.dumps({"payload": payload, "signature": ed25519.sign(SEED, payload.encode()).hex()}).encode()
        with self.assertRaisesRegex(update.UpdateError, "NOT signed"):
            update.read(data)

    def test_odd_version_numbers_are_refused(self):
        for version in ("1.0", "../../x", "99.0.0/../..", "9.9.9\n", None):
            self.offer(version=version)
            with self.assertRaises(update.UpdateError):
                update.check()

    def test_swapped_file_is_refused_and_deleted(self):
        self.offer()
        found = update.check()
        for content in (b"X" + FILE[1:], FILE + b"more", FILE[:-1]):
            self.served[update.WINDOWS] = content
            with self.assertRaisesRegex(update.UpdateError, "not the one"):
                update.download(found, update.WINDOWS)
            self.assertEqual([], list((self.tmp / "updates").iterdir()))
        with self.assertRaises(update.UpdateError):
            update.download(found, "other.exe")

    def test_no_release_yet_and_no_key(self):
        def missing(url):
            raise update.urllib.request.HTTPError(url, 404, "no", {}, None)
        with mock.patch.object(update, "_open", missing):
            self.assertIsNone(update.check())
        with mock.patch.object(update, "PUBLIC_KEY", ""), self.assertRaises(update.UpdateError):
            update.check()

    def test_running_from_source_never_installs(self):
        self.assertEqual("", update.kind())


class ReleaseTool(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / "packaging"))
        self.addCleanup(sys.path.remove, str(ROOT / "packaging"))
        import release
        self.release = release

    def test_key_needs_its_passphrase(self):
        stored = self.release.lock(SEED, "correct horse battery")
        self.assertNotIn(SEED.hex(), json.dumps(stored))
        self.assertEqual(SEED, self.release.unlock(stored, "correct horse battery"))
        with self.assertRaises(SystemExit):
            self.release.unlock(stored, "wrong")

    def test_signed_release_is_accepted_by_the_app(self):
        with tempfile.TemporaryDirectory(prefix="gp-update-") as tmp:
            (Path(tmp) / update.WINDOWS).write_bytes(FILE)
            self.release.sign(Path(tmp), "99.0.0", "notes", SEED)
            found = update.read((Path(tmp) / "update.json").read_bytes(), KEY)
            self.assertEqual(hashlib.sha256(FILE).hexdigest(), found.files[update.WINDOWS]["sha256"])


if __name__ == "__main__":
    unittest.main()
