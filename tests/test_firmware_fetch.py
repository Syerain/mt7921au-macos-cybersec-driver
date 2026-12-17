"""Tests for the pinned MT7921 firmware fetch/verify script."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "fetch_firmware.py"
REF_DRIVER = ROOT / "ref" / "mt76-usb-macos-main" / "mt7921u.py"


def load_script():
    spec = importlib.util.spec_from_file_location("mmcd_fetch_firmware", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ref_manifest():
    tree = ast.parse(REF_DRIVER.read_text(encoding="utf-8"))
    commit = None
    files = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            name = getattr(node.targets[0], "id", None)
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            name = getattr(node.target, "id", None)
            value = node.value
        else:
            continue
        if name == "LINUX_FIRMWARE_COMMIT":
            commit = ast.literal_eval(value)
        elif name == "FIRMWARE_FILES" and isinstance(value, ast.Dict):
            files = {}
            for key, item in zip(value.keys, value.values):
                key_name = getattr(key, "id", None)
                if key_name in ("CHIP_MT7921", "CHIP_MT7925"):
                    files["mt7921" if key_name == "CHIP_MT7921" else "mt7925"] = ast.literal_eval(item)
    return commit, files


class TestFirmwareManifest(unittest.TestCase):
    def setUp(self):
        self.mod = load_script()

    def test_manifest_matches_reference_driver(self):
        if not REF_DRIVER.is_file():
            self.skipTest("ref/ 不在当前工作区")
        commit, files = _ref_manifest()
        self.assertEqual(self.mod.LINUX_FIRMWARE_COMMIT, commit)
        ref_mt7921 = tuple(files["mt7921"])
        self.assertEqual(tuple(self.mod.TARGET_FILES), ref_mt7921)
        for name, _digest in self.mod.TARGET_FILES:
            self.assertNotIn("MT7925", name)
            self.assertNotIn("BT", name)
            self.assertNotIn("mt7925", name)

    def test_verify_dir_missing_and_valid(self):
        tmp = Path(tempfile.mkdtemp(prefix="mmcd-fw-"))
        files = [("fake.bin", hashlib.sha256(b"payload").hexdigest())]
        result = self.mod.verify_dir(tmp, files)
        self.assertEqual(result[0]["status"], "missing")
        self.assertFalse(result[0]["ok"])

        (tmp / "fake.bin").write_bytes(b"payload")
        result = self.mod.verify_dir(tmp, files)
        self.assertTrue(result[0]["ok"])
        self.assertEqual(result[0]["status"], "ok")

        (tmp / "fake.bin").write_bytes(b"tampered")
        result = self.mod.verify_dir(tmp, files)
        self.assertFalse(result[0]["ok"])
        self.assertEqual(result[0]["status"], "checksum_mismatch")

    def test_fetch_downloads_missing_and_skips_valid(self):
        tmp = Path(tempfile.mkdtemp(prefix="mmcd-fw-fetch-"))
        files = [("fake.bin", hashlib.sha256(b"payload").hexdigest())]
        calls = []

        def fake_download(url, target, timeout=60.0):
            calls.append(url)
            target.write_bytes(b"payload")

        with mock.patch.object(self.mod, "_download", side_effect=fake_download):
            result = self.mod.fetch(tmp, files=files)
        self.assertTrue(result[0]["ok"])
        self.assertEqual(len(calls), 1)
        self.assertIn(self.mod.LINUX_FIRMWARE_COMMIT, calls[0])

        with mock.patch.object(self.mod, "_download", side_effect=AssertionError("should skip")):
            result = self.mod.fetch(tmp, files=files)
        self.assertTrue(result[0]["ok"])

    def test_cli_verify_only_json(self):
        tmp = Path(tempfile.mkdtemp(prefix="mmcd-fw-cli-"))
        import io
        from contextlib import redirect_stdout

        out = io.StringIO()
        with redirect_stdout(out):
            rc = self.mod.main(["--verify-only", "--dest", str(tmp), "--json"])
        self.assertEqual(rc, 1)
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual({item["status"] for item in payload["files"]}, {"missing"})


if __name__ == "__main__":
    unittest.main()
