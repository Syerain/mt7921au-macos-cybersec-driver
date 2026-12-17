#!/usr/bin/env python3
"""Fetch the pinned MT7921 (MT7961) firmware blobs into a writable directory.

The reference driver tree is read-only. This script downloads only the two
MediaTek blobs needed by MT7921AU into ``firmware/`` (or ``--dest``), verifies
their SHA-256 against the same pinned linux-firmware commit used by the
reference driver, and never fetches Bluetooth or MT7925 firmware.

Firmware blobs are licensed separately by MediaTek and are not part of this
repository. Run this on the target MacBook Air M1 or pre-stage the directory
and point ``MMCD_FW_DIR`` at it.

Usage:
    python scripts/fetch_firmware.py
    python scripts/fetch_firmware.py --dest ~/mmcd-firmware
    python scripts/fetch_firmware.py --verify-only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

LINUX_FIRMWARE_COMMIT = "e981caea6ed33c48d25b7dbf473327dbd01df163"
BASE_URL = (
    "https://gitlab.com/kernel-firmware/linux-firmware/-/raw/"
    f"{LINUX_FIRMWARE_COMMIT}/mediatek"
)

#: (relative name, SHA-256) pinned to the commit above. Keep in sync with
#: ref/mt76-usb-macos-main/mt7921u.py FIRMWARE_FILES for the mt7921 chip.
TARGET_FILES: tuple[tuple[str, str], ...] = (
    (
        "WIFI_MT7961_patch_mcu_1_2_hdr.bin",
        "a276c06c2b772adb50b86639d33c82824ff4c21d617feb78caea74c040b873f6",
    ),
    (
        "WIFI_RAM_CODE_MT7961_1.bin",
        "b94217a951518a9c14095765f367bc5dd7698f2dc033941d6f18fc2ebd6a2ab9",
    ),
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def default_dest() -> Path:
    env = os.environ.get("MMCD_FW_DIR")
    if env:
        return Path(env).expanduser()
    return _repo_root() / "firmware"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_dir(dest: Path, files=TARGET_FILES) -> list[dict]:
    """Return per-file status dictionaries without modifying anything."""
    out = []
    for name, expected in files:
        path = dest / name
        if not path.is_file():
            out.append({"name": name, "ok": False, "status": "missing", "path": str(path)})
            continue
        actual = sha256_file(path)
        out.append({
            "name": name,
            "ok": actual == expected,
            "status": "ok" if actual == expected else "checksum_mismatch",
            "path": str(path),
            "sha256": actual,
            "expected": expected,
        })
    return out


def _download(url: str, target: Path, timeout: float = 60.0) -> None:
    tmp = target.with_name(target.name + ".tmp")
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            data = response.read()
        tmp.write_bytes(data)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def fetch(dest: Path, *, force: bool = False, files=TARGET_FILES, timeout: float = 60.0) -> list[dict]:
    """Ensure files exist and match their pinned hashes. Returns final status."""
    dest.mkdir(parents=True, exist_ok=True)
    for name, expected in files:
        path = dest / name
        if path.is_file() and not force:
            actual = sha256_file(path)
            if actual == expected:
                continue
        url = f"{BASE_URL}/{name}"
        try:
            _download(url, path, timeout=timeout)
        except (urllib.error.URLError, OSError) as exc:
            result = verify_dir(dest, files)
            for item in result:
                if item["name"] == name:
                    item["status"] = f"download_failed: {exc}"
                    item["ok"] = False
            return result
    return verify_dir(dest, files)


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError, OSError):
        pass
    parser = argparse.ArgumentParser(
        description="获取并校验 MT7921 (MT7961) 固件到可写目录，不修改 ref/。"
    )
    parser.add_argument(
        "--dest",
        type=Path,
        default=None,
        help="固件目录（默认 MMCD_FW_DIR 或项目根 firmware/）",
    )
    parser.add_argument("--verify-only", action="store_true", help="只校验，不下载")
    parser.add_argument("--force", action="store_true", help="即使校验通过也重新下载")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)

    dest = (args.dest or default_dest()).expanduser()
    if args.verify_only:
        results = verify_dir(dest)
    else:
        results = fetch(dest, force=args.force)
    ok = all(item["ok"] for item in results)
    payload = {
        "tool": "mmcd-fetch-firmware",
        "dest": str(dest),
        "linux_firmware_commit": LINUX_FIRMWARE_COMMIT,
        "ok": ok,
        "files": results,
        "note": "仅获取 MT7921 (MT7961) 两份固件；不含蓝牙与 MT7925 固件。",
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for item in results:
            print(f"{item['status']:20s} {item['name']}")
        print(f"dest: {dest}")
        if ok:
            print("固件已就绪。可将 MMCD_FW_DIR 指向该目录，或保持默认 firmware/。")
        else:
            print("固件未就绪，请检查网络或 --dest 权限；ref/ 不需要可写。", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
