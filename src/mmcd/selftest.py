"""Offline self-test for installed-package smoke checks.

This is not a replacement for the unit test suite. It verifies the pure
protocol/radio paths and the embedded A0 checks with no hardware, no USB, and
no network, so a target operator can confirm an installation before running
live commands.
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone

from . import __version__
from .protocol import evidence, frames, ieee80211, radiotap, relay_core
from .radio import tx_frame
from .target import HostFacts, evaluate_target

TARGET_HOST = HostFacts(
    system="Darwin",
    machine="arm64",
    macos_version="14.5",
    python_version=(3, 15, 0),
    executable="/usr/bin/python3.15",
    device_model="MacBookAir10,1",
    euid=501,
)


def _core_checks():
    checks = []

    def check(name, fn):
        try:
            fn()
            checks.append({"test": name, "ok": True})
        except Exception as exc:  # noqa: BLE001 - report, never crash
            checks.append({"test": name, "ok": False, "error": f"{type(exc).__name__}: {exc}"})

    def radiotap_sample():
        sample = bytes.fromhex("00001c002a002000" "00851640" "01c3" + "00" * 14)
        assert radiotap.parse_radiotap(sample) == (-61, 153, 28)

    check("radiotap 固定样本 (-61 dBm, ch153, 28B)", radiotap_sample)

    def beacon_meta():
        bssid = bytes.fromhex("02005e100002")
        frame = frames.beacon("MMCD-SELFTEST", bssid, channel=36)
        meta = ieee80211.parse_mgmt_meta(frame)
        assert meta.get("ssid") == "MMCD-SELFTEST", meta
        assert meta.get("channel") == 36, meta
        kind = ieee80211.frame_kind(frame)
        assert kind and kind[0] == ieee80211.FTYPE_MGMT and kind[1] == 8

    check("beacon 构造与 SSID/DS 解析往返", beacon_meta)

    def deauth_roundtrip():
        bssid = bytes.fromhex("02005e100002")
        ra = bytes.fromhex("02005e100003")
        frame = frames.deauth(bssid, ra, reason=7)
        assert relay_core.classify_link_local(frame) == "deauth"
        ta, got_ra, _a3 = ieee80211.addr_roles(frame)
        assert got_ra == "02:00:5e:10:00:03"
        assert ta == "02:00:5e:10:00:02"

    check("deauth 构造、地址角色与链路本地分类", deauth_roundtrip)

    def amsdu_evidence():
        da = bytes.fromhex("0a5aedc5a920")
        sa = bytes.fromhex("08688d918ec4")
        udp = struct.pack(">HHHH", 137, 5353, 8, 0)
        ip = struct.pack(
            ">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 128, 17, 0,
            b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02",
        ) + udp
        msdu = b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + ip
        sub = da + sa + struct.pack(">H", len(msdu)) + msdu
        sub += b"\x00" * ((4 - len(sub) % 4) % 4)
        header = struct.pack("<HH", 0x0088 | 0x0200, 0) + da + sa + sa + struct.pack("<H", 0)
        frame = header + struct.pack("<H", 0x0080 | 6) + sub
        assert ieee80211.is_amsdu(frame)
        ev = evidence.frame_ip_evidence(frame)
        assert len(ev) == 1, ev
        assert ev[0]["ttl"] == 128 and ev[0]["nbns"] is True and ev[0]["uplink"] is False

    check("A-MSDU 拆分子帧与 Windows 证据", amsdu_evidence)

    def txd_contract():
        bssid = bytes.fromhex("02005e100002")
        ra = bytes.fromhex("02005e100003")
        mgmt = frames.deauth(bssid, ra, reason=7)
        assert tx_frame.fix_rate_required(mgmt, "5GHz") is True
        assert tx_frame.tx_endpoint(mgmt) == 0x09
        txd = tx_frame.build_txwi(mgmt, "5GHz")
        assert len(txd) == 64, len(txd)
        wire, endpoint = tx_frame.build_wire(mgmt, "5GHz", sn=1)
        assert endpoint == 0x09
        assert len(wire) >= 4 + 64 + len(mgmt)
        assert len(wire) % 4 == 0
        data = struct.pack("<HH", 0x0008 | 0x0100, 0) + bssid + ra + bssid + struct.pack("<H", 0)
        assert tx_frame.tx_endpoint(data) == 0x04

    check("TX 端点纪律、FIX_RATE 与 64B TXD/wire 布局", txd_contract)

    def target_policy():
        checks_result = evaluate_target(TARGET_HOST)
        bad = [c for c in checks_result if c["status"] != "pass"]
        assert not bad, bad

    check("目标策略判定（合成 MacBook Air M1 / macOS 14.5 / Python 3.15）", target_policy)

    return checks


def _a0_checks():
    try:
        from .platform.a0.selftest import run_self_test
    except Exception as exc:  # noqa: BLE001 - report missing subsystem cleanly
        return [{"test": "A0 self-test 模块", "ok": False, "error": f"{type(exc).__name__}: {exc}"}]
    try:
        result = run_self_test()
    except Exception as exc:  # noqa: BLE001
        return [{"test": "A0 self-test 执行", "ok": False, "error": f"{type(exc).__name__}: {exc}"}]
    return list(result.get("tests") or [])


def run_selftest(*, include_a0: bool = True) -> dict:
    """Run all offline package checks and return a structured report."""
    tests = _core_checks()
    if include_a0:
        tests.extend(_a0_checks())
    ok = all(item.get("ok") for item in tests)
    return {
        "tool": "mmcd-selftest",
        "version": __version__,
        "kind": "self-test",
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "hardware_verified": False,
        "ok": ok,
        "passed": sum(1 for item in tests if item.get("ok")),
        "total": len(tests),
        "tests": tests,
    }


__all__ = ["run_selftest"]
