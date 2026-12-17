"""A0-1：tuntaposx kext 可用性（只读）。

结论构成：/dev/tap* 是否可打开、kext 是否存在及其架构、已加载 kext 匹配、SIP/启动策略信息；
若 TAP 可打开，再用 BPF preflight 取 DLT 证明它是 L2 载体。
"""

from __future__ import annotations

import glob
import os
import plistlib
import re

from . import host
from .bpf import _bpf_preflight, _strerr
from .constants import DLT_EN10MB


def _scan_kexts():
    dirs = [
        "/Library/Extensions",
        "/System/Library/Extensions",
        "/System/Library/DriverExtensions",
    ]
    hits = []
    for base in dirs:
        if not os.path.isdir(base):
            continue
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for name in names:
            low = name.lower()
            if not low.endswith(".kext"):
                continue
            if "tap" not in low and "tun" not in low:
                continue
            path = os.path.join(base, name)
            item = {"path": path, "bundle_id": None, "version": None, "archs": None, "binary": None}
            plist = os.path.join(path, "Contents", "Info.plist")
            if os.path.isfile(plist):
                try:
                    with open(plist, "rb") as fp:
                        data = plistlib.load(fp)
                    item["bundle_id"] = data.get("CFBundleIdentifier")
                    item["version"] = (
                        data.get("CFBundleShortVersionString") or data.get("CFBundleVersion")
                    )
                except (OSError, ValueError, plistlib.InvalidFileException):
                    item["plist_error"] = True
            exec_name = None
            if item["bundle_id"]:
                exec_name = str(item["bundle_id"]).split(".")[-1]
            for cand in (exec_name, name[: -len(".kext")]):
                if not cand:
                    continue
                binary = os.path.join(path, "Contents", "MacOS", cand)
                if os.path.isfile(binary):
                    item["binary"] = binary
                    break
            if item["binary"]:
                res = host._run(["lipo", "-archs", item["binary"]], timeout=8)
                if res.get("ok"):
                    item["archs"] = res["out"].strip()
                else:
                    res = host._run(["file", item["binary"]], timeout=8)
                    if res.get("ok"):
                        item["archs"] = res["out"].strip()
            hits.append(item)
    return hits


def _scan_tap_devices():
    devices = []
    for pattern in ("/dev/tap*", "/dev/tun*"):
        for path in sorted(glob.glob(pattern)):
            entry = {"path": path}
            try:
                st = os.stat(path)
                entry["mode"] = oct(st.st_mode & 0o777)
                entry["uid"] = st.st_uid
                entry["gid"] = st.st_gid
                entry["exists"] = True
            except OSError as exc:
                entry["exists"] = False
                entry["err"] = str(exc)
            if entry.get("exists"):
                try:
                    fd = os.open(path, os.O_RDWR)
                    os.close(fd)
                    entry["open_ok"] = True
                except OSError as exc:
                    entry["open_ok"] = False
                    entry["open_errno"] = exc.errno
                    entry["open_err"] = _strerr(exc.errno)
            devices.append(entry)
    return devices


def _loaded_kexts():
    res = host._run(["kmutil", "showloaded", "--list-only"], timeout=15)
    if not res.get("ok"):
        res = host._run(["kextstat"], timeout=15)
    text = res.get("out") or ""
    matches = [line for line in text.splitlines() if re.search(r"tap|tun", line, re.I)]
    return {"ok": res.get("ok"), "matched": [line.strip() for line in matches[:20]]}


def check_tuntaposx(args):
    env = host._envelope(
        "A0-1",
        "tuntaposx-check",
        transmits=False,
        verdict="not_run",
        confidence="none",
    )
    if host._guard_macos(env):
        env["fields"] = {"tap_available": None, "kext_present": None, "kext_arch_arm64": None}
        return env

    plat = env["platform"]
    devices = _scan_tap_devices()
    kexts = _scan_kexts()
    loaded = _loaded_kexts()
    sip = host._run(["csrutil", "status"], timeout=8)
    system_ext = host._run(["systemextensionsctl", "list"], timeout=10)
    boot_policy = host._run(["bputil", "-d"], timeout=8)

    openable = [d for d in devices if d.get("open_ok")]
    kext_present = len(kexts) > 0
    arm_kext = None
    if kexts:
        arm_kext = any("arm64" in (k.get("archs") or "") for k in kexts)

    # 如果能打开 TAP 设备，进一步用 BPF 取 DLT 证明它是 L2 载体
    tap_l2_proof = []
    for dev in openable[:2]:
        name = os.path.basename(dev["path"])
        report = _bpf_preflight(name)
        dlt = report.get("dlt") if isinstance(report, dict) else None
        tap_l2_proof.append(
            {
                "device": name,
                "bpf_bind_ok": bool(isinstance(report, dict) and report.get("bind", {}).get("ok")),
                "dlt": dlt,
                "dlt_is_en10mb": dlt == DLT_EN10MB,
                "report": report if not report.get("bind", {}).get("ok") else None,
            }
        )

    l2_ok = any(item.get("dlt_is_en10mb") for item in tap_l2_proof)

    if l2_ok:
        verdict, confidence = "pass", "high"
        summary = "存在可用 L2 TAP 设备（/dev/tapN 可打开且 DLT=EN10MB）"
    elif openable:
        verdict, confidence = "inconclusive", "low"
        summary = "TAP 设备可打开，但 BPF 未能证明其 DLT=EN10MB（可能无 root 或设备异常）"
    elif kext_present:
        if arm_kext is False:
            verdict, confidence = "fail", "high"
            summary = "存在 tap/tun kext，但二进制无 arm64 架构 → Apple Silicon 上不可能加载"
        else:
            verdict, confidence = "inconclusive", "medium"
            summary = "存在 tap/tun kext 但未加载；macOS 14 + M1 上需手动 kmutil load + 降低启动安全性，未实测"
    else:
        verdict, confidence = "fail", "high"
        summary = "无 /dev/tap*、无 tap/tun kext → 系统原生 TAP 不可用（macOS 14 + M1 预期结论）"

    fields = {
        "tap_available": bool(l2_ok),
        "tap_devices_openable": len(openable),
        "kext_present": kext_present,
        "kext_arch_arm64": arm_kext,
        "macos_version": plat.get("macos_version"),
        "is_apple_silicon": plat.get("is_apple_silicon"),
    }
    evidence = {
        "summary": summary,
        "tap_devices": devices,
        "tap_bpf_dlt_proof": tap_l2_proof,
        "kexts": kexts,
        "loaded_kext_matches": loaded,
        "sip": (sip.get("out") or "").strip() if sip.get("ok") else None,
        "system_extensions": (system_ext.get("out") or "").strip()[:1500] if system_ext.get("ok") else None,
        "boot_policy": (boot_policy.get("out") or "").strip()[:1500] if boot_policy.get("ok") else None,
        "why_expected_fail": (
            "tuntaposx 最后一版（20150118）是 i386/x86_64 kext；Apple Silicon 内核只能加载 "
            "arm64 kext，且 macOS 11+ 第三方 kext 需要签名+用户授权+降低启动安全性。"
            "因此 macOS 14.5/M1 上它不可用，A0 需要用 BPF 或 VM 替代。"
        ),
        "alternatives": [
            "BPF 直写物理网卡（A0-3/A0-4/A0-5 验证）",
            "utun 仅 L3（只能做 A2 NAT）",
            "Linux VM + USB 透传（兜底）",
        ],
    }
    env.update(
        {
            "verdict": verdict,
            "confidence": confidence,
            "fields": fields,
            "evidence": evidence,
        }
    )
    env["notes"].append("本检查只读，不加载/不安装任何 kext。")
    if verdict != "pass":
        env["next_steps"].append("接受 TAP 不可用，按 matrix 决策矩阵走 BPF 或 A2/A3/VM 路线。")
    return env
