"""宿主平台事实、系统命令执行与 JSON envelope。

A0 检查只依赖这里读取平台事实（sys.platform、sw_vers、sysctl 等）。
所有对系统的探测都经过 _run；非 macOS 上 _run 直接返回 skipped，不执行子进程。
离线测试与自检通过替换本模块的 _is_macos/_run 来注入平台事实。
"""

from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
import sys
import time

from .constants import CHECK_META, TOOL, VERSION

# ============================================================================
# 2. 基础工具
# ============================================================================


def _euid():
    fn = getattr(os, "geteuid", None)
    return fn() if fn else None


def _is_root():
    uid = _euid()
    return uid == 0 if uid is not None else None


def _is_macos():
    return sys.platform == "darwin"


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _run(cmd, timeout=10):
    """执行系统命令并返回结构化结果（非 macOS 上直接跳过，不抛异常）。"""
    if not _is_macos():
        return {
            "ok": False,
            "skipped": True,
            "reason": "非 macOS，未执行",
            "cmd": cmd,
        }
    try:
        p = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        return {
            "ok": p.returncode == 0,
            "rc": p.returncode,
            "out": p.stdout.decode("utf-8", "replace"),
            "err": p.stderr.decode("utf-8", "replace").strip(),
            "cmd": cmd,
        }
    except FileNotFoundError:
        return {"ok": False, "skipped": True, "reason": "命令不存在", "cmd": cmd}
    except subprocess.TimeoutExpired:
        return {"ok": False, "skipped": True, "reason": "命令超时", "cmd": cmd}
    except OSError as exc:
        return {"ok": False, "skipped": True, "reason": str(exc), "cmd": cmd}


def _macos_version():
    out = {"product_version": None, "build_version": None}
    res = _run(["sw_vers"], timeout=5)
    if res.get("ok"):
        for line in res["out"].splitlines():
            if line.startswith("ProductVersion:"):
                out["product_version"] = line.split(":", 1)[1].strip()
            elif line.startswith("BuildVersion:"):
                out["build_version"] = line.split(":", 1)[1].strip()
    if out["product_version"] is None and _is_macos():
        try:
            v = platform.mac_ver()[0]
            out["product_version"] = v or None
        except Exception:
            pass
    return out


def _sysctl(name):
    res = _run(["sysctl", "-n", name], timeout=5)
    if res.get("ok"):
        return res["out"].strip()
    return None


def _platform_facts():
    """Return (system, release, machine) without spawning helpers on Windows.

    Python 3.11 on Windows resolves platform.release()/machine() through
    ``cmd /c ver``; A0's offline tests forbid subprocesses, and A0 only needs
    these facts for its JSON envelope. The Windows branch uses sys APIs.
    """
    if sys.platform == "win32":
        try:
            version = sys.getwindowsversion()
            release = f"{version.major}.{version.minor}.{version.build}"
        except AttributeError:
            release = platform.release()
        machine = os.environ.get("PROCESSOR_ARCHITECTURE") or (
            "AMD64" if sys.maxsize > 2**32 else "x86"
        )
        return "Windows", release, machine
    return platform.system(), platform.release(), platform.machine()


def _platform_summary():
    ver = _macos_version() if _is_macos() else {"product_version": None, "build_version": None}
    system, release, machine = _platform_facts()
    ua = None
    if _is_macos():
        val = _sysctl("hw.optional.arm64")
        if val in ("1", "0"):
            ua = val == "1"
    return {
        "system": system,
        "release": release,
        "machine": machine,
        "python": sys.version.split()[0],
        "is_macos": _is_macos(),
        "macos_version": ver.get("product_version"),
        "macos_build": ver.get("build_version"),
        "is_apple_silicon": (True if machine in ("arm64", "aarch64") else ua),
        "euid": _euid(),
        "is_root": _is_root(),
        "hostname": socket.gethostname(),
    }


def _emit(obj, out_path=None):
    text = json.dumps(obj, ensure_ascii=False, indent=2)
    try:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
    except UnicodeEncodeError:
        sys.stdout.write(json.dumps(obj, ensure_ascii=True, indent=2) + "\n")
        sys.stdout.flush()
    if out_path:
        try:
            with open(out_path, "w", encoding="utf-8") as fp:
                json.dump(obj, fp, ensure_ascii=False, indent=2)
                fp.write("\n")
        except OSError as exc:
            sys.stderr.write("!! 写 --out 失败: %s\n" % exc)


def _envelope(
    check_id,
    check_name,
    *,
    criterion="",
    transmits=None,
    verdict="not_run",
    confidence="none",
    transmitted=False,
    fields=None,
    evidence=None,
    notes=None,
    next_steps=None,
):
    meta = CHECK_META.get(check_id, {})
    return {
        "tool": TOOL,
        "version": VERSION,
        "check": check_id,
        "check_name": check_name,
        "title": meta.get("title", ""),
        "criterion": criterion or meta.get("criterion", ""),
        "pass_means": meta.get("pass_means", ""),
        "fail_means": meta.get("fail_means", ""),
        "generated_at": _now_iso(),
        "platform": _platform_summary(),
        "transmitted": transmitted,
        "transmits_by_design": (meta.get("transmits", False) if transmits is None else transmits),
        "needs_root": meta.get("needs_root", False),
        "verdict": verdict,
        "confidence": confidence,
        "fields": fields or {},
        "evidence": evidence or {},
        "notes": notes or [],
        "next_steps": next_steps or [],
    }


def _finish(env, args):
    _emit(env, getattr(args, "out", None))
    return 0


def _guard_macos(env):
    """非 macOS 时把 envelope 标成 unsupported，返回 True 表示应直接返回。"""
    if not _is_macos():
        env["verdict"] = "unsupported"
        env["confidence"] = "none"
        env["notes"].append(
            "当前系统 %s 不是 macOS；该检查只能在探针机（macOS 14.5 / M1）上执行。"
            % platform.system()
        )
        env["next_steps"].append("把 mmcd 包部署到探针机后，用 mmcd a0 运行对应子命令（需要 BPF 的子命令加 sudo）。")
        return True
    return False


def _dry_run_platform_note(env, fields=None):
    """dry-run 分支收尾：非 macOS 上只输出发帧计划，仍标 unsupported。"""
    if _is_macos():
        return
    env["verdict"] = "unsupported"
    env["confidence"] = "none"
    if fields is not None:
        env["fields"] = fields
    env["notes"].append(
        "当前系统不是 macOS：以上只是发帧计划（planned_frames），真发帧只能在探针机上执行。"
    )
