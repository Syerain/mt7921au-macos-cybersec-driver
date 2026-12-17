"""Target-device facts and readiness evaluation.

The project target is intentionally narrow:

* MacBook Air M1 (Apple Silicon, ``MacBookAir10,1``), macOS 14.5 baseline.
* MT7921AU USB adapter (``0e8d:7961``).
* Python 3.15 baseline, native arm64 interpreter, pyusb + libusb.

These checks describe the deployment target, not a general-purpose macOS
support matrix. The reference driver upstream reports hardware validation on an
M1 Max running macOS 26.6 with Python 3.14.7; the 14.5 / Python 3.15 baseline is
the project's locked target and still requires target-machine validation.
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
from dataclasses import dataclass

from .config import (
    TARGET_ARCH,
    TARGET_MACOS_MIN,
    TARGET_PYTHON_MIN,
    TARGET_USB_ID,
)

TARGET_DEVICE_MODEL = "MacBookAir10,1"
TARGET_BASELINE_NOTE = (
    "目标基线: MacBook Air M1 (MacBookAir10,1), macOS 14.5, Apple Silicon, "
    "Python 3.15, MT7921AU 0e8d:7961, pyusb + libusb。"
    "参考驱动上游的硬件验证环境为 M1 Max / macOS 26.6 / Python 3.14.7；"
    "本项目 14.5 / Python 3.15 基线尚未在目标机实测。"
)


@dataclass(frozen=True)
class HostFacts:
    """Observable host facts used by target evaluation and diagnostics."""

    system: str
    machine: str
    macos_version: str | None
    python_version: tuple[int, int, int]
    executable: str
    device_model: str | None = None
    euid: int | None = None

    @property
    def is_macos(self) -> bool:
        return self.system == "Darwin"

    @property
    def is_apple_silicon(self) -> bool:
        return self.machine in ("arm64", "aarch64")

    @property
    def is_root(self) -> bool | None:
        return None if self.euid is None else self.euid == 0


def parse_version(text: str | None) -> tuple[int, ...]:
    """Parse a dotted numeric version; missing or malformed parts are dropped."""
    if not text:
        return ()
    parts: list[int] = []
    for token in str(text).split("."):
        try:
            parts.append(int(token))
        except ValueError:
            break
    return tuple(parts)


def _sysctl(name: str) -> str | None:
    try:
        result = subprocess.run(
            ["sysctl", "-n", name],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    value = result.stdout.strip()
    return value or None


def collect_host_facts() -> HostFacts:
    """Collect read-only host facts. Safe on non-macOS hosts."""
    system = platform.system()
    machine = platform.machine()
    macos_version = None
    device_model = None
    if system == "Darwin":
        macos_version = platform.mac_ver()[0] or None
        device_model = _sysctl("hw.model")
    euid = None
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None:
        try:
            euid = geteuid()
        except OSError:
            euid = None
    return HostFacts(
        system=system,
        machine=machine,
        macos_version=macos_version,
        python_version=(sys.version_info.major, sys.version_info.minor, sys.version_info.micro),
        executable=sys.executable,
        device_model=device_model,
        euid=euid,
    )


def _check(check_id: str, title: str, status: str, expected: str, actual, detail: str, *, required: bool = True) -> dict:
    ok = status == "pass" if status in ("pass", "warn", "fail") else None
    return {
        "id": check_id,
        "title": title,
        "status": status,
        "ok": ok,
        "required": required,
        "expected": expected,
        "actual": actual,
        "detail": detail,
    }


def evaluate_target(host: HostFacts) -> list[dict]:
    """Evaluate host facts against the locked target baseline (pure function)."""
    checks: list[dict] = []

    macos = parse_version(host.macos_version)
    macos_ok = host.is_macos and macos >= TARGET_MACOS_MIN
    expected_macos = ".".join(str(x) for x in TARGET_MACOS_MIN)
    checks.append(
        _check(
            "host.macos",
            "macOS 版本",
            "pass" if macos_ok else "fail",
            f"macOS >= {expected_macos}",
            host.macos_version if host.is_macos else host.system,
            "目标基线为 macOS 14.5。" if macos_ok else "当前主机不是目标 macOS 基线。",
        )
    )

    arch_ok = host.machine == TARGET_ARCH
    checks.append(
        _check(
            "host.arch",
            "Apple Silicon 原生架构",
            "pass" if arch_ok else "fail",
            "arm64",
            host.machine,
            "需要原生 arm64 Python 进程，避免 Rosetta 下误用 x86_64 libusb。"
            if not arch_ok
            else "原生 arm64。",
        )
    )

    if host.device_model is None:
        model_status = "warn" if host.is_macos else "fail"
        model_detail = (
            "无法读取 hw.model；目标机请确认机型为 MacBook Air M1 (MacBookAir10,1)。"
            if host.is_macos
            else "非 macOS，无法读取机型。"
        )
    elif host.device_model == TARGET_DEVICE_MODEL:
        model_status = "pass"
        model_detail = "目标机型匹配。"
    else:
        model_status = "fail"
        model_detail = "机型不是目标 MacBook Air M1；本项目只锁定该目标设备。"
    checks.append(
        _check(
            "host.model",
            "目标机型",
            model_status,
            TARGET_DEVICE_MODEL,
            host.device_model,
            model_detail,
        )
    )

    py_ok = host.python_version[:2] >= TARGET_PYTHON_MIN
    py_text = ".".join(str(x) for x in host.python_version)
    expected_py = ".".join(str(x) for x in TARGET_PYTHON_MIN)
    checks.append(
        _check(
            "runtime.python",
            "Python 运行时",
            "pass" if py_ok else "fail",
            f"Python >= {expected_py}",
            py_text,
            f"目标基线为 Python {expected_py}；当前解释器 {host.executable}。",
        )
    )
    return checks


def target_status(host: HostFacts) -> dict:
    """Return a compact target summary for JSON reports."""
    checks = evaluate_target(host)
    return {
        "device": "MacBook Air M1",
        "device_model": TARGET_DEVICE_MODEL,
        "usb_id": TARGET_USB_ID,
        "macos_min": ".".join(str(x) for x in TARGET_MACOS_MIN),
        "python_min": ".".join(str(x) for x in TARGET_PYTHON_MIN),
        "arch": TARGET_ARCH,
        "baseline_note": TARGET_BASELINE_NOTE,
        "host": {
            "system": host.system,
            "machine": host.machine,
            "macos_version": host.macos_version,
            "device_model": host.device_model,
            "python_version": ".".join(str(x) for x in host.python_version),
            "executable": host.executable,
            "euid": host.euid,
            "is_root": host.is_root,
        },
        "checks": checks,
        "ok": all(item["status"] in ("pass", "warn") for item in checks if item["required"]),
    }
