"""Read-only target readiness diagnostics (``mmcd doctor``).

The doctor never transmits, never claims the USB adapter, and never writes into
the reference driver tree. It reports whether the current host matches the
locked MacBook Air M1 + MT7921AU baseline and whether the runtime dependencies
needed by live commands are present.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import importlib
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from . import target
from .config import RuntimeConfig, resolve_config
from .errors import ConfigError, DriverUnavailableError, FirmwareError
from .radio import driver as driver_adapter

LIBUSB_CANDIDATES = (
    "/opt/homebrew/lib/libusb-1.0.dylib",
    "/opt/homebrew/opt/libusb/lib/libusb-1.0.dylib",
    "/usr/local/lib/libusb-1.0.dylib",
    "/usr/local/opt/libusb/lib/libusb-1.0.dylib",
)


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _check(check_id, title, status, expected, actual, detail, *, required=True):
    return {
        "id": check_id,
        "title": title,
        "status": status,
        "ok": status == "pass" if status in ("pass", "warn", "fail") else None,
        "required": required,
        "expected": expected,
        "actual": actual,
        "detail": detail,
    }


def _libusb_info() -> dict:
    """Locate a loadable libusb-1.0 dylib without importing pyusb."""
    found: list[str] = []
    for candidate in LIBUSB_CANDIDATES:
        if Path(candidate).is_file():
            try:
                ctypes.CDLL(candidate)
                found.append(candidate)
            except OSError:
                continue
    name = None
    try:
        name = ctypes.util.find_library("usb-1.0")
    except Exception:  # pragma: no cover - platform-specific find_library failures
        name = None
    if name and not found:
        try:
            ctypes.CDLL(name)
            found.append(name)
        except OSError:
            pass
    return {"found": bool(found), "paths": found, "find_library": name}


def _pyusb_info() -> dict:
    """Report pyusb availability and its libusb backend."""
    try:
        usb = importlib.import_module("usb")
        importlib.import_module("usb.core")
        libusb1 = importlib.import_module("usb.backend.libusb1")
    except Exception as exc:  # ImportError or backend initialization failure
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}
    version = getattr(usb, "__version__", "unknown")
    try:
        backend = libusb1.get_backend()
    except Exception as exc:  # pragma: no cover - backend-specific
        return {"available": True, "version": version, "backend": False, "error": str(exc)}
    return {
        "available": True,
        "version": version,
        "backend": backend is not None,
        "backend_repr": repr(backend) if backend is not None else None,
    }


def _base_report(host: target.HostFacts, config: RuntimeConfig | None) -> dict:
    return {
        "tool": "mmcd-doctor",
        "version": __version__,
        "generated_at": _now(),
        "hardware_verified": False,
        "target": target.target_status(host),
        "config": (
            {
                "driver_path": str(config.driver_path),
                "firmware_dir": str(config.firmware_dir),
                "usb_id": config.usb_id,
                "usb_address": config.usb_address,
            }
            if config is not None
            else None
        ),
    }


def _finish(report: dict, checks: list[dict]) -> dict:
    required = [c for c in checks if c["required"]]
    failed = [c for c in checks if c["status"] == "fail"]
    skipped = [c for c in checks if c["status"] == "skip"]
    report["checks"] = checks
    report["ok"] = all(c["status"] in ("pass", "warn") for c in required)
    report["summary"] = {
        "total": len(checks),
        "passed": sum(1 for c in checks if c["status"] == "pass"),
        "warnings": sum(1 for c in checks if c["status"] == "warn"),
        "failed": len(failed),
        "skipped": len(skipped),
        "failed_ids": [c["id"] for c in failed],
        "ready": report["ok"],
    }
    report["notes"] = [
        "本命令只读：不发送帧、不打开 USB 句柄、不写 ref/。",
        "hardware_verified=false 表示尚未在 MacBook Air M1 上完成真机验收。",
        "BPF 写探测需要 root；libusb 抓包路径按参考驱动约定不需要 root。",
    ]
    return report


def collect_doctor_report(
    *,
    host: target.HostFacts | None = None,
    config: RuntimeConfig | None = None,
    driver_path=None,
    firmware_dir=None,
    usb_id=None,
    usb_address=None,
    include_usb: bool = True,
) -> dict:
    """Build the full JSON report. Hardware probes are injectable via arguments."""
    host = host or target.collect_host_facts()
    config_error = None
    if config is None:
        try:
            config = resolve_config(
                driver_path=driver_path,
                firmware_dir=firmware_dir,
                usb_id=usb_id,
                usb_address=usb_address,
            )
        except ConfigError as exc:
            config_error = str(exc)
    report = _base_report(host, config)
    checks: list[dict] = list(target.evaluate_target(host))

    # libusb is a native dependency outside pip.
    libusb = _libusb_info()
    if not host.is_macos:
        checks.append(_check(
            "dep.libusb", "libusb 动态库", "fail", "libusb-1.0 dylib", None,
            f"当前主机为 {host.system}，不是目标 macOS；libusb 检测仅针对 macOS。",
        ))
    elif libusb["found"]:
        checks.append(_check(
            "dep.libusb", "libusb 动态库", "pass", "libusb-1.0 dylib",
            libusb["paths"][0], "已找到可加载的 libusb-1.0。",
        ))
    else:
        checks.append(_check(
            "dep.libusb", "libusb 动态库", "fail", "libusb-1.0 dylib", None,
            "未找到可加载的 libusb-1.0；请执行 brew install libusb。",
        ))

    pyusb = _pyusb_info()
    if pyusb.get("available") and pyusb.get("backend"):
        checks.append(_check(
            "dep.pyusb", "pyusb 与 libusb 后端", "pass", "pyusb + libusb1 backend",
            f"pyusb {pyusb.get('version')}", "pyusb 可导入且 libusb1 后端可用。",
        ))
    else:
        detail = pyusb.get("error") or "pyusb 已安装但 libusb1 后端不可用。"
        checks.append(_check(
            "dep.pyusb", "pyusb 与 libusb 后端", "fail", "pyusb + libusb1 backend",
            pyusb.get("version"), f"{detail} 请执行 python -m pip install 'pyusb>=1.2,<2'。",
        ))

    bundle = None
    if config is None:
        checks.append(_check(
            "driver.load", "只读基线驱动", "fail", "ref/mt76-usb-macos-main 可导入",
            None, config_error or "驱动路径解析失败。",
        ))
    else:
        checks.append(_check(
            "driver.path", "只读基线驱动路径", "pass", "mt7921u.py + rxd.py",
            str(config.driver_path), "驱动路径存在且保持只读。",
        ))
        try:
            bundle = driver_adapter.load_driver(config.driver_path)
            checks.append(_check(
                "driver.load", "只读基线驱动", "pass", "mt7921u + rxd 可导入",
                f"version {bundle.version}", "驱动模块导入成功。",
            ))
        except (ConfigError, DriverUnavailableError) as exc:
            checks.append(_check(
                "driver.load", "只读基线驱动", "fail", "mt7921u + rxd 可导入",
                None, str(exc),
            ))

    if bundle is None:
        checks.append(_check(
            "firmware.verify", "MT7921 固件校验", "fail", "两份固件存在且 SHA-256 匹配",
            None, "驱动未成功导入，无法校验固件；请先解决驱动与 pyusb 问题。",
        ))
    else:
        chip = getattr(bundle.mt7921u, "CHIP_MT7921", "mt7921")
        try:
            driver_adapter.load_firmware(bundle, chip, config.firmware_dir)
            checks.append(_check(
                "firmware.verify", "MT7921 固件校验", "pass",
                "两份固件存在且 SHA-256 匹配", str(config.firmware_dir),
                "固件读取与 SHA-256 校验成功。",
            ))
        except FirmwareError as exc:
            checks.append(_check(
                "firmware.verify", "MT7921 固件校验", "fail",
                "两份固件存在且 SHA-256 匹配", str(config.firmware_dir), str(exc),
            ))

    if not include_usb:
        checks.append(_check(
            "usb.device", "MT7921AU USB 设备", "skip", "0e8d:7961 恰好 1 张",
            None, "已跳过 USB 枚举。", required=False,
        ))
    elif bundle is None:
        checks.append(_check(
            "usb.device", "MT7921AU USB 设备", "fail", "0e8d:7961 恰好 1 张",
            None, "驱动未导入，无法枚举 USB 设备。",
        ))
    else:
        try:
            adapters = driver_adapter.list_adapters(
                bundle, usb_id=config.usb_id, address=config.usb_address
            )
        except Exception as exc:  # noqa: BLE001 - report any backend failure
            checks.append(_check(
                "usb.device", "MT7921AU USB 设备", "fail", "0e8d:7961 恰好 1 张",
                None, f"USB 枚举失败: {type(exc).__name__}: {exc}",
            ))
            adapters = None
        if adapters is not None:
            count = len(adapters)
            if count == 1:
                checks.append(_check(
                    "usb.device", "MT7921AU USB 设备", "pass", "0e8d:7961 恰好 1 张",
                    adapters[0], "目标设备恰好一张，可继续做只读扫描。",
                ))
            elif count == 0:
                checks.append(_check(
                    "usb.device", "MT7921AU USB 设备", "fail", "0e8d:7961 恰好 1 张",
                    0, "未发现目标设备；确认网卡已插入、未同时被其他进程占用。",
                ))
            else:
                checks.append(_check(
                    "usb.device", "MT7921AU USB 设备", "fail", "0e8d:7961 恰好 1 张",
                    adapters,
                    "发现多张匹配设备；双射频场景请通过 MMCD_USB_ADDR 显式指定，"
                    "单卡命令请只保留一张。",
                ))

    checks.append(_check(
        "host.uid", "运行权限", "pass", "libusb 路径无需 root",
        f"euid={host.euid}", "libusb 抓包不需要 root；A0 的 BPF 写入与 ARP 改动需要 sudo。",
        required=False,
    ))
    return _finish(report, checks)


def render_text(report: dict) -> str:
    """Render a concise human-readable doctor summary."""
    lines = [
        f"mmcd doctor {report.get('version', '')}",
        f"目标: {report['target']['device']} ({report['target']['device_model']}), "
        f"macOS >= {report['target']['macos_min']}, Python >= {report['target']['python_min']}",
        f"主机: {report['target']['host']['system']} {report['target']['host']['machine']} "
        f"macOS={report['target']['host']['macos_version']} "
        f"Python={report['target']['host']['python_version']}",
        "",
    ]
    for check in report.get("checks", []):
        mark = {
            "pass": "PASS",
            "fail": "FAIL",
            "warn": "WARN",
            "skip": "SKIP",
        }.get(check["status"], check["status"].upper())
        lines.append(f"[{mark}] {check['id']}: {check['detail']}")
    lines.append("")
    lines.append(
        f"结果: {'READY' if report.get('ok') else 'NOT READY'} "
        f"(passed={report['summary']['passed']}, failed={report['summary']['failed']}, "
        f"warnings={report['summary']['warnings']}, skipped={report['summary']['skipped']})"
    )
    if not report.get("ok"):
        lines.append("未通过项: " + ", ".join(report["summary"]["failed_ids"]))
    lines.append("hardware_verified=false：本轮未做 MacBook Air M1 真机验收。")
    return "\n".join(lines)


__all__ = ["collect_doctor_report", "render_text"]
