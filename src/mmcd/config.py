"""Runtime configuration and path resolution for the target host.

Resolution rules are intentionally explicit and environment driven:

* Driver: ``--driver-path`` > ``MMCD_DRIVER_PATH`` > ``<repo>/ref/mt76-usb-macos-main``.
* Firmware: ``--firmware-dir`` > ``MMCD_FW_DIR`` > ``MT76_FW_DIR`` >
  ``MT7921_FW_DIR`` > ``<repo>/firmware`` > ``<driver>/firmware``.
* USB device: ``--usb-id`` > ``MMCD_USB_ID`` > ``MT76_USB_ID`` > target ``0e8d:7961``.

The reference driver is read-only. This module never writes into ``ref/``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .errors import ConfigError

PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parents[1]

TARGET_USB_ID = "0e8d:7961"
TARGET_MACOS_MIN = (14, 5)
TARGET_PYTHON_MIN = (3, 15)
TARGET_ARCH = "arm64"

DRIVER_DIRNAME = "mt76-usb-macos-main"
DRIVER_MODULE = "mt7921u"
DECODER_MODULE = "rxd"

ENV_DRIVER_PATH = "MMCD_DRIVER_PATH"
ENV_FIRMWARE_DIR = "MMCD_FW_DIR"
ENV_FIRMWARE_DIR_LEGACY = ("MT76_FW_DIR", "MT7921_FW_DIR")
ENV_USB_ID = "MMCD_USB_ID"
ENV_USB_ID_LEGACY = ("MT76_USB_ID",)
ENV_USB_ADDR = "MMCD_USB_ADDR"
ENV_USB_ADDR_LEGACY = ("MT76_USB_ADDR",)


def _env_value(explicit: str | os.PathLike[str] | None, *names: str) -> str | None:
    if explicit is not None and str(explicit).strip():
        return str(explicit).strip()
    for name in names:
        value = os.environ.get(name)
        if value and value.strip():
            return value.strip()
    return None


def _is_driver_dir(path: Path) -> bool:
    return (path / f"{DRIVER_MODULE}.py").is_file() and (path / f"{DECODER_MODULE}.py").is_file()


def resolve_driver_path(explicit: str | os.PathLike[str] | None = None) -> Path:
    """Return the read-only reference driver directory, or raise ConfigError."""
    candidates: list[Path] = []
    raw = _env_value(explicit, ENV_DRIVER_PATH)
    if raw:
        candidates.append(Path(raw).expanduser())
    else:
        candidates.append(PROJECT_ROOT / "ref" / DRIVER_DIRNAME)
        candidates.append(Path.cwd() / "ref" / DRIVER_DIRNAME)
    for candidate in candidates:
        resolved = candidate.resolve()
        if _is_driver_dir(resolved):
            return resolved
    tried = ", ".join(str(p) for p in candidates)
    raise ConfigError(
        "未找到只读基线驱动 mt7921u.py/rxd.py。"
        f"候选路径: {tried}。请设置 {ENV_DRIVER_PATH} 或保留 ref/{DRIVER_DIRNAME}。"
    )


def resolve_firmware_dir(
    explicit: str | os.PathLike[str] | None = None,
    driver_path: str | os.PathLike[str] | None = None,
) -> Path:
    """Return the firmware directory.

    Explicit and environment overrides win. Otherwise prefer the project-local
    ``firmware/`` directory, then the reference driver's ``firmware/`` directory.
    The path is returned even when it does not exist; callers report missing
    blobs. This keeps diagnostics useful without creating directories here.
    """
    raw = _env_value(explicit, ENV_FIRMWARE_DIR, *ENV_FIRMWARE_DIR_LEGACY)
    if raw:
        return Path(raw).expanduser().resolve()
    candidates = [PROJECT_ROOT / "firmware"]
    try:
        resolved_driver = Path(driver_path).expanduser().resolve() if driver_path else resolve_driver_path()
    except ConfigError:
        resolved_driver = None
    if resolved_driver is not None:
        candidates.append(resolved_driver / "firmware")
    for candidate in candidates:
        if candidate.is_dir():
            return candidate.resolve()
    return candidates[0].resolve()


def resolve_usb_id(explicit: str | None = None) -> str:
    """Return the USB id used for live operations (target MT7921AU by default)."""
    raw = _env_value(explicit, ENV_USB_ID, *ENV_USB_ID_LEGACY)
    if raw:
        return raw.lower()
    return TARGET_USB_ID


def resolve_usb_address(explicit: str | None = None) -> str | None:
    """Return an optional ``bus:addr`` selector for multi-adapter hosts."""
    return _env_value(explicit, ENV_USB_ADDR, *ENV_USB_ADDR_LEGACY)


@dataclass(frozen=True)
class RuntimeConfig:
    """Resolved paths and selectors for one command invocation."""

    driver_path: Path
    firmware_dir: Path
    usb_id: str
    usb_address: str | None = None


def resolve_config(
    *,
    driver_path: str | os.PathLike[str] | None = None,
    firmware_dir: str | os.PathLike[str] | None = None,
    usb_id: str | None = None,
    usb_address: str | None = None,
) -> RuntimeConfig:
    """Resolve and validate the runtime configuration without touching hardware."""
    resolved_driver = resolve_driver_path(driver_path)
    resolved_fw = resolve_firmware_dir(firmware_dir, resolved_driver)
    return RuntimeConfig(
        driver_path=resolved_driver,
        firmware_dir=resolved_fw,
        usb_id=resolve_usb_id(usb_id),
        usb_address=resolve_usb_address(usb_address),
    )
