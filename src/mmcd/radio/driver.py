"""Adapter for the read-only reference driver ``ref/mt76-usb-macos-main``.

The reference driver is a set of flat modules (``mt7921u``, ``rxd``). This
module is the only place that locates and imports them. It does not modify the
reference tree and does not add it to ``sys.path`` permanently: modules are
loaded by file location, with ``rxd`` registered under its upstream module name
because ``mt7921u.decoder_for()`` resolves the decoder by that name.

All hardware access is lazy. Importing this module (or ``mmcd``) never imports
pyusb or touches USB devices.
"""

from __future__ import annotations

import functools
import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from ..config import (
    DECODER_MODULE,
    DRIVER_MODULE,
    RuntimeConfig,
    resolve_config,
    resolve_driver_path,
    resolve_firmware_dir,
)
from ..errors import (
    ConfigError,
    DeviceUnavailableError,
    DriverUnavailableError,
    FirmwareError,
)

_RXD_MODULE_NAME = DECODER_MODULE
_MT7921_MODULE_NAME = f"mmcd._ref_{DRIVER_MODULE}"


@dataclass(frozen=True)
class DriverBundle:
    """Loaded reference driver modules and their read-only location."""

    mt7921u: ModuleType
    rxd: ModuleType
    path: Path

    @property
    def version(self) -> str:
        return str(getattr(self.mt7921u, "__version__", "unknown"))


def _load_module_from_file(path: Path, module_name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise DriverUnavailableError(f"无法加载驱动模块: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    # The reference tree is read-only: never create __pycache__ under ref/.
    previous_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_name, None)
        raise
    finally:
        sys.dont_write_bytecode = previous_dont_write
    return module


@functools.lru_cache(maxsize=8)
def load_driver(driver_path: str | Path | None = None) -> DriverBundle:
    """Load the read-only reference driver and return a ``DriverBundle``.

    Raises ``ConfigError`` when the reference tree is missing and
    ``DriverUnavailableError`` when pyusb or the driver modules cannot load.
    """
    path = resolve_driver_path(driver_path)
    mt_path = path / f"{DRIVER_MODULE}.py"
    rxd_path = path / f"{DECODER_MODULE}.py"
    if not mt_path.is_file() or not rxd_path.is_file():
        raise DriverUnavailableError(f"基线驱动文件不完整: {path}")

    # mt7921u.decoder_for() resolves its decoder through importlib.import_module,
    # so the upstream module name must exist. Load rxd from our resolved path.
    existing = sys.modules.get(_RXD_MODULE_NAME)
    if existing is not None:
        existing_file = getattr(existing, "__file__", None)
        if existing_file and Path(existing_file).resolve() != rxd_path.resolve():
            raise DriverUnavailableError(
                f"sys.modules 中已有来自其他路径的 {_RXD_MODULE_NAME}: {existing_file}；"
                f"期望 {rxd_path}"
            )
        rxd = existing
    else:
        try:
            rxd = _load_module_from_file(rxd_path, _RXD_MODULE_NAME)
        except ImportError as exc:
            raise DriverUnavailableError(
                f"无法导入解码模块 rxd: {exc}。请确认 pyusb 与 libusb 已安装。"
            ) from exc

    existing_mt = sys.modules.get(_MT7921_MODULE_NAME)
    if existing_mt is not None and Path(getattr(existing_mt, "__file__", "")).resolve() == mt_path.resolve():
        mt = existing_mt
    else:
        try:
            mt = _load_module_from_file(mt_path, _MT7921_MODULE_NAME)
        except ImportError as exc:
            raise DriverUnavailableError(
                "无法导入基线驱动 mt7921u，通常表示缺少 pyusb 或 libusb 后端。"
                "目标机请执行: brew install libusb; python -m pip install 'pyusb>=1.2,<2'。"
                f" 原始错误: {exc}"
            ) from exc
        except Exception as exc:  # Driver import must fail with actionable context.
            raise DriverUnavailableError(f"加载基线驱动失败: {type(exc).__name__}: {exc}") from exc

    return DriverBundle(mt7921u=mt, rxd=rxd, path=path)


def resolve_firmware(config: RuntimeConfig | None = None, *, explicit: str | Path | None = None) -> Path:
    """Return the firmware directory for the given (or resolved) configuration."""
    if explicit is not None:
        return resolve_firmware_dir(explicit)
    if config is not None:
        return config.firmware_dir
    cfg = resolve_config()
    return cfg.firmware_dir


def open_device(
    bundle: DriverBundle,
    *,
    usb_id: str | None = None,
    address: str | None = None,
    verbose: bool = False,
):
    """Open the selected MT7921AU device object without claiming it yet.

    The returned object is an unopened context manager, matching the reference
    driver contract. Callers must use ``with dev:`` before bring-up.
    """
    mt = bundle.mt7921u
    try:
        return mt.open_device(usb_id=usb_id, verbose=verbose, address=address)
    except Exception as exc:
        raise DeviceUnavailableError(
            f"无法找到或选择 MT7921AU 设备 (usb_id={usb_id}, address={address}): {exc}"
        ) from exc


def load_firmware(bundle: DriverBundle, chip: str, firmware_dir: str | Path | None = None):
    """Load and verify the firmware blobs, translating errors to FirmwareError."""
    fw_dir = Path(firmware_dir) if firmware_dir is not None else resolve_firmware()
    try:
        return bundle.mt7921u.load_firmware(chip, fw_dir)
    except FileNotFoundError as exc:
        raise FirmwareError(str(exc)) from exc
    except RuntimeError as exc:
        raise FirmwareError(str(exc)) from exc


def decoder_for(bundle: DriverBundle, dev):
    """Return the RX decoder for this device (connac2 rxd on MT7921AU)."""
    try:
        return bundle.mt7921u.decoder_for(dev)
    except Exception as exc:
        raise DriverUnavailableError(f"无法获得 RX 解码器: {exc}") from exc


def list_adapters(
    bundle: DriverBundle | None = None,
    *,
    usb_id: str | None = None,
    address: str | None = None,
) -> list[dict]:
    """Enumerate supported adapters without opening or claiming them.

    Returns dictionaries with USB id and bus address. Used by ``doctor`` and
    preflight diagnostics; never used on the packet path.
    """
    bundle = bundle or load_driver()
    mt = bundle.mt7921u
    try:
        devices = mt.find_supported_devices(usb_id, address)
    except Exception as exc:
        raise DeviceUnavailableError(f"USB 枚举失败: {exc}") from exc
    out: list[dict] = []
    for dev in devices:
        try:
            address_text = mt.device_address(dev)
        except Exception:
            address_text = None
        out.append(
            {
                "usb_id": f"{dev.idVendor:04x}:{dev.idProduct:04x}",
                "address": address_text,
                "manufacturer": _safe_getattr(dev, "manufacturer"),
                "product": _safe_getattr(dev, "product"),
            }
        )
    return out


def _safe_getattr(dev, name: str):
    try:
        return getattr(dev, name, None)
    except Exception:
        return None


def importable_driver_modules(driver_path: str | Path | None = None) -> dict:
    """Return driver metadata needed by ``doctor`` without opening a device."""
    try:
        bundle = load_driver(driver_path)
    except (ConfigError, DriverUnavailableError) as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "path": str(bundle.path),
        "version": bundle.version,
        "chip": getattr(bundle.mt7921u, "CHIP_MT7921", "mt7921"),
        "modules": [getattr(bundle.mt7921u, "__name__", "mt7921u"), getattr(bundle.rxd, "__name__", "rxd")],
    }
