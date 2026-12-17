"""Shared CLI options for runtime path resolution."""

from __future__ import annotations

from ..config import resolve_config


def add_runtime_options(parser) -> None:
    parser.add_argument(
        "--driver-path",
        default=None,
        metavar="DIR",
        help="只读基线驱动目录（默认 ref/mt76-usb-macos-main 或 MMCD_DRIVER_PATH）",
    )
    parser.add_argument(
        "--firmware-dir",
        default=None,
        metavar="DIR",
        help="固件目录（默认 MMCD_FW_DIR / MT76_FW_DIR / firmware）",
    )
    parser.add_argument(
        "--usb-id",
        default=None,
        metavar="VID:PID",
        help="目标 USB id（默认 0e8d:7961 或 MMCD_USB_ID）",
    )
    parser.add_argument(
        "--usb-address",
        default=None,
        metavar="BUS:ADDR",
        help="多卡时的 bus:addr 选择（或 MMCD_USB_ADDR）",
    )


def build_config(args):
    """Resolve RuntimeConfig from parsed CLI arguments (may raise ConfigError)."""
    return resolve_config(
        driver_path=getattr(args, "driver_path", None),
        firmware_dir=getattr(args, "firmware_dir", None),
        usb_id=getattr(args, "usb_id", None),
        usb_address=getattr(args, "usb_address", None),
    )
