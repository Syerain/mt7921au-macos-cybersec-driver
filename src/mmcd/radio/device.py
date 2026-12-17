"""MT7921AU live device access: open, tune, receive, FCS capture, replug.

This module is the only live RX path. It sits on top of the read-only reference
driver adapter in ``mmcd.radio.driver``. Protocol and pcap replay never import
pyusb and never reach this module.
"""

from __future__ import annotations

import contextlib
import errno
import sys
import time

from ..config import RuntimeConfig, resolve_config
from ..protocol.ieee80211 import is_scaffold
from . import driver

SETTLE_MS = 200          # PLL settle time required after tuning (>= 150 ms).
RX_TIMEOUT_MS = 200
RX_ERR_LIMIT = 3         # Consecutive non-timeout RX errors before declaring bad state.
RESET_RETRY_DELAY_S = 2.0
RESET_MAX_ATTEMPTS = 2


class UsbResetError(RuntimeError):
    """USB reset/re-enumeration failed; the old libusb handle is unsafe.

    On macOS 14.5 + libusb 1.0.30 a first-time reset can move MT7921AU from
    USB2 to USB3. ``darwin_reenumerate_device`` times out after 10 s, the
    hotplug callback has already cleared ``dpriv->device``, and the reference
    driver's ``bringup`` catches the USBError and continues with that stale
    handle. The next vendor control transfer then dereferences NULL in
    ``darwin_submit_transfer`` and kills the process with SIGSEGV. Raising a
    non-USBError here stops bringup before that transfer so open_probe can
    reopen the re-enumerated device.
    """


def _install_reset_guard(dev) -> None:
    """Wrap the underlying pyusb Device.reset so a failed reset aborts bringup."""
    usb_dev = getattr(dev, "dev", None)
    original_reset = getattr(usb_dev, "reset", None)
    if original_reset is None or not callable(original_reset):
        return

    def guarded_reset(*args, **kwargs):
        try:
            return original_reset(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - translate to a controlled abort
            raise UsbResetError(
                "USB 复位/重新枚举失败，旧句柄已失效；继续控制传输会触发 libusb 空指针崩溃。"
                f"原始错误: {type(exc).__name__}: {exc}"
            ) from exc

    try:
        usb_dev.reset = guarded_reset
    except Exception:  # noqa: BLE001 - guard is best effort; keep normal path working
        return

#: Frequency/width combinations supported by the target MT7921AU (MT7961).
#: The reference driver has no 2.4GHz 40MHz center table and caps width at
#: 80 MHz for MT7921. Validate before opening the adapter so an invalid
#: request does not pay the bring-up cost or leave the device half-configured.
TARGET_BAND_WIDTHS = {
    "2.4GHz": (20,),
    "5GHz": (20, 40, 80),
}


def validate_scan_band_width(band: str, width: int) -> None:
    """Raise ValueError for unsupported MT7921AU band/width combinations."""
    allowed = TARGET_BAND_WIDTHS.get(band)
    if allowed is None:
        raise ValueError(f"不支持的频段 {band!r}；MT7921AU 仅支持 2.4GHz 与 5GHz")
    if width not in allowed:
        allowed_text = " / ".join(str(item) for item in allowed)
        raise ValueError(
            f"{band} 仅支持 {allowed_text}MHz，当前为 {width}MHz；"
            "2.4GHz 不存在 40/80MHz 合法块"
        )

# MAC RFCR FCS-drop control (MT7921AU / MT7961 band0 only).
FIF_BIT_SET = 1 << 0
FIF_BIT_CLR = 1 << 1
RFCR_DROP_FCSFAIL = 1 << 1


def enable_fcs_capture(dev) -> None:
    """Clear the MAC RFCR FCS-drop bit so FCS-error frames reach the host.

    Downstream consumers must gate ``fcs_err`` frames. This is the experimental
    route C path; it is disabled by default.
    """
    dev.set_rxfilter(0, FIF_BIT_CLR, RFCR_DROP_FCSFAIL)


def disable_fcs_capture(dev) -> None:
    """Restore the RFCR FCS-drop bit (best effort on exit)."""
    dev.set_rxfilter(0, FIF_BIT_SET, RFCR_DROP_FCSFAIL)


def _resolve_live_config(
    config: RuntimeConfig | None,
    *,
    driver_path=None,
    firmware_dir=None,
    usb_id=None,
    usb_address=None,
) -> RuntimeConfig:
    if config is not None:
        return config
    return resolve_config(
        driver_path=driver_path,
        firmware_dir=firmware_dir,
        usb_id=usb_id,
        usb_address=usb_address,
    )


def open_probe(
    verbose: bool = False,
    fcs_errors: bool = False,
    *,
    config: RuntimeConfig | None = None,
    driver_path=None,
    firmware_dir=None,
    usb_id=None,
    usb_address=None,
):
    """Open the MT7921AU, load verified firmware, bring up monitor/sniffer mode.

    Must be used as a context manager; the USB handle is created inside the
    returned context. ``fcs_errors=True`` clears the RFCR FCS-drop bit and
    restores it on exit. The caller owns no hardware until entering the context.

    A failed USB reset/re-enumeration aborts bringup before the stale handle
    can be used, then reopens the device once after a short delay. This turns
    the macOS USB2-to-USB3 first-reset libusb timeout into a retry instead of a
    NULL dereference in darwin_submit_transfer.
    """
    cfg = _resolve_live_config(
        config,
        driver_path=driver_path,
        firmware_dir=firmware_dir,
        usb_id=usb_id,
        usb_address=usb_address,
    )
    bundle = driver.load_driver(cfg.driver_path)
    dev = driver.open_device(
        bundle,
        usb_id=cfg.usb_id,
        address=cfg.usb_address,
        verbose=verbose,
    )
    patch, ram = driver.load_firmware(bundle, dev.CHIP, cfg.firmware_dir)

    @contextlib.contextmanager
    def _ctx():
        nonlocal dev
        for attempt in range(1, RESET_MAX_ATTEMPTS + 1):
            try:
                with dev:
                    _install_reset_guard(dev)
                    dev.bringup(patch, ram, log=lambda *a: None)
                    dev.set_monitor_mode()
                    dev.set_sniffer(True)
                    if fcs_errors:
                        enable_fcs_capture(dev)
                    try:
                        yield dev
                    finally:
                        if fcs_errors:
                            try:
                                disable_fcs_capture(dev)
                            except Exception as exc:  # noqa: BLE001 - do not mask primary error
                                print(
                                    f"warning: RFCR FCS 位复原失败（重插可复位）: {exc}",
                                    file=sys.stderr,
                                )
                return
            except UsbResetError as exc:
                if attempt >= RESET_MAX_ATTEMPTS:
                    raise
                print(
                    f"warning: {exc}；{RESET_RETRY_DELAY_S:.1f} 秒后重新打开设备重试",
                    file=sys.stderr,
                )
                time.sleep(RESET_RETRY_DELAY_S)
                dev = driver.open_device(
                    bundle,
                    usb_id=cfg.usb_id,
                    address=cfg.usb_address,
                    verbose=verbose,
                )

    return _ctx()


def tune(dev, band, ch, width=20, center=None, *, bundle=None, driver_path=None):
    """Tune to a channel with center validation and PLL settle.

    Returns the actual center channel used. An invalid explicit center raises
    ValueError before any hardware command is issued.
    """
    bundle = bundle or driver.load_driver(driver_path)
    mt = bundle.mt7921u
    if width not in (20, 40, 80, 160):
        raise ValueError(f"width 必须是 20/40/80/160，得到 {width}")
    derived = mt.center_channel(band, ch, width)
    if center is None:
        if width > 20 and derived is None:
            raise ValueError(f"{band} ch{ch} 不存在 {width}MHz 合法块（center 无法推导）")
        center = derived if derived is not None else ch
    else:
        valid = {
            20: (ch,),
            40: mt.CENTER_CHANNELS.get((band, 40), ()),
            80: mt.CENTER_CHANNELS.get((band, 80), ()),
            160: mt.CENTER_CHANNELS.get((band, 160), ()),
        }
        if center not in valid[width]:
            raise ValueError(
                f"非法 center={center}（{band} ch{ch}@{width}MHz 合法值: {valid[width]}；"
                f"驱动推导值: {derived}）"
            )
    dev.tune(band, ch, center, width)
    time.sleep(SETTLE_MS / 1000.0)
    return center


def _usb_error_types():
    """Return (usb_error_class, usb_timeout_class) without requiring pyusb."""
    try:
        import usb.core as usb_core
    except ImportError:
        return None, None
    return getattr(usb_core, "USBError", None), getattr(usb_core, "USBTimeoutError", None)


def _is_timeout(exc: BaseException, usb_error, usb_timeout) -> bool:
    """Classify a receive exception as an expected timeout.

    PyUSB raises USBError for read timeouts. Persistent non-timeout USB errors
    must count toward the bad-device streak. Older pyusb builds may not expose a
    dedicated timeout class or errno, so a USBError without errno remains a
    timeout for compatibility.
    """
    if usb_timeout is not None and isinstance(exc, usb_timeout):
        return True
    if isinstance(exc, TimeoutError):
        return True
    if usb_error is not None and isinstance(exc, usb_error):
        code = getattr(exc, "errno", None)
        return code in (None, errno.ETIMEDOUT)
    return False


def iter_frames(dev, duration_s=None, rxd_decode=None, decoder=None, fcs_errors=False, *, bundle=None):
    """Yield ``(frame_bytes, decode_dict)`` from a live device.

    Scaffold pseudo-frames and short frames are dropped. FCS-error frames are
    dropped by default and passed through with ``decode["fcs_err"]`` when
    ``fcs_errors=True``. A streak of non-timeout RX errors raises RuntimeError
    so the operator replugs instead of silently retrying a wedged device.
    """
    usb_error, usb_timeout = _usb_error_types()
    if decoder is None:
        if rxd_decode is not None:
            decoder = rxd_decode
        else:
            bundle = bundle or driver.load_driver()
            decoder = driver.decoder_for(bundle, dev)
    deadline = (time.monotonic() + duration_s) if duration_s else None
    err_streak = 0
    while deadline is None or time.monotonic() < deadline:
        try:
            raw = bytes(dev.rx_read(timeout=RX_TIMEOUT_MS))
            err_streak = 0
        except Exception as exc:  # noqa: BLE001 - classified below.
            if _is_timeout(exc, usb_error, usb_timeout):
                continue
            err_streak += 1
            if err_streak >= RX_ERR_LIMIT:
                raise RuntimeError(
                    f"连续 {RX_ERR_LIMIT} 次 rx_read 异常，设备大概率处于坏状态"
                ) from None
            continue
        decoded = decoder(raw)
        if not decoded:
            continue
        frame = decoded.get("frame")
        if not frame or len(frame) < 10:
            continue
        if is_scaffold(frame):
            continue
        if decoded.get("fcs_err") and not fcs_errors:
            continue
        yield frame, decoded


def safe_replug(reason: str = "") -> None:
    """Print explicit recovery steps; never automatically resets the device."""
    print("=" * 60)
    print(f"探针设备不可用：{reason}")
    print("恢复步骤（一信道一进程，崩溃后必须重插，不得重试）：")
    print("  1. 拔下 MT7921AU USB 网卡")
    print("  2. 等待 3 秒（让 USB 总线与固件状态彻底复位）")
    print("  3. 重新插入（最好换一个 USB 口）")
    print("  4. 重新运行命令；不要在同一进程里继续调用设备")
    print("=" * 60)


__all__ = [
    "FIF_BIT_CLR",
    "FIF_BIT_SET",
    "RESET_MAX_ATTEMPTS",
    "RESET_RETRY_DELAY_S",
    "RFCR_DROP_FCSFAIL",
    "RX_ERR_LIMIT",
    "RX_TIMEOUT_MS",
    "SETTLE_MS",
    "UsbResetError",
    "disable_fcs_capture",
    "enable_fcs_capture",
    "iter_frames",
    "open_probe",
    "safe_replug",
    "tune",
]
