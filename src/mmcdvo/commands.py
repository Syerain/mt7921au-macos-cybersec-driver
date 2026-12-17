"""Command catalog and pure argv builders for the mmcdvo TUI.

Every frontend action is translated here into an explicit argv list of the
form ``[sys.executable, "-m", "mmcd", ...]``. The list is executed without a
shell, so quoting is never delegated to cmd.exe or /bin/sh. All builders are
pure functions: the same input always yields the same argv list.

A0 transmit safety lives in this module:

* The four transmit subcommands never receive ``--i-know-this-transmits``
  unless the caller explicitly passes ``confirm_transmit=True`` for a
  transmit-capable subcommand.
* The ``extra`` (附加参数) input is split with ``shlex`` and is never allowed
  to smuggle the transmit flag, including argparse-abbreviated prefixes.
  When the confirmation switch is on, the flag is appended exactly once by
  the builder and stripped from the extra tokens.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import sys
from dataclasses import dataclass

MMCD_MODULE = "mmcd"

SCAN_SOURCES = ("pcap", "live")
SCAN_BANDS = ("5GHz", "2.4GHz")
SCAN_WIDTHS = (20, 40, 80)
HOP_TARGET_MODES = ("mac", "fingerprint", "all")
HOP_SOURCES = ("pcap", "live")
HOP_BANDS = ("5GHz", "2.4GHz")
HOP_ALL_BANDS = ("all", "5GHz", "2.4GHz")

A0_SUBCOMMANDS = (
    "tuntaposx-check",
    "utun-check",
    "uplink-check",
    "bpf-write-probe",
    "bpf-srcmac-check",
    "bpf-loopback-check",
    "hoststack-check",
    "matrix",
    "self-test",
)

#: The four A0 subcommands that transmit frames when confirmed. The other
#: subcommands are read-only or offline and must never receive the transmit
#: flag, even if the confirmation switch is on.
A0_TRANSMIT_SUBCOMMANDS = (
    "bpf-write-probe",
    "bpf-srcmac-check",
    "bpf-loopback-check",
    "hoststack-check",
)

A0_IFACE_REQUIRED = ("bpf-write-probe", "bpf-srcmac-check", "bpf-loopback-check")
A0_IFACE_OPTIONAL = ("hoststack-check",)

A0_SUBCOMMAND_LABELS = {
    "tuntaposx-check": "tuntaposx-check（A0-1 只读）",
    "utun-check": "utun-check（A0-2 只读）",
    "uplink-check": "uplink-check（A0-7 只读）",
    "bpf-write-probe": "bpf-write-probe（A0-3 发帧）",
    "bpf-srcmac-check": "bpf-srcmac-check（A0-4 发帧）",
    "bpf-loopback-check": "bpf-loopback-check（A0-5 发帧）",
    "hoststack-check": "hoststack-check（A0-6 发帧）",
    "matrix": "matrix（A0 决策矩阵）",
    "self-test": "self-test（A0 离线自检）",
}

TRANSMIT_FLAG = "--i-know-this-transmits"

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
_IFACE_RE = re.compile(r"^[^\s-][^\s]*$")
_LIST_SPLIT_RE = re.compile(r"[,\s]+")


class CommandError(ValueError):
    """Raised when form input cannot be converted into a valid mmcd command."""


@dataclass(frozen=True)
class CommandPlan:
    """A fully resolved frontend action.

    ``argv`` is the exact list handed to the subprocess runner. ``mmcd_args``
    are the arguments after ``-m mmcd`` and are handy for previews and tests.
    """

    action: str
    argv: tuple[str, ...]
    mmcd_args: tuple[str, ...]
    label: str = ""
    mode: str = ""
    out_path: str | None = None
    transmits: bool = False
    transmit_capable: bool = False

    def display(self) -> str:
        """Human readable preview. Never used for execution."""
        return "python -m mmcd " + shlex.join(self.mmcd_args)


def _make_plan(
    action: str,
    mmcd_args: list[str],
    *,
    label: str,
    mode: str = "",
    out_path: str | None = None,
    transmits: bool = False,
    transmit_capable: bool = False,
) -> CommandPlan:
    args = tuple(str(part) for part in mmcd_args)
    argv = (sys.executable, "-m", MMCD_MODULE, *args)
    return CommandPlan(
        action=action,
        argv=argv,
        mmcd_args=args,
        label=label,
        mode=mode,
        out_path=out_path,
        transmits=transmits,
        transmit_capable=transmit_capable,
    )


def _text(value) -> str:
    return "" if value is None else str(value).strip()


def _out_value(out) -> str | None:
    """Return the raw --out value, or None when the field is empty.

    The path is passed through verbatim (no strip, no expansion) as required
    for user supplied output paths.
    """
    if out is None:
        return None
    text = str(out)
    if text == "":
        return None
    return text


def _choice(value, field: str, allowed) -> str:
    text = _text(value)
    if text not in allowed:
        raise CommandError(f"{field}必须是 {' / '.join(allowed)} 之一，当前为 {text!r}")
    return text


def _parse_int(value, field: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    text = _text(value)
    if text == "":
        raise CommandError(f"{field}不能为空")
    try:
        number = int(text, 10)
    except (TypeError, ValueError) as exc:
        raise CommandError(f"{field}必须是整数，当前为 {text!r}") from exc
    if minimum is not None and number < minimum:
        raise CommandError(f"{field}不能小于 {minimum}，当前为 {number}")
    if maximum is not None and number > maximum:
        raise CommandError(f"{field}不能大于 {maximum}，当前为 {number}")
    return number


def _parse_float(value, field: str, *, minimum: float | None = None) -> float:
    text = _text(value)
    if text == "":
        raise CommandError(f"{field}不能为空")
    try:
        number = float(text)
    except (TypeError, ValueError) as exc:
        raise CommandError(f"{field}必须是数字，当前为 {text!r}") from exc
    if number != number or number in (float("inf"), float("-inf")):
        raise CommandError(f"{field}必须是有限数字，当前为 {text!r}")
    if minimum is not None and number < minimum:
        raise CommandError(f"{field}不能小于 {minimum}，当前为 {number}")
    return number


def _format_float(number: float) -> str:
    return f"{number:g}"


def _require_text(value, field: str, message: str) -> str:
    text = _text(value)
    if not text:
        raise CommandError(message or f"{field}不能为空")
    return text


def _validate_mac(value, field: str) -> str:
    text = _text(value)
    if not text:
        raise CommandError(f"{field}不能为空")
    if not _MAC_RE.match(text):
        raise CommandError(f"{field}格式应为 xx:xx:xx:xx:xx:xx，当前为 {text!r}")
    return text


def _validate_iface(value, field: str) -> str:
    text = _text(value)
    if not text:
        raise CommandError(f"{field}不能为空")
    if not _IFACE_RE.match(text):
        raise CommandError(f"{field}不能包含空白，且不能以 - 开头，当前为 {text!r}")
    return text


def _parse_channels(value, field: str = "信道列表") -> list[int]:
    text = _require_text(value, field, f"{field}不能为空，例如 36,149,153,157")
    parts = [part for part in _LIST_SPLIT_RE.split(text) if part]
    if not parts:
        raise CommandError(f"{field}不能为空，例如 36,149,153,157")
    channels: list[int] = []
    for part in parts:
        channels.append(_parse_int(part, f"{field}中的信道", minimum=1))
    return channels


def _parse_hop_pcap_mapping(value) -> str:
    text = _require_text(
        value,
        "pcap 映射",
        "pcap 回放模式必须填写 pcap 映射，格式为 ch:path,ch:path",
    )
    items: list[str] = []
    for raw_item in text.split(","):
        item = raw_item.strip()
        if not item:
            raise CommandError("pcap 映射中存在空项，格式应为 ch:path,ch:path")
        if ":" not in item:
            raise CommandError(f"pcap 映射项缺少信道前缀：{item!r}，格式应为 ch:path")
        chan_text, path = item.split(":", 1)
        path = path.strip()
        if not path:
            raise CommandError(f"pcap 映射项缺少文件路径：{item!r}")
        channel = _parse_int(chan_text.strip(), "pcap 映射中的信道", minimum=1)
        items.append(f"{channel}:{path}")
    if not items:
        raise CommandError("pcap 映射不能为空，格式应为 ch:path,ch:path")
    return ",".join(items)


def split_path_list(value) -> list[str]:
    """Split a comma or whitespace separated list of paths.

    Single and double quotes group a path containing spaces. Backslashes are
    kept literally so Windows paths such as ``Z:\\tmp\\a.json`` survive the
    split unchanged. Commas and whitespace outside quotes are separators.
    """
    text = _text(value)
    if not text:
        return []
    items: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for char in text:
        if quote is not None:
            if char == quote:
                quote = None
            else:
                current.append(char)
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == "," or char.isspace():
            if current:
                items.append("".join(current))
                current = []
            continue
        current.append(char)
    if quote is not None:
        raise CommandError(f"路径列表中的引号未闭合：{text!r}")
    if current:
        items.append("".join(current))
    return items


def _looks_like_transmit_flag(token: str) -> bool:
    """Detect the transmit flag and argparse abbreviations of it."""
    name = token.split("=", 1)[0]
    return name.startswith("--i") and TRANSMIT_FLAG.startswith(name)


def _parse_extra_args(value, *, allow_transmit_flag: bool) -> list[str]:
    """Split 附加参数 with shlex and enforce the transmit-flag invariant."""
    text = _text(value)
    if not text:
        return []
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        raise CommandError(f"附加参数解析失败（shlex）：{exc}") from exc
    cleaned: list[str] = []
    for token in tokens:
        if not token:
            continue
        if _looks_like_transmit_flag(token):
            if not allow_transmit_flag:
                raise CommandError(
                    "附加参数不得包含 --i-know-this-transmits（或其缩写）；"
                    "只有显式打开“确认发送测试帧”开关才会追加该参数"
                )
            # The confirmation switch owns the flag; drop duplicates here.
            continue
        cleaned.append(token)
    return cleaned


# ---------------------------------------------------------------------------
# doctor / selftest
# ---------------------------------------------------------------------------


def build_doctor_plan(*, out=None) -> CommandPlan:
    """Build ``python -m mmcd doctor --json [--out PATH]``."""
    args = ["doctor", "--json"]
    out_value = _out_value(out)
    if out_value is not None:
        args += ["--out", out_value]
    return _make_plan("doctor", args, label="体检 doctor", mode="doctor", out_path=out_value)


def build_selftest_plan(*, out=None) -> CommandPlan:
    """Build ``python -m mmcd selftest [--out PATH]``."""
    args = ["selftest"]
    out_value = _out_value(out)
    if out_value is not None:
        args += ["--out", out_value]
    return _make_plan("selftest", args, label="离线自检 selftest", mode="selftest", out_path=out_value)


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


def build_scan_plan(
    *,
    source="pcap",
    pcap="",
    channel=157,
    band="5GHz",
    width=20,
    center="",
    duration=30.0,
    min_downlink=1,
    fcs_err=False,
    out=None,
) -> CommandPlan:
    """Build a ``mmcd scan`` command for pcap replay or live capture.

    pcap mode passes ``--pcap`` plus the channel/band/width/min-downlink
    selectors and omits live-only flags (``--center``, ``--duration``,
    ``--fcs-err``). live mode omits ``--pcap`` and passes the live flags.
    """
    src = _choice(source, "扫描数据源", SCAN_SOURCES)
    chan = _parse_int(channel, "信道", minimum=1)
    band_value = _choice(band, "频段", SCAN_BANDS)
    width_value = _parse_int(width, "带宽", minimum=1)
    if width_value not in SCAN_WIDTHS:
        raise CommandError(f"带宽必须是 {' / '.join(str(w) for w in SCAN_WIDTHS)} 之一，当前为 {width_value}")
    min_down = _parse_int(min_downlink, "最小下行帧数", minimum=0)

    args: list[str] = ["scan"]
    if src == "pcap":
        pcap_value = _require_text(pcap, "pcap 文件", "pcap 回放模式必须填写 pcap 文件路径")
        args += ["--pcap", pcap_value]
    else:
        duration_value = _parse_float(duration, "扫描时长（秒）", minimum=0.01)
        args += ["--duration", _format_float(duration_value)]
        center_text = _text(center)
        if center_text:
            center_value = _parse_int(center_text, "center", minimum=1)
            args += ["--center", str(center_value)]
        if bool(fcs_err):
            args.append("--fcs-err")
    args += [
        "--channel",
        str(chan),
        "--band",
        band_value,
        "--width",
        str(width_value),
        "--min-downlink",
        str(min_down),
    ]
    out_value = _out_value(out)
    if out_value is not None:
        args += ["--out", out_value]
    label = "扫描 scan（pcap 回放）" if src == "pcap" else "扫描 scan（live）"
    return _make_plan("scan", args, label=label, mode=src, out_path=out_value)


# ---------------------------------------------------------------------------
# hop
# ---------------------------------------------------------------------------


def build_hop_plan(
    *,
    target_mode="mac",
    mac="",
    source="live",
    pcap="",
    channels=None,
    band=None,
    dwell=2.0,
    rounds=None,
    out=None,
) -> CommandPlan:
    """Build a ``mmcd hop`` command for MAC, fingerprint or full-band search.

    pcap mode passes ``--pcap`` (mapping ``ch:path,ch:path``) and omits the
    live-only ``--channels`` / ``--dwell`` / ``--rounds`` flags. The full-band
    mode (``--all``) defaults to both bands, all control channels, one round and
    allows ``band="all"`` plus an empty channel list; the MAC/fingerprint modes
    keep their original defaults.
    """
    target = _choice(target_mode, "目标方式", HOP_TARGET_MODES)
    src = _choice(source, "跳频数据源", HOP_SOURCES)
    is_all = target == "all"

    if channels is None:
        channels = "" if is_all else "36,149,153,157,161,165"
    if band is None:
        band = "all" if is_all else "5GHz"
    if rounds is None:
        rounds = 1 if is_all else 5

    args: list[str] = ["hop"]
    if target == "mac":
        args += ["--mac", _validate_mac(mac, "目标 MAC")]
    elif target == "fingerprint":
        args += ["--fingerprint", "windows"]
    else:
        args += ["--all"]

    if src == "pcap":
        mapping = _parse_hop_pcap_mapping(pcap)
        if is_all:
            band_value = _choice(band, "频段", HOP_ALL_BANDS)
            if band_value != "all":
                args += ["--band", band_value]
        args += ["--pcap", mapping]
    else:
        dwell_value = _parse_float(dwell, "驻留秒数", minimum=0.01)
        rounds_value = _parse_int(rounds, "轮数", minimum=1)
        if is_all:
            band_value = _choice(band, "频段", HOP_ALL_BANDS)
            channels_text = _text(channels)
            if channels_text:
                chan_list = _parse_channels(channels_text, "信道列表")
                args += ["--channels", ",".join(str(c) for c in chan_list)]
            args += ["--band", band_value]
        else:
            chan_list = _parse_channels(channels, "信道列表")
            band_value = _choice(band, "频段", HOP_BANDS)
            args += ["--channels", ",".join(str(c) for c in chan_list)]
            args += ["--band", band_value]
        args += [
            "--dwell",
            _format_float(dwell_value),
            "--rounds",
            str(rounds_value),
        ]

    out_value = _out_value(out)
    if out_value is not None:
        args += ["--out", out_value]
    if is_all:
        label = "全频带设备扫描（pcap 映射）" if src == "pcap" else "全频带设备扫描（live）"
    else:
        label = "跳频 hop（pcap 映射）" if src == "pcap" else "跳频 hop（live）"
    return _make_plan("hop", args, label=label, mode=src, out_path=out_value)


# ---------------------------------------------------------------------------
# A0
# ---------------------------------------------------------------------------


def _a0_applicable_fields(subcommand: str) -> dict[str, bool]:
    """Return which A0 form fields are meaningful for a subcommand."""
    is_tx = subcommand in A0_TRANSMIT_SUBCOMMANDS
    return {
        "usb": subcommand in ("uplink-check", "matrix"),
        "create_probe": subcommand == "utun-check",
        "iface": subcommand in A0_IFACE_REQUIRED or subcommand in A0_IFACE_OPTIONAL,
        "iface_required": subcommand in A0_IFACE_REQUIRED,
        "witness_iface": is_tx,
        "count": is_tx,
        "spoof_mac": subcommand == "bpf-srcmac-check",
        "witness_src_mac": subcommand == "bpf-srcmac-check",
        "witness_count": subcommand == "bpf-write-probe",
        "skip_control": subcommand == "bpf-srcmac-check",
        "test_ip": subcommand == "hoststack-check",
        "skip_arp_cache_probe": subcommand == "hoststack-check",
        "direct_link": subcommand == "hoststack-check",
        "results": subcommand == "matrix",
        "extra": True,
        # A0 self-test prints JSON to stdout and has no --out option.
        "out": subcommand != "self-test",
    }


def build_a0_plan(
    *,
    subcommand="tuntaposx-check",
    usb=False,
    create_probe=False,
    iface="",
    witness_iface="",
    count="",
    spoof_mac="",
    witness_src_mac="",
    witness_count="",
    skip_control=False,
    test_ip="",
    skip_arp_cache_probe=False,
    direct_link=False,
    results="",
    extra="",
    out=None,
    confirm_transmit=False,
) -> CommandPlan:
    """Build a ``mmcd a0 <subcommand>`` command.

    Transmit commands only include ``--i-know-this-transmits`` when
    ``confirm_transmit`` is truthy *and* the selected subcommand is one of
    the four transmit subcommands. Fields that do not apply to the selected
    subcommand are ignored so stale form input cannot leak into argv.
    """
    sub = _choice(subcommand, "A0 子命令", A0_SUBCOMMANDS)
    applicable = _a0_applicable_fields(sub)
    is_tx = sub in A0_TRANSMIT_SUBCOMMANDS
    # Single source of truth for real transmission.
    emit_transmit_flag = bool(confirm_transmit and is_tx)

    args: list[str] = ["a0", sub]

    # Positional interface (required or optional depending on the subcommand).
    if applicable["iface"]:
        iface_text = _text(iface)
        if applicable["iface_required"]:
            iface_text = _validate_iface(iface_text, "接口名 (iface)")
        elif iface_text:
            iface_text = _validate_iface(iface_text, "接口名 (iface)")
        if iface_text:
            args.append(iface_text)

    if emit_transmit_flag:
        args.append(TRANSMIT_FLAG)

    if applicable["usb"] and bool(usb):
        args.append("--usb")
    if applicable["create_probe"] and bool(create_probe):
        args.append("--create-probe")

    if applicable["witness_iface"]:
        witness_text = _text(witness_iface)
        if witness_text:
            args += ["--witness-iface", _validate_iface(witness_text, "观察者接口 (--witness-iface)")]

    if applicable["count"]:
        count_text = _text(count)
        if count_text:
            args += ["--count", str(_parse_int(count_text, "发送帧数 (--count)", minimum=1))]

    if applicable["spoof_mac"]:
        spoof_text = _text(spoof_mac)
        if spoof_text:
            args += ["--spoof-mac", _validate_mac(spoof_text, "伪造源 MAC (--spoof-mac)")]

    if applicable["witness_src_mac"]:
        witness_mac_text = _text(witness_src_mac)
        if witness_mac_text:
            args += [
                "--witness-src-mac",
                _validate_mac(witness_mac_text, "观察者源 MAC (--witness-src-mac)"),
            ]

    if applicable["witness_count"]:
        witness_count_text = _text(witness_count)
        if witness_count_text:
            args += [
                "--witness-count",
                str(_parse_int(witness_count_text, "观察者计数 (--witness-count)", minimum=0)),
            ]

    if applicable["skip_control"] and bool(skip_control):
        args.append("--skip-control")

    if applicable["test_ip"]:
        test_ip_text = _text(test_ip)
        if test_ip_text:
            try:
                parsed_ip = ipaddress.IPv4Address(test_ip_text)
            except ValueError as exc:
                raise CommandError(f"测试 IP (--test-ip) 必须是合法 IPv4 地址，当前为 {test_ip_text!r}") from exc
            args += ["--test-ip", str(parsed_ip)]

    if applicable["skip_arp_cache_probe"] and bool(skip_arp_cache_probe):
        args.append("--skip-arp-cache-probe")
    if applicable["direct_link"] and bool(direct_link):
        args.append("--direct-link")

    if applicable["results"]:
        result_paths = split_path_list(results)
        if result_paths:
            args.append("--results")
            args.extend(result_paths)

    out_value = _out_value(out) if applicable["out"] else None
    if out_value is not None:
        args += ["--out", out_value]

    extra_tokens = _parse_extra_args(extra, allow_transmit_flag=emit_transmit_flag)
    args.extend(extra_tokens)

    mode = "self-test" if sub == "self-test" else sub
    label = f"A0 {sub}" + ("（真发帧已确认）" if emit_transmit_flag else "")
    return _make_plan(
        "a0",
        args,
        label=label,
        mode=mode,
        out_path=out_value,
        transmits=emit_transmit_flag,
        transmit_capable=is_tx,
    )


# ---------------------------------------------------------------------------
# no automatic sample prefill: runtime must default to live
# ---------------------------------------------------------------------------

# The synthetic capture in artifacts/selftest is regression material only. It
# must never be selected by default or pre-filled into a form, otherwise a
# user pressing F5 replays test data and can mistake it for a live capture.


__all__ = [
    "A0_IFACE_OPTIONAL",
    "A0_IFACE_REQUIRED",
    "A0_SUBCOMMAND_LABELS",
    "A0_SUBCOMMANDS",
    "A0_TRANSMIT_SUBCOMMANDS",
    "CommandError",
    "CommandPlan",
    "HOP_ALL_BANDS",
    "HOP_BANDS",
    "HOP_SOURCES",
    "HOP_TARGET_MODES",
    "SCAN_BANDS",
    "SCAN_SOURCES",
    "SCAN_WIDTHS",
    "TRANSMIT_FLAG",
    "build_a0_plan",
    "build_doctor_plan",
    "build_hop_plan",
    "build_scan_plan",
    "build_selftest_plan",
    "split_path_list",
]
