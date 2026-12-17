"""``mmcd hop``: channel-hopping MAC, Windows-fingerprint or full-band device search."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from ..errors import MmcdError
from ..radio import device
from ..recon import bandscan, hop
from ._io import configure_stdout, emit_json
from ._options import add_runtime_options, build_config

DESCRIPTION = "跳频设备搜寻（按 MAC、Windows 指纹或全频带设备）"
DEFAULT_CHANNELS = "36,149,153,157,161,165"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--mac", help="目标 MAC（模式 A）")
    group.add_argument("--fingerprint", choices=["windows"], help="指纹模式（模式 B）")
    group.add_argument(
        "--all",
        "--all-devices",
        "--devices",
        dest="all_devices",
        action="store_true",
        help="全频带设备扫描（模式 C）：逐信道列出 AP、已关联客户端与 relay_only",
    )
    parser.add_argument(
        "--pcap",
        help='离线回放："ch:path,ch:path"（优先于 live；--all 同样可用）',
    )
    parser.add_argument(
        "--channels",
        default=None,
        help=(
            "逗号分隔信道；--all 省略时扫描所选频段全部 20MHz 控制信道，"
            "其余模式默认 " + DEFAULT_CHANNELS
        ),
    )
    parser.add_argument(
        "--band",
        default=None,
        choices=["2.4GHz", "5GHz", "all"],
        help="频段；--all 默认 all（2.4GHz 与 5GHz），其余模式默认 5GHz；--band all 仅用于 --all",
    )
    parser.add_argument("--dwell", type=float, default=2.0, help="每信道驻留秒数")
    parser.add_argument(
        "--rounds",
        type=int,
        default=None,
        help="每信道轮次；--all 默认 1，其余模式默认 5",
    )
    parser.add_argument("--out", help="输出 JSON 路径（默认 stdout）")
    add_runtime_options(parser)


def build_parser(prog: str = "mmcd hop") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description=DESCRIPTION)
    add_arguments(parser)
    return parser


def add_parser(subparsers) -> argparse.ArgumentParser:
    parser = subparsers.add_parser("hop", help=DESCRIPTION, description=DESCRIPTION)
    add_arguments(parser)
    parser.set_defaults(func=run)
    return parser


def _parse_channels(text):
    return [int(c) for c in text.split(",") if c.strip()]


def _parse_pcap_map(text):
    chan_pcaps = {}
    for item in text.split(","):
        ch_s, path = item.split(":", 1)
        chan_pcaps[int(ch_s)] = path
    return chan_pcaps


def _run_all(args, hop_log):
    """Run full-band device discovery and return the report."""
    if args.band in (None, "all"):
        bands = list(bandscan.ALL_BANDS)
    else:
        bands = [args.band]

    if args.pcap:
        try:
            chan_pcaps = _parse_pcap_map(args.pcap)
        except ValueError as exc:
            raise ValueError(f"--pcap 格式应为 ch:path,ch:path: {exc}") from exc
        for ch in chan_pcaps:
            band = bandscan.channel_band(ch)
            if band is None:
                raise ValueError(f"pcap 映射中的信道 {ch} 不属于 2.4GHz 或 5GHz")
            if band not in bands:
                raise ValueError(f"pcap 映射中的信道 {ch} 不属于所选频段 {bands}")
        entries = bandscan.scan_pcap(chan_pcaps, hop_log)
        channels = sorted(chan_pcaps)
        rounds = 1
        dwell = 0.0
    else:
        if args.channels is not None:
            try:
                channels = sorted(set(_parse_channels(args.channels)))
            except ValueError as exc:
                raise ValueError("--channels 必须是逗号分隔的整数") from exc
            if not channels:
                raise ValueError("--channels 不能为空")
            for ch in channels:
                band = bandscan.channel_band(ch)
                if band is None:
                    raise ValueError(f"信道 {ch} 不属于 2.4GHz 或 5GHz")
                if band not in bands:
                    raise ValueError(f"信道 {ch} 不属于所选频段 {bands}")
            channels_by_band = {
                band: [ch for ch in channels if bandscan.channel_band(ch) == band]
                for band in bands
            }
        else:
            channels_by_band = {
                band: list(bandscan.channels_for_band(band)) for band in bands
            }
            channels = [
                ch for band in bands for ch in channels_by_band[band]
            ]
        rounds = 1 if args.rounds is None else args.rounds
        if rounds < 1:
            raise ValueError("--rounds 必须 >= 1")
        if args.dwell <= 0:
            raise ValueError("--dwell 必须 > 0")
        try:
            config = build_config(args)
        except MmcdError:
            raise
        entries = bandscan.scan_live(
            channels_by_band, args.dwell, rounds, hop_log, config=config
        )
        dwell = args.dwell
    return bandscan.build_report(entries, bands, channels, rounds, dwell, hop_log)


def run(args) -> int:
    all_mode = bool(getattr(args, "all_devices", False))
    hop_log: list[dict] = []

    if all_mode:
        try:
            report = _run_all(args, hop_log)
        except RuntimeError as exc:
            device.safe_replug(str(exc))
            return 2
        except MmcdError as exc:
            print(f"mmcd hop: {exc}", file=sys.stderr)
            return 2
        except (OSError, ValueError) as exc:
            print(f"mmcd hop: {exc}", file=sys.stderr)
            return 2
    else:
        if args.band == "all":
            print("mmcd hop: --band all 仅用于 --all 全频带设备扫描", file=sys.stderr)
            return 2
        band = args.band or "5GHz"
        target = (args.mac or "").lower()
        if args.pcap:
            try:
                chan_pcaps = _parse_pcap_map(args.pcap)
            except ValueError as exc:
                print(f"mmcd hop: --pcap 格式应为 ch:path,ch:path: {exc}", file=sys.stderr)
                return 2
            try:
                agg = hop.hop_pcap(target, args.fingerprint, chan_pcaps, hop_log)
            except (OSError, ValueError) as exc:
                print(f"mmcd hop: {exc}", file=sys.stderr)
                return 2
            channels = sorted(chan_pcaps)
            dwell = 0.0
            rounds = 1
        else:
            channels_text = (
                args.channels if args.channels is not None else DEFAULT_CHANNELS
            )
            try:
                channels = _parse_channels(channels_text)
            except ValueError:
                print("mmcd hop: --channels 必须是逗号分隔的整数", file=sys.stderr)
                return 2
            rounds = 5 if args.rounds is None else args.rounds
            try:
                config = build_config(args)
                agg = hop.hop_live(
                    target,
                    args.fingerprint,
                    channels,
                    args.dwell,
                    rounds,
                    hop_log,
                    band=band,
                    config=config,
                )
            except RuntimeError as exc:
                device.safe_replug(str(exc))
                return 2
            except MmcdError as exc:
                print(f"mmcd hop: {exc}", file=sys.stderr)
                return 2
            dwell = args.dwell

        per_channel, conclusion = hop.conclude(agg, target, args.fingerprint)
        report = {
            "meta": {
                "target": target or f"fingerprint:{args.fingerprint}",
                "rounds": rounds,
                "dwell_s": dwell,
                "channels": channels,
                "generated_at": datetime.now(timezone.utc).isoformat(),
            },
            "per_channel": per_channel,
            "conclusion": conclusion,
            "hop_log": hop_log,
        }

    try:
        emit_json(report, args.out)
    except OSError as exc:
        print(f"mmcd hop: 写入 {args.out} 失败: {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv=None) -> int:
    configure_stdout()
    args = build_parser().parse_args(argv)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
