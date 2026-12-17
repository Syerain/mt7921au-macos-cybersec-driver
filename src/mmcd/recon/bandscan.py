"""Full-band channel-hopping device discovery.

Unlike ``hop --mac`` and ``hop --fingerprint`` (single-target search), this mode
dwells on every 20 MHz control channel in the selected band(s) and lists the APs,
associated clients and relay-only addresses observed in each dwell window. It
reuses the single-channel ``Scanner`` so device classification is identical to
``mmcd scan``.

Outputs are per-channel reports plus top-level ``devices``, ``present_channels``
and ``summary``. A channel is ``present`` when at least one AP, associated client
or relay-only address is observed; ``absent`` only means nothing was observed in
that dwell window and never proves a channel is physically empty.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

from ..protocol import ieee80211 as ie
from ..radio import device
from . import scanner as scanner_mod
from .scanner import Scanner

ALL_BANDS = ("2.4GHz", "5GHz")

#: All 20 MHz control channels the target MT7921AU driver accepts. 5 GHz
#: includes DFS (52-64, 100-144) and the 169/173/177 tail; a channel that the
#: firmware rejects is recorded as ``tune_rejected`` instead of aborting the
#: sweep. Use --channels to restrict the sweep on a given deployment.
BAND_CHANNELS = {
    "2.4GHz": tuple(range(1, 15)),
    "5GHz": tuple(range(36, 65, 4)) + tuple(range(100, 145, 4)) + tuple(range(149, 178, 4)),
}


def channels_for_band(band: str) -> tuple[int, ...]:
    """Return the full 20 MHz control-channel list for one band."""
    if band not in BAND_CHANNELS:
        raise ValueError(f"不支持的全频带扫描频段 {band!r}；可选 2.4GHz 或 5GHz")
    return BAND_CHANNELS[band]


def channel_band(channel: int) -> str | None:
    """Map a control channel to its band, or None when unsupported."""
    try:
        ch = int(channel)
    except (TypeError, ValueError):
        return None
    for band, channels in BAND_CHANNELS.items():
        if ch in channels:
            return band
    return None


def _present(entry) -> bool:
    return bool(entry["aps"] or entry["clients"] or entry["relay_only"])


def _entry_from_scan_report(report, band, channel, *, error=None):
    meta = report["meta"]
    entry = {
        "band": band,
        "channel": channel,
        "aps": report["aps"],
        "clients": report["clients"],
        "relay_only": report["relay_only"],
        "frames": meta["total_frames"],
        "fcs_err_frames": meta["fcs_err_frames"],
        "duration_s": meta["duration_s"],
        "error": error,
    }
    if error and not (entry["aps"] or entry["clients"] or entry["relay_only"]):
        entry["verdict"] = "error"
    else:
        entry["verdict"] = "present" if _present(entry) else "absent"
    return entry


def _scan_entry(dev, scanner, band, channel, dwell_s):
    """Dwell once on one channel and feed the shared Scanner."""
    started = datetime.now().astimezone().isoformat(timespec="seconds")
    t0 = time.monotonic()
    frames = 0
    for frame, decoded in device.iter_frames(dev, duration_s=dwell_s, fcs_errors=False):
        record = {
            "rssi": decoded.get("rssi"),
            "channel": decoded.get("channel"),
            "ts": time.time(),
            "fcs_err": bool(decoded.get("fcs_err")),
        }
        kind = ie.frame_kind(frame)
        if kind and kind[0] == ie.FTYPE_MGMT:
            record.update(ie.parse_mgmt_meta(frame))
        scanner.feed(frame, record)
        frames += 1
    return started, max(time.monotonic() - t0, 0.0), frames


def scan_live(channels_by_band, dwell_s, rounds, hop_log, *, config=None):
    """Open the adapter once and sweep channels, returning per-channel entries."""
    for band in channels_by_band:
        device.validate_scan_band_width(band, 20)
    scanners = {
        (band, ch): Scanner()
        for band, channels in channels_by_band.items()
        for ch in channels
    }
    state = {
        key: {"started_at": "", "duration_s": 0.0, "error": None}
        for key in scanners
    }
    t0 = time.monotonic()
    with device.open_probe(config=config) as dev:
        for rnd in range(1, rounds + 1):
            for band, channels in channels_by_band.items():
                for ch in channels:
                    st = state[(band, ch)]
                    scanner = scanners[(band, ch)]
                    tmark = time.monotonic() - t0
                    try:
                        device.tune(dev, band, ch, 20)
                    except ValueError as exc:
                        st["error"] = str(exc)
                        hop_log.append({
                            "t_s": round(tmark, 3),
                            "round": rnd,
                            "band": band,
                            "ch": ch,
                            "event": "tune_rejected",
                            "err": str(exc),
                        })
                        continue
                    started, elapsed, frames = _scan_entry(
                        dev, scanner, band, ch, dwell_s
                    )
                    if not st["started_at"]:
                        st["started_at"] = started
                    st["duration_s"] += elapsed
                    st["error"] = None
                    hop_log.append({
                        "t_s": round(tmark, 3),
                        "round": rnd,
                        "band": band,
                        "ch": ch,
                        "event": "tuned",
                        "settle_ms": device.SETTLE_MS,
                        "dwell_s": dwell_s,
                        "frames": frames,
                        "total_frames": scanner.total,
                    })

    entries = []
    for (band, ch), scanner in scanners.items():
        st = state[(band, ch)]
        report = scanner.report(
            ch, band, 20, st["started_at"], st["duration_s"], min_down=1
        )
        entries.append(
            _entry_from_scan_report(report, band, ch, error=st["error"])
        )
    return entries


def scan_pcap(chan_pcaps, hop_log):
    """Replay one pcap per channel into per-channel device reports."""
    entries = []
    t0 = time.monotonic()
    for ch, path in sorted(chan_pcaps.items()):
        band = channel_band(ch)
        if band is None:
            raise ValueError(f"pcap 映射中的信道 {ch} 不属于 2.4GHz 或 5GHz")
        hop_log.append({
            "t_s": round(time.monotonic() - t0, 3),
            "round": 1,
            "band": band,
            "ch": ch,
            "event": "replay",
            "src": path,
        })
        report = scanner_mod.scan_pcap(path, channel=ch, band=band, width=20)
        entries.append(_entry_from_scan_report(report, band, ch))
    return entries


def build_report(entries, bands, channels, rounds, dwell_s, hop_log, *, mode="all"):
    """Build the full-band device-discovery JSON document."""
    per_channel = sorted(
        entries, key=lambda item: (ALL_BANDS.index(item["band"]), item["channel"])
    )
    devices = {"aps": [], "clients": [], "relay_only": []}
    for entry in per_channel:
        for ap in entry["aps"]:
            # An AP tuned on an adjacent/overlapping channel can carry a
            # different channel in its beacon. Keep the observed dwell channel
            # in ``channel`` and preserve the advertised value separately.
            item = dict(ap)
            reported = item.get("channel")
            item["band"] = entry["band"]
            item["channel"] = entry["channel"]
            item["observed_channel"] = entry["channel"]
            item["reported_channel"] = reported
            devices["aps"].append(item)
        for client in entry["clients"]:
            devices["clients"].append(
                {**client, "band": entry["band"], "channel": entry["channel"]}
            )
        for relay in entry["relay_only"]:
            devices["relay_only"].append(
                {**relay, "band": entry["band"], "channel": entry["channel"]}
            )

    present_channels = [
        {
            "band": entry["band"],
            "channel": entry["channel"],
            "aps": len(entry["aps"]),
            "clients": len(entry["clients"]),
            "relay_only": len(entry["relay_only"]),
        }
        for entry in per_channel
        if entry["verdict"] == "present"
    ]
    summary = {
        "bands": list(bands),
        "channels_scanned": len(per_channel),
        "channels_present": sum(1 for e in per_channel if e["verdict"] == "present"),
        "channels_absent": sum(1 for e in per_channel if e["verdict"] == "absent"),
        "channels_error": sum(1 for e in per_channel if e["verdict"] == "error"),
        "frames": sum(e["frames"] for e in per_channel),
        "aps": len(devices["aps"]),
        "clients": len(devices["clients"]),
        "relay_only": len(devices["relay_only"]),
    }
    channels_by_band = {}
    for band in bands:
        channels_by_band[band] = [
            entry["channel"] for entry in per_channel if entry["band"] == band
        ]
    return {
        "meta": {
            "target": "all",
            "mode": mode,
            "bands": list(bands),
            "channels": list(channels),
            "channels_by_band": channels_by_band,
            "rounds": rounds,
            "dwell_s": dwell_s,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
        "per_channel": per_channel,
        "devices": devices,
        "present_channels": present_channels,
        "summary": summary,
        "conclusion": {
            "most_likely_channel": None,
            "confidence": "none",
            "note": (
                "全频带设备扫描：present 表示该驻留窗内存在 AP、已关联客户端或 relay_only 地址；"
                "absent 仅表示该窗口未捕获，不证明信道外无设备；"
                "5GHz 宽信道或重叠信道可能在不同信道重复出现同一设备。"
            ),
        },
        "hop_log": hop_log,
    }


__all__ = [
    "ALL_BANDS",
    "BAND_CHANNELS",
    "build_report",
    "channel_band",
    "channels_for_band",
    "scan_live",
    "scan_pcap",
]
