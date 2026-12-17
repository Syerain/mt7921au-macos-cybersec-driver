"""Channel-hopping device search for MAC and Windows-fingerprint modes.

Verdicts and thresholds are preserved from the accepted stage-2/3 behaviour:
``PRESENT_MIN_HITS = 3``; fingerprint candidates need score >= 4 and TA/RA
presence; ``absent`` never claims a device is not present in the physical sense.
"""

from __future__ import annotations

import statistics
import time

from ..protocol import evidence as ev
from ..protocol import ieee80211 as ie
from ..protocol import pcap as pcap_io
from ..radio import device

PRESENT_MIN_HITS = 3


def mac_hit(frame, target):
    """Return the matched role ``ra``/``ta``/``addr3`` for a target MAC, or None."""
    roles = ie.addr_roles(frame)
    if not roles:
        return None
    ta, ra, a3 = roles
    if ra == target:
        return "ra"
    if ta == target:
        return "ta"
    if a3 == target:
        return "addr3"
    return None


def windows_frame_evidence(frame):
    """Extract Windows evidence for one frame, attributed to its STA.

    Uplink evidence belongs to TA, downlink evidence to RA. Only uplink items
    score in ``windows_score``; role counts come from TA/RA separately.
    """
    kind = ie.frame_kind(frame)
    if not kind or kind[0] != ie.FTYPE_DATA:
        return []
    ta, ra, _a3 = ie.addr_roles(frame) or (None, None, None)
    uplink = bool(kind[2]) and not kind[3]
    owner = ta if uplink else ra
    if not owner or ie.is_multicast(owner):
        return []
    out = []
    for item in ev.frame_ip_evidence(frame):
        item["owner"] = owner
        out.append((owner, item))
    return out


class WinCandidates:
    """Aggregate Windows candidates per channel.

    Scores come only from uplink evidence; presence comes from TA/RA counts.
    """

    def __init__(self):
        self.cands = {}

    def note_role(self, frame, rssi=None):
        roles = ie.addr_roles(frame)
        if not roles:
            return
        ta, ra, _ = roles
        for mac, which in ((ta, "ta"), (ra, "ra")):
            if mac and not ie.is_multicast(mac):
                cand = self.cands.setdefault(
                    mac,
                    {"ta": 0, "ra": 0, "rssis": [], "tags": set(), "score": 0},
                )
                cand[which] += 1
                if rssi is not None:
                    cand["rssis"].append(rssi)

    def note_evidence(self, frame):
        hits = 0
        for owner, item in windows_frame_evidence(frame):
            cand = self.cands.get(owner)
            if cand is None:
                continue
            tags = ev.windows_evidence_tags(item)
            if tags:
                cand["tags"].update(tags)
                cand["score"] = max(cand["score"], ev.score_tags(cand["tags"]))
                hits += 1
        return hits

    def report(self):
        out = []
        for mac, cand in self.cands.items():
            if cand["score"] >= 4 and (cand["ta"] + cand["ra"]) > 0:
                out.append({
                    "mac": mac,
                    "score": cand["score"],
                    "evidence": sorted(cand["tags"]),
                    "ta": cand["ta"],
                    "ra": cand["ra"],
                    "rssi_mean": (round(statistics.fmean(cand["rssis"]), 1)
                                  if cand["rssis"] else None),
                })
        return sorted(out, key=lambda item: (-item["score"], -(item["ta"] + item["ra"])))


def _blank_ch():
    return {
        "hits": 0,
        "rssis": [],
        "roles": {"ra": 0, "ta": 0, "addr3": 0},
        "first_s": None,
        "last_s": None,
        "win_scores": [],
        "win": WinCandidates(),
    }


def hop_live(target_mac, fingerprint, channels, dwell_s, rounds, hop_log, band="5GHz", *, config=None):
    """Dwell on each channel in turn using the shared live RX path."""
    device.validate_scan_band_width(band, 20)
    agg = {ch: _blank_ch() for ch in channels}
    t0 = time.monotonic()

    with device.open_probe(config=config) as dev:
        for rnd in range(1, rounds + 1):
            for ch in channels:
                tmark = time.monotonic() - t0
                try:
                    device.tune(dev, band, ch, 20)
                except ValueError as exc:
                    hop_log.append({
                        "t_s": round(tmark, 3),
                        "round": rnd,
                        "ch": ch,
                        "event": "tune_rejected",
                        "err": str(exc),
                    })
                    continue
                tune_done = time.monotonic() - t0
                entry = agg[ch]
                hits_this = 0
                for frame, decoded in device.iter_frames(dev, duration_s=dwell_s, fcs_errors=False):
                    now = time.monotonic() - t0
                    hit = None
                    if target_mac:
                        role = mac_hit(frame, target_mac)
                        if role:
                            entry["roles"][role] += 1
                            hit = role
                    elif fingerprint == "windows":
                        entry["win"].note_role(frame, decoded.get("rssi"))
                        ev_hits = entry["win"].note_evidence(frame)
                        if ev_hits:
                            hit = "fingerprint"
                            entry["win_scores"].extend([1] * ev_hits)
                    if hit:
                        entry["hits"] += 1
                        hits_this += 1
                        if decoded.get("rssi") is not None:
                            entry["rssis"].append(decoded["rssi"])
                        if entry["first_s"] is None:
                            entry["first_s"] = round(now, 3)
                        entry["last_s"] = round(now, 3)
                hop_log.append({
                    "t_s": round(tune_done, 3),
                    "round": rnd,
                    "ch": ch,
                    "event": "tuned",
                    "settle_ms": device.SETTLE_MS,
                    "dwell_s": dwell_s,
                    "hits": hits_this,
                })
    return agg


def hop_pcap(target_mac, fingerprint, chan_pcaps, hop_log):
    agg = {ch: _blank_ch() for ch in chan_pcaps}
    t0 = time.monotonic()
    for rnd_pass in (1,):
        for ch, path in chan_pcaps.items():
            hop_log.append({
                "t_s": round(time.monotonic() - t0, 3),
                "round": rnd_pass,
                "ch": ch,
                "event": "replay",
                "src": path,
            })
            base = None
            for frame, meta in pcap_io.iter_pcap(path, fcs_errors=True):
                if meta.get("fcs_err"):
                    continue
                ts = meta.get("ts") or 0.0
                if base is None:
                    base = ts
                rel = ts - base
                hit = None
                if target_mac:
                    role = mac_hit(frame, target_mac)
                    if role:
                        agg[ch]["roles"][role] += 1
                        hit = role
                elif fingerprint == "windows":
                    agg[ch]["win"].note_role(frame, meta.get("rssi"))
                    ev_hits = agg[ch]["win"].note_evidence(frame)
                    if ev_hits:
                        hit = "fingerprint"
                        agg[ch]["win_scores"].extend([1] * ev_hits)
                if hit:
                    agg[ch]["hits"] += 1
                    if meta.get("rssi") is not None:
                        agg[ch]["rssis"].append(meta["rssi"])
                    if agg[ch]["first_s"] is None:
                        agg[ch]["first_s"] = round(rel, 3)
                    agg[ch]["last_s"] = round(rel, 3)
    return agg


def conclude(agg, target, fingerprint):
    """Turn per-channel aggregates into ``per_channel`` entries and a conclusion."""
    per_channel = []
    for ch, entry in agg.items():
        if fingerprint:
            cands = entry["win"].report()
            verdict = "present" if cands else ("relay_only" if entry["hits"] > 0 else "absent")
            out = {
                "channel": ch,
                "hits": entry["hits"],
                "candidates": cands,
                "verdict": verdict,
            }
            if entry["rssis"]:
                out["rssi_mean"] = round(statistics.fmean(entry["rssis"]), 1)
                out["rssi_max"] = max(entry["rssis"])
            per_channel.append(out)
            continue

        ta_ta = entry["roles"]["ta"] + entry["roles"]["ra"]
        if entry["hits"] >= PRESENT_MIN_HITS and ta_ta > 0:
            verdict = "present"
        elif entry["hits"] > 0:
            verdict = "relay_only"
        else:
            verdict = "absent"
        out = {
            "channel": ch,
            "hits": entry["hits"],
            "rssi_mean": round(statistics.fmean(entry["rssis"]), 1) if entry["rssis"] else None,
            "rssi_max": max(entry["rssis"]) if entry["rssis"] else None,
            "roles": entry["roles"],
        }
        if entry["first_s"] is not None:
            out["first_seen_s"] = entry["first_s"]
            out["last_seen_s"] = entry["last_s"]
        out["verdict"] = verdict
        per_channel.append(out)

    caveat = (
        "上行捕获率 26-76%；'absent' 指未在驻留窗内作为 TA/RA 出现，"
        "仅 addr3 中继不计入 present"
    )
    if fingerprint:
        present = [item for item in per_channel if item["verdict"] == "present"]
        conclusion = {
            "most_likely_channel": None,
            "confidence": "none",
            "note": f"未发现 Windows 候选（{caveat}）",
        }
        if present:
            best = max(
                present,
                key=lambda item: (
                    item["candidates"][0]["score"],
                    item["candidates"][0]["ta"] + item["candidates"][0]["ra"],
                ),
            )
            confidence = (
                "high"
                if best["candidates"][0]["score"] >= 6 and len(present) == 1
                else "medium"
            )
            conclusion = {
                "most_likely_channel": best["channel"],
                "confidence": confidence,
                "note": (
                    f"ch{best['channel']} 候选 {best['candidates'][0]['mac']} "
                    f"(score={best['candidates'][0]['score']}, "
                    f"{best['candidates'][0]['evidence']})"
                ),
            }
        return per_channel, conclusion

    present = [item for item in per_channel if item["verdict"] == "present"]
    conclusion = {
        "most_likely_channel": None,
        "confidence": "none",
        "note": f"目标未在任何信道作为 TA/RA 出现（{caveat}）",
    }
    if present:
        best = max(present, key=lambda item: (item["hits"], item["rssi_max"] or -999))
        total_hits = sum(item["hits"] for item in present)
        confidence = (
            "high"
            if best["hits"] >= 0.7 * total_hits and best["hits"] >= 10
            else "medium"
        )
        others = [item["channel"] for item in present if item["channel"] != best["channel"]]
        note = f"命中集中于 ch{best['channel']}"
        if others:
            note += f"，其余仅 {sorted(others)} 弱命中"
        conclusion = {
            "most_likely_channel": best["channel"],
            "confidence": confidence,
            "note": note,
        }
    return per_channel, conclusion
