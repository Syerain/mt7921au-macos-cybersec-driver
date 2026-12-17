"""Single-channel client scanner with live and pcap replay backends.

Association proof criteria are unchanged:

1. Required: unicast downlink with A1 = client MAC, A2 = BSSID, FromDS=1/ToDS=0.
2. Bonus: uplink with A2 = client MAC, ToDS=1.
3. Bonus: AssocReq/AssocResp metadata (SSID, AID, capability sets).
4. Excluded: devices seen only as address 3, reported as ``relay_only``.

FCS-error frames are counted but never aggregated into identity, fingerprint,
capability, or DHCP tables.
"""

from __future__ import annotations

import contextlib
import statistics
import struct
import time
from collections import defaultdict
from datetime import datetime, timezone

from ..protocol import evidence as ev
from ..protocol import ieee80211 as ie
from ..protocol import pcap as pcap_io
from ..protocol.badframes import BadFrameWriter
from ..radio import device

# Backwards-compatible name for callers that imported chanscan.mgmt_meta.
mgmt_meta = ie.parse_mgmt_meta


class Client:
    __slots__ = (
        "mac", "bssid", "down", "up", "rssi", "ttls", "tids", "amsdu",
        "ports", "win_scores", "ssid", "aid", "proofs", "caps", "dhcp",
    )

    def __init__(self, mac, bssid):
        self.mac = mac
        self.bssid = bssid
        self.down = 0
        self.up = 0
        self.rssi = []
        self.ttls = set()
        self.tids = set()
        self.amsdu = False
        self.ports = defaultdict(int)
        self.win_scores = []
        self.ssid = None
        self.aid = None
        self.proofs = set()
        self.caps = {}
        self.dhcp = []


class Ap:
    __slots__ = ("bssid", "beacons", "rssi", "ssid", "channel")

    def __init__(self, bssid):
        self.bssid = bssid
        self.beacons = 0
        self.rssi = []
        self.ssid = None
        self.channel = None


class Scanner:
    """Aggregate per-frame observations into the accepted JSON report shape."""

    def __init__(self):
        self.aps = {}
        self.clients = {}
        self.addr3_only = defaultdict(int)
        self.seen_ra_ta = set()
        self.total = 0
        self.fcs_err_frames = 0

    def feed(self, frame, meta):
        self.total += 1
        if meta.get("fcs_err"):
            self.fcs_err_frames += 1
            return
        kind = ie.frame_kind(frame)
        if not kind:
            return
        ftype, sub, to_ds, from_ds = kind
        roles = ie.addr_roles(frame)
        if not roles:
            return
        ta, ra, a3 = roles
        rssi = meta.get("rssi")

        if ra:
            self.seen_ra_ta.add(ra)
        if ta:
            self.seen_ra_ta.add(ta)

        if ftype == ie.FTYPE_MGMT and sub in (5, 8) and a3:
            ap = self.aps.setdefault(a3, Ap(a3))
            if sub == 8:
                ap.beacons += 1
            if rssi is not None:
                ap.rssi.append(rssi)
            if meta.get("ssid"):
                ap.ssid = meta["ssid"]
            if meta.get("channel"):
                ap.channel = meta["channel"]

        if ftype == ie.FTYPE_MGMT and sub in (0, 2):
            cli = self.clients.get(ta)
            if cli is None and ra and ra in self.aps:
                cli = self._client(ta, ra)
            if cli:
                cli.proofs.add("assoc_req")
                if meta.get("ssid"):
                    cli.ssid = meta["ssid"]
                self._merge_caps(cli, frame)
        elif ftype == ie.FTYPE_MGMT and sub == 4 and ta and not ie.is_multicast(ta):
            cli = self.clients.get(ta)
            if cli is not None:
                self._merge_caps(cli, frame)

        if ftype == ie.FTYPE_MGMT and sub in (1, 3):
            if ra and not ie.is_multicast(ra):
                cli = self._client(ra, ta)
                cli.proofs.add("assoc_resp")
                if meta.get("aid") is not None:
                    cli.aid = meta["aid"]
                if meta.get("ssid"):
                    cli.ssid = meta["ssid"]

        if ftype != ie.FTYPE_DATA:
            return

        qos = bool(sub & 0x08)
        if qos:
            off = 30 if (to_ds and from_ds) else 24
            if len(frame) >= off + 2:
                self._tid(frame, off, to_ds, from_ds, ta, ra)

        if from_ds and not to_ds and ra and not ie.is_multicast(ra) and ta:
            cli = self._client(ra, ta)
            cli.down += 1
            cli.proofs.add("unicast_downlink")
            if rssi is not None:
                cli.rssi.append(rssi)
            self._evidence(frame, cli)
        elif to_ds and ta and not ie.is_multicast(ta):
            cli = self.clients.get(ta)
            if cli is not None:
                cli.up += 1
                if rssi is not None:
                    cli.rssi.append(rssi)
                self._evidence(frame, cli)

        if a3 and not ie.is_multicast(a3):
            self.addr3_only[a3] += 1

    def _tid(self, frame, off, to_ds, from_ds, ta, ra):
        tid = struct.unpack_from("<H", frame, off)[0] & 0xF
        if to_ds and ta and ta in self.clients:
            self.clients[ta].tids.add(tid)
        elif from_ds and ra and ra in self.clients:
            self.clients[ra].tids.add(tid)

    def _evidence(self, frame, cli):
        if ie.is_amsdu(frame):
            cli.amsdu = True
        for item in ev.frame_ip_evidence(frame):
            if item.get("uplink") and item.get("ttl") is not None:
                cli.ttls.add(item["ttl"])
            if item.get("port"):
                cli.ports[f"{item.get('proto', 'IP')}/{item['port']}"] += 1
            if item.get("dhcp_type") and item["dhcp_type"] not in cli.dhcp:
                cli.dhcp.append(item["dhcp_type"])
            cli.win_scores.append(ev.windows_score(item))

    def _merge_caps(self, cli, frame):
        for key, value in ie.mgmt_caps(frame).items():
            if value:
                cli.caps[key] = True

    def _client(self, mac, bssid):
        cli = self.clients.get(mac)
        if cli is None:
            cli = self.clients[mac] = Client(mac, bssid)
        return cli

    def report(self, channel, band, width, started_at, duration_s, min_down=1):
        clients = []
        for c in sorted(self.clients.values(), key=lambda c: -c.down):
            if c.down < min_down:
                continue
            if "unicast_downlink" not in c.proofs and "assoc_resp" not in c.proofs:
                continue
            clients.append({
                "mac": c.mac,
                "associated_to": c.bssid,
                "association_proof": sorted(c.proofs),
                "downlink_frames": c.down,
                "uplink_frames": c.up,
                "rssi_mean": round(statistics.fmean(c.rssi), 1) if c.rssi else None,
                "rssi_max": max(c.rssi) if c.rssi else None,
                "ttl_set": sorted(c.ttls),
                "is_windows": (max(c.win_scores) >= 4) if c.win_scores else False,
                "tid_set": sorted(c.tids),
                "a_msdu": c.amsdu,
                "top_ports": [p for p, _ in sorted(c.ports.items(), key=lambda kv: -kv[1])[:5]],
                **({"phy_caps": {k: c.caps[k] for k in ("ht", "vht", "vht_160", "he")
                                 if c.caps.get(k)},
                    "phy_class": ie.classify_phy(c.caps)} if c.caps else {}),
                **({"dhcp": c.dhcp} if c.dhcp else {}),
                **({"ssid": c.ssid} if c.ssid else {}),
                **({"aid": c.aid} if c.aid is not None else {}),
            })

        aps = [{
            "bssid": a.bssid,
            "beacons": a.beacons,
            "rssi": (max(a.rssi) if a.rssi else None),
            "ssid": a.ssid or "",
            "channel": a.channel if a.channel is not None else channel,
        } for a in sorted(self.aps.values(), key=lambda a: -a.beacons)]

        relay = []
        client_macs = set(self.clients)
        ap_macs = set(self.aps)
        for mac, count in sorted(self.addr3_only.items(), key=lambda kv: -kv[1]):
            if mac in client_macs or mac in ap_macs or mac in self.seen_ra_ta:
                continue
            relay.append({
                "mac": mac,
                "addr3_frames": count,
                "note": "never seen as TA/RA; likely wired device via multicast flood",
            })

        return {
            "meta": {
                "channel": channel,
                "band": band,
                "width_mhz": width,
                "started_at": started_at,
                "duration_s": round(duration_s, 1),
                "total_frames": self.total,
                "fcs_err_frames": self.fcs_err_frames,
                "capture_caveat": (
                    "uplink capture rate 26-76% (FCS errors; firmware ignores drop_err, "
                    "MAC RFCR bit1 is the control); 'not seen' means 'not seen as TA/RA "
                    "in this window'"
                ),
            },
            "aps": aps,
            "clients": clients,
            "relay_only": relay,
        }


def scan_pcap(path, channel=None, band="5GHz", width=20, min_down=1, fcs_errors=True, bad_out=None):
    """Replay a pcap. FCS-error frames are counted and optionally saved to a
    radiotap ``*.bad`` pcap via ``bad_out``; they never enter client tables."""
    scanner = Scanner()
    t0 = None
    t_last = 0.0
    with (BadFrameWriter(bad_out, band=band) if bad_out else contextlib.nullcontext()) as bad_sink:
        for frame, meta in pcap_io.iter_pcap(path, fcs_errors=fcs_errors):
            if t0 is None:
                t0 = meta["ts"]
            t_last = meta["ts"]
            record = dict(meta)
            kind = ie.frame_kind(frame)
            if kind and kind[0] == ie.FTYPE_MGMT:
                record.update(ie.parse_mgmt_meta(frame))
            if meta.get("fcs_err") and bad_sink is not None:
                bad_sink.write(frame, record)
            scanner.feed(frame, record)
    duration = max(t_last - t0, 0.0) if t0 else 0.0
    started = datetime.fromtimestamp(t0, tz=timezone.utc).isoformat() if t0 else ""
    return scanner.report(channel or 0, band, width, started, duration, min_down=min_down)


def scan_live(
    band,
    channel,
    width,
    center,
    duration,
    min_down=1,
    fcs_errors=False,
    *,
    config=None,
    bad_out=None,
):
    """Capture live on one channel. Returns None after a device-fault replug hint.

    ``bad_out`` optionally preserves FCS-error frames in a radiotap ``*.bad``
    pcap; only frames flagged ``fcs_err`` are written.
    """
    # Validate before opening the adapter; a 2.4GHz 40/80MHz request has no
    # legal center block on MT7921AU and should not pay bring-up cost.
    device.validate_scan_band_width(band, width)
    scanner = Scanner()
    started = datetime.now().astimezone().isoformat(timespec="seconds")
    t0 = time.monotonic()
    with (BadFrameWriter(bad_out, band=band) if bad_out else contextlib.nullcontext()) as bad_sink:
        try:
            with device.open_probe(fcs_errors=fcs_errors, config=config) as dev:
                device.tune(dev, band, channel, width, center=center)
                for frame, decoded in device.iter_frames(dev, duration_s=duration, fcs_errors=True):
                    record = {
                        "rssi": decoded.get("rssi"),
                        "channel": decoded.get("channel"),
                        "ts": time.time(),
                        "fcs_err": bool(decoded.get("fcs_err")),
                    }
                    kind = ie.frame_kind(frame)
                    if kind and kind[0] == ie.FTYPE_MGMT:
                        record.update(ie.parse_mgmt_meta(frame))
                    if record["fcs_err"] and bad_sink is not None:
                        bad_sink.write(frame, record)
                    scanner.feed(frame, record)
        except RuntimeError as exc:
            device.safe_replug(str(exc))
            return None
    return scanner.report(channel, band, width, started, time.monotonic() - t0, min_down=min_down)
