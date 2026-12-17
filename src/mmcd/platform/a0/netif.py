"""系统网络信息采集：ifconfig / route / networksetup / arp / system_profiler。

所有函数只读，不修改接口、路由或 ARP 表（arp_delete 仅在 A0-6 清理测试表项时调用）。
非 macOS 上 host._run 返回 skipped，本模块各采集函数返回空结果而不抛异常。
"""

from __future__ import annotations

import json
import re
import socket
import struct

from . import host
from .constants import TARGET_USB_PRODUCT, TARGET_USB_VENDOR
from .ethernet import normalize_mac

_IFCONFIG_HEAD_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]{0,15}): flags=(\d+)<([^>]*)> mtu (\d+)")

# arp -an 的 MAC 不保证补零（例如 0:11:22:33:44:55），因此每个八位组接受 1-2 位十六进制。
_ARP_LINE_RE = re.compile(
    r"\((\d+\.\d+\.\d+\.\d+)\) at ((?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}|\(incomplete\))"
)


def parse_ifconfig(text):
    """解析 `ifconfig -a` 输出为 {iface: {...}}。"""
    ifaces = {}
    cur = None
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            m = _IFCONFIG_HEAD_RE.match(line)
            if m:
                cur = {
                    "name": m.group(1),
                    "flags_raw": int(m.group(2)),
                    "flags": [f.strip() for f in m.group(3).split(",") if f.strip()],
                    "mtu": int(m.group(4)),
                    "ether": None,
                    "ipv4": None,
                    "netmask": None,
                    "netmask_hex": None,
                    "broadcast": None,
                    "status": None,
                    "media": None,
                    "inet6": [],
                }
                ifaces[cur["name"]] = cur
            else:
                cur = None
            continue
        if cur is None:
            continue
        stripped = line.strip()
        m = re.match(r"ether ([0-9a-fA-F:]{17})", stripped)
        if m:
            cur["ether"] = m.group(1).lower()
            continue
        m = re.match(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)", stripped)
        if m:
            cur["ipv4"] = m.group(1)
            cur["netmask"] = m.group(2)
            if m.group(2).startswith("0x"):
                cur["netmask_hex"] = int(m.group(2), 16)
            else:
                cur["netmask_hex"] = struct.unpack("!I", socket.inet_aton(m.group(2)))[0]
            continue
        m = re.match(r"broadcast (\d+\.\d+\.\d+\.\d+)", stripped)
        if m:
            cur["broadcast"] = m.group(1)
            continue
        m = re.match(r"status: (\S+)", stripped)
        if m:
            cur["status"] = m.group(1)
            continue
        m = re.match(r"media: (.+)", stripped)
        if m:
            cur["media"] = m.group(1).strip()
            continue
        m = re.match(r"inet6 ([0-9a-fA-F:]+)(?:/\d+)?", stripped)
        if m:
            cur["inet6"].append(m.group(1))
            continue
    return ifaces


def list_interfaces():
    res = host._run(["ifconfig", "-a"], timeout=10)
    if res.get("ok"):
        return parse_ifconfig(res["out"]), res
    return {}, res


def iface_info(iface):
    if not host._is_macos():
        return {"name": iface, "exists": None, "reason": "非 macOS，无法读取接口信息"}
    ifaces, res = list_interfaces()
    info = ifaces.get(iface)
    if not info:
        return {
            "name": iface,
            "exists": False,
            "reason": "接口不存在（ifconfig -a 无此项）",
            "ifconfig_ok": res.get("ok"),
        }
    out = dict(info)
    out["exists"] = True
    out["is_up"] = "UP" in info["flags"]
    out["is_running"] = "RUNNING" in info["flags"]
    out["is_loopback"] = "LOOPBACK" in info["flags"]
    out["is_pointopoint"] = "POINTOPOINT" in info["flags"]
    out["has_ipv4"] = info.get("ipv4") is not None
    return out


def default_route():
    res = host._run(["route", "-n", "get", "default"], timeout=8)
    out = {"ok": False, "gateway": None, "interface": None}
    if res.get("ok"):
        for line in res["out"].splitlines():
            m = re.match(r"\s*gateway:\s*(\S+)", line)
            if m:
                out["gateway"] = m.group(1)
            m = re.match(r"\s*interface:\s*(\S+)", line)
            if m:
                out["interface"] = m.group(1)
        out["ok"] = out["interface"] is not None
    return out


def hardware_ports():
    """networksetup -listallhardwareports → {device: hardware_port_name}"""
    res = host._run(["networksetup", "-listallhardwareports"], timeout=10)
    mapping = {}
    if not res.get("ok"):
        return mapping
    port = None
    device = None
    for line in res["out"].splitlines():
        m = re.match(r"Hardware Port:\s*(.+)", line)
        if m:
            port = m.group(1).strip()
            continue
        m = re.match(r"Device:\s*(\S+)", line)
        if m:
            device = m.group(1).strip()
            if device:
                mapping[device] = port
            continue
    return mapping


def classify_wifi(iface, hw_ports):
    name = hw_ports.get(iface, "") or ""
    low = name.lower()
    if "wi-fi" in low or "wifi" in low or "airport" in low or low.startswith("wireless"):
        return True
    if low.startswith("thunderbolt ethernet") or "ethernet" in low or "usb lan" in low or "lan" in low:
        return False
    if iface == "en0" and not hw_ports:
        # 无 networksetup 信息时的保守推断：M1 MacBook Air 的 en0 是 Wi-Fi
        return True
    return None


def parse_arp_table(text):
    """解析 `arp -an` 文本为 ({ip: mac}, {raw_lines, count})。

    MAC 统一规范为零填充小写形式，例如 `0:11:22:33:44:55` → `00:11:22:33:44:55`；
    `(incomplete)` 条目不进表，但计入 raw_lines/count。
    """
    table = {}
    raw = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        raw.append(line)
        m = _ARP_LINE_RE.search(line)
        if m:
            ip, mac = m.group(1), m.group(2)
            if mac != "(incomplete)":
                table[ip] = normalize_mac(mac) or mac.lower()
    return table, {"raw_lines": raw[:64], "count": len(raw)}


def arp_table():
    """`arp -an` → {ip: mac}；附带原始行供调试。"""
    res = host._run(["arp", "-an"], timeout=8)
    if not res.get("ok"):
        return {}, res
    return parse_arp_table(res.get("out") or "")


def arp_delete(ip):
    res = host._run(["arp", "-d", ip], timeout=8)
    return {"ip": ip, "ok": res.get("ok"), "rc": res.get("rc"), "err": res.get("err")}


def wifi_ssid(iface):
    res = host._run(["networksetup", "-getairportnetwork", iface], timeout=8)
    if res.get("ok"):
        text = res["out"].strip()
        m = re.search(r"Current Wi-Fi Network:\s*(.+)", text)
        if m:
            return m.group(1).strip()
        if "not associated" in text.lower():
            return None
        return text or None
    return None


def _is_target_chip(vendor_id, product_id):
    """只按目标芯片 USB ID 判定：vendor 含 0e8d 或 product 含 7961。"""
    vendor = str(vendor_id or "").lower()
    product = str(product_id or "").lower()
    return TARGET_USB_VENDOR in vendor or TARGET_USB_PRODUCT in product


def usb_wifi_adapters(timeout=20):
    """system_profiler -json SPUSBDataType 里找 MT7921AU（0e8d:7961）。

    只统计目标芯片；返回的条目不再包含 serial_num，避免序列号进入 JSON 产物。
    返回 (列表, 状态)。
    """
    res = host._run(["system_profiler", "-json", "SPUSBDataType"], timeout=timeout)
    status = {"ok": res.get("ok"), "reason": res.get("reason") or res.get("err")}
    if not res.get("ok"):
        return [], status
    try:
        payload = json.loads(res["out"])
    except (ValueError, TypeError):
        return [], {"ok": False, "reason": "system_profiler 输出非 JSON"}

    found = []

    def walk(node):
        if isinstance(node, dict):
            name = str(node.get("_name") or "")
            vendor = str(node.get("vendor_id") or "")
            product = str(node.get("product_id") or "")
            if name and _is_target_chip(vendor, product):
                found.append(
                    {
                        "name": name,
                        "vendor_id": vendor or None,
                        "product_id": product or None,
                        "manufacturer": node.get("manufacturer"),
                    }
                )
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(payload)
    status["ok"] = True
    return found, status


def iface_network(iface):
    """返回 (network_int, mask_int, ip_int) 或 None。"""
    info = iface_info(iface)
    if not info.get("has_ipv4"):
        return None
    try:
        ip_int = struct.unpack("!I", socket.inet_aton(info["ipv4"]))[0]
        mask_int = info.get("netmask_hex")
        if not mask_int:
            return None
    except (OSError, ValueError, TypeError):
        return None
    return ip_int & mask_int, mask_int, ip_int


def same_subnet(iface_a, iface_b):
    a = iface_network(iface_a)
    b = iface_network(iface_b)
    if not a or not b:
        return None
    return a[0] == b[0] and a[1] == b[1]
