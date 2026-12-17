"""A0-7：上行网卡选择与射频数量（只读）。

M1 MacBook Air 的 en0 是 Wi-Fi，A1（透明 L2 桥接）必须有线接口；A2（NAT）可使用 Wi-Fi/热点。
--usb 会调用 system_profiler 统计目标芯片（0e8d:7961）数量供 A3 硬件准备。
"""

from __future__ import annotations

from . import host, netif


def collect_uplink_state(include_usb=False):
    """采集上行网卡状态（只读）。返回 evidence dict。"""
    ifaces, ifconfig_res = netif.list_interfaces()
    hw_ports = netif.hardware_ports()
    route = netif.default_route()
    state = {
        "ifconfig_ok": ifconfig_res.get("ok"),
        "hardware_ports": hw_ports,
        "default_route": route,
        "interfaces": [],
        "wired_uplinks": [],
        "wifi_uplinks": [],
        "other_uplinks": [],
        "usb_adapters": [],
        "usb_status": None,
    }
    for name, info in sorted(ifaces.items()):
        if info.get("ether") is None:
            kind = "l3_or_virtual"
        else:
            wifi = netif.classify_wifi(name, hw_ports)
            kind = "wifi" if wifi is True else ("wired" if wifi is False else "unknown")
        entry = {
            "iface": name,
            "kind": kind,
            "hardware_port": hw_ports.get(name),
            "flags": info["flags"],
            "is_up": "UP" in info["flags"],
            "is_running": "RUNNING" in info["flags"],
            "has_ipv4": info.get("ipv4") is not None,
            "ipv4": info.get("ipv4"),
            "netmask": info.get("netmask"),
            "ether": info.get("ether"),
            "media": info.get("media"),
            "status": info.get("status"),
            "is_default_route": name == route.get("interface"),
            "is_loopback": "LOOPBACK" in info["flags"],
        }
        state["interfaces"].append(entry)
        if entry["is_loopback"]:
            continue
        usable = entry["is_up"] and entry["is_running"] and entry["has_ipv4"]
        if kind == "wired" and usable:
            state["wired_uplinks"].append(entry)
        elif kind == "wifi" and usable:
            state["wifi_uplinks"].append(entry)
        elif kind in ("wired", "wifi"):
            state["other_uplinks"].append(entry)
    if include_usb:
        adapters, status = netif.usb_wifi_adapters()
        state["usb_adapters"] = adapters
        state["usb_status"] = status
    return state


def _autodetect_uplink():
    """自动选一个注入接口：优先有线（默认路由优先），否则默认路由，再否则 Wi-Fi。"""
    try:
        state = collect_uplink_state(include_usb=False)
        route_iface = (state.get("default_route") or {}).get("interface")
        for item in state.get("wired_uplinks") or []:
            if item["iface"] == route_iface:
                return item["iface"]
        if state.get("wired_uplinks"):
            return state["wired_uplinks"][0]["iface"]
        if route_iface:
            return route_iface
        if state.get("wifi_uplinks"):
            return state["wifi_uplinks"][0]["iface"]
    except Exception:  # noqa: BLE001 - 自动探测失败不致命
        pass
    return None


def check_uplink(args):
    env = host._envelope(
        "A0-7",
        "uplink-check",
        transmits=False,
        verdict="not_run",
        confidence="none",
    )
    include_usb = bool(getattr(args, "usb", False))
    if host._guard_macos(env):
        env["fields"] = {
            "wired_uplink": None,
            "wifi_uplink": None,
            "uplink_any": None,
            "radio_count": None,
            "recommended_uplink": None,
        }
        return env

    state = collect_uplink_state(include_usb=include_usb)
    route = state["default_route"]
    wired = state["wired_uplinks"]
    wifi = state["wifi_uplinks"]
    default_iface = route.get("interface")
    default_is_wifi = None
    if default_iface:
        default_is_wifi = netif.classify_wifi(default_iface, state["hardware_ports"])

    recommended = None
    recommendation_reason = None
    if default_iface and default_is_wifi is False and any(
        item["iface"] == default_iface for item in wired
    ):
        recommended = default_iface
        recommendation_reason = "默认路由走有线接口，可直接作为 A1/A2 上行"
    elif wired:
        preferred = sorted(
            wired, key=lambda item: (not item["is_default_route"], not item["is_running"])
        )[0]
        recommended = preferred["iface"]
        recommendation_reason = "存在 UP+RUNNING+IPv4 的有线接口；A1 需要有线口做 BPF 收发"
    elif wifi:
        recommended = wifi[0]["iface"]
        recommendation_reason = "仅有 Wi-Fi 上行：可用于 A2 NAT；A1 需要 USB/雷雳以太网适配器"

    radio_count = None
    if include_usb and state["usb_status"] and state["usb_status"].get("ok"):
        radio_count = len(state["usb_adapters"])

    # 判定：A0-7 的 pass 语义 = 存在可用的有线 A1 上行
    if wired:
        verdict, confidence = "pass", "high"
        summary = "存在 %d 个可用有线上行：%s" % (len(wired), ", ".join(i["iface"] for i in wired))
    elif wifi:
        verdict, confidence = "fail", "medium"
        summary = "仅 Wi-Fi 上行（%s），无有线接口" % ", ".join(i["iface"] for i in wifi)
    else:
        verdict, confidence = "fail", "high"
        summary = "没有可用上行接口"

    ssid = None
    if wifi:
        ssid = {item["iface"]: netif.wifi_ssid(item["iface"]) for item in wifi}

    fields = {
        "wired_uplink": bool(wired),
        "wifi_uplink": bool(wifi),
        "uplink_any": bool(wired or wifi),
        "wired_uplink_ifaces": [item["iface"] for item in wired],
        "wifi_uplink_ifaces": [item["iface"] for item in wifi],
        "default_route_iface": default_iface,
        "default_route_is_wifi": default_is_wifi,
        "recommended_uplink": recommended,
        "radio_count": radio_count,
        "radio_state": "present" if state["usb_adapters"] else None,
    }
    evidence = {
        "summary": summary,
        "recommendation_reason": recommendation_reason,
        "interfaces": state["interfaces"],
        "hardware_ports": state["hardware_ports"],
        "default_route": route,
        "usb_wifi_adapters": state["usb_adapters"],
        "usb_status": state["usb_status"],
        "wifi_ssid": ssid,
        "notes": [
            "M1 MacBook Air 的 en0 是 Wi-Fi：A1（透明 L2 桥接）的有线上行必须另配 "
            "USB/雷雳以太网适配器（en5/en6…），并把它接到目标 VLAN。",
            "A2（NAT）可以用 Wi-Fi/4G/5G 热点作上行，不要求有线。",
            "A3（空中中继）不使用任何系统网卡：两射频都由 libusb 驱动，"
            "因此不依赖有线口，但需要第二张 MT7921AU（radio_count）。",
        ],
    }
    env.update(
        {
            "verdict": verdict,
            "confidence": confidence,
            "fields": fields,
            "evidence": evidence,
        }
    )
    if not wired:
        env["next_steps"].append(
            "给探针机接 USB/雷雳以太网适配器，插到目标校园网 VLAN，再跑一次本命令确认 enX。"
        )
    if include_usb and radio_count is not None and radio_count < 2:
        env["next_steps"].append(
            "检测到 %d 个 MT7921AU/无线 USB 适配器；A3 需要 2 张射频（A3-3 若实测单卡并发可行则可省一张）。"
            % radio_count
        )
    return env
