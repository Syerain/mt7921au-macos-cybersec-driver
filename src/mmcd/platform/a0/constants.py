"""A0 平台检查的共享常量。

本模块只保存纯数据：检查项元数据、ioctl 编码、BPF/DLT/EtherType 以及 utun ABI 常量。
不导入其他 A0 模块，避免循环依赖；所有数值由公开头文件公式推导，离线自检逐项校验。
"""

from __future__ import annotations

# 工具标识保持与旧单文件工具一致，避免既有 --out JSON 的 tool/version 字段漂移。
TOOL = "a0_platform"
VERSION = "1.0.0"

# 命令行入口名称；所有面向用户的命令提示统一使用它。
CLI_PROG = "mmcd a0"
SUDO_CLI_PROG = "sudo mmcd a0"

# 目标芯片 MT7921AU 的 USB ID（MediaTek 0e8d:7961）。
TARGET_USB_VENDOR = "0e8d"
TARGET_USB_PRODUCT = "7961"

# ============================================================================
# 0. 检查项元数据（顺序 = 建议执行顺序的编号，真正的执行顺序见 matrix）
# ============================================================================

CHECK_META = {
    "A0-1": {
        "title": "tuntaposx kext 可用性",
        "subcommand": "tuntaposx-check",
        "transmits": False,
        "needs_root": False,
        "criterion": "存在可用的 L2 TAP（/dev/tapN 可打开，且绑定 BPF 后 DLT=EN10MB）",
        "pass_means": "TAP 可用 → 用户态 L2 承载层有原生方案",
        "fail_means": "kext 不可用（macOS 14 + M1 预期）→ 转 BPF 或 utun/VM",
    },
    "A0-2": {
        "title": "utun 是否只支持 L3",
        "subcommand": "utun-check",
        "transmits": False,
        "needs_root": False,
        "criterion": "utun 能否承载以太帧（L2）。预期：不能，只能 L3 点对点",
        "pass_means": "utun 可用于 L2 中继（预期不会发生）",
        "fail_means": "utun 仅 L3 → 只能用于 A2 NAT 形态，不满足 A1 的 D3/D4 判据",
    },
    "A0-3": {
        "title": "BPF 写物理网卡能否送达",
        "subcommand": "bpf-write-probe",
        "transmits": True,
        "needs_root": True,
        "criterion": "注入帧被**独立观察者**收到（同二层域的第二个接口，或另一台主机的 tcpdump）",
        "pass_means": "BPF 写路径成立 → 用户态 L2 载体存在",
        "fail_means": "写路径不成立 → A1 死亡；转 A2/A3/VM",
    },
    "A0-4": {
        "title": "BPF 写是否保留源 MAC（A1 go/no-go）",
        "subcommand": "bpf-srcmac-check",
        "transmits": True,
        "needs_root": True,
        "criterion": "BIOCSHDRCMPLT=1 时，线上观察到的源 MAC == 我们指定的源 MAC（≥75% 帧保留即通过）",
        "pass_means": "源 MAC 可保留 → A1 具备透明桥接的 MAC 语义（其余仍受 MAC 漂移风险约束）",
        "fail_means": "内核把源 MAC 覆盖为网卡 MAC → A1 死亡 → 转 A2（NAT）或 A3（空中中继）",
    },
    "A0-5": {
        "title": "回环抑制：能否不读回自己注入的帧",
        "subcommand": "bpf-loopback-check",
        "transmits": True,
        "needs_root": True,
        "criterion": "BIOCSSEESENT=0（只入向）后，读侧不再收到自己注入的 token 帧",
        "pass_means": "可用内核方向过滤避免中继回环",
        "fail_means": "需在中继引擎内加注入指纹去重（软件回环抑制）；不致命",
    },
    "A0-6": {
        "title": "宿主协议栈是否处理注入帧（ARP 污染）",
        "subcommand": "hoststack-check",
        "transmits": True,
        "needs_root": True,
        "criterion": "注入“本机 IP 的 ARP 请求”（广播目的地址）后，宿主是否回 ARP Reply",
        "pass_means": "宿主不处理注入帧 → A1 无 ARP/协议栈污染",
        "fail_means": "宿主处理注入帧 → 需注入白名单/关闭宿主相关服务，或降级 A2",
    },
    "A0-7": {
        "title": "上行网卡选择（M1 MacBook Air en0=Wi-Fi）",
        "subcommand": "uplink-check",
        "transmits": False,
        "needs_root": False,
        "criterion": "存在 UP+RUNNING+IPv4 的有线接口作为 A1 上行（A2 可接受 Wi-Fi/热点）",
        "pass_means": "A1 有可用有线上行；同时统计射频数量供 A3 硬件准备",
        "fail_means": "无有线上行 → 需 USB/雷雳以太网适配器；A1 无法实测（不等于永久不可行）",
    },
}

# ============================================================================
# 1. macOS / BSD 常量（全部由公开头文件公式推导，self-test 校验）
# ============================================================================

IOCPARM_MASK = 0x1FFF
IOC_VOID = 0x20000000
IOC_OUT = 0x40000000
IOC_IN = 0x80000000
IOC_INOUT = IOC_IN | IOC_OUT


def _IOC(inout, group, num, length):
    """BSD/macOS 的 _IOC 公式（sys/ioccom.h）。"""
    return (
        inout
        | ((length & IOCPARM_MASK) << 16)
        | ((ord(group) & 0xFF) << 8)
        | (num & 0xFF)
    )


def _IO(g, n):
    return _IOC(IOC_VOID, g, n, 0)


def _IOR(g, n, ln):
    return _IOC(IOC_OUT, g, n, ln)


def _IOW(g, n, ln):
    return _IOC(IOC_IN, g, n, ln)


def _IOWR(g, n, ln):
    return _IOC(IOC_INOUT, g, n, ln)


# XNU bsd/net/bpf.h（main 分支）定义。u_int / struct bpf_version 4 字节，
# struct ifreq 在 macOS LP64 上是 32 字节（IFNAMSIZ 16 + union 16）。
BIOCGBLEN = _IOR("B", 102, 4)  # 0x40044266
BIOCSBLEN = _IOWR("B", 102, 4)  # 0xc0044266
BIOCFLUSH = _IO("B", 104)  # 0x20004268
BIOCPROMISC = _IO("B", 105)  # 0x20004269
BIOCGDLT = _IOR("B", 106, 4)  # 0x4004426a
BIOCSETIF = _IOW("B", 108, 32)  # 0x8020426c
BIOCGSTATS = _IOR("B", 111, 8)  # 0x4008426f
BIOCIMMEDIATE = _IOW("B", 112, 4)  # 0x80044270
BIOCVERSION = _IOR("B", 113, 4)  # 0x40044271
BIOCGHDRCMPLT = _IOR("B", 116, 4)  # 0x40044274
BIOCSHDRCMPLT = _IOW("B", 117, 4)  # 0x80044275
BIOCGSEESENT = _IOR("B", 118, 4)  # 0x40044276
BIOCSSEESENT = _IOW("B", 119, 4)  # 0x80044277
BIOCSDLT = _IOW("B", 120, 4)  # 0x80044278

# 参考值（self-test 用；若公式/字节数改动会立刻暴露）
IOCTL_REFERENCE = {
    "BIOCGBLEN": 0x40044266,
    "BIOCSBLEN": 0xC0044266,
    "BIOCFLUSH": 0x20004268,
    "BIOCPROMISC": 0x20004269,
    "BIOCGDLT": 0x4004426A,
    "BIOCSETIF": 0x8020426C,
    "BIOCGSTATS": 0x4008426F,
    "BIOCIMMEDIATE": 0x80044270,
    "BIOCVERSION": 0x40044271,
    "BIOCGHDRCMPLT": 0x40044274,
    "BIOCSHDRCMPLT": 0x80044275,
    "BIOCGSEESENT": 0x40044276,
    "BIOCSSEESENT": 0x80044277,
    "BIOCSDLT": 0x80044278,
}

IOCTL_NAMES = {
    BIOCGBLEN: "BIOCGBLEN",
    BIOCSBLEN: "BIOCSBLEN",
    BIOCFLUSH: "BIOCFLUSH",
    BIOCPROMISC: "BIOCPROMISC",
    BIOCGDLT: "BIOCGDLT",
    BIOCSETIF: "BIOCSETIF",
    BIOCGSTATS: "BIOCGSTATS",
    BIOCIMMEDIATE: "BIOCIMMEDIATE",
    BIOCVERSION: "BIOCVERSION",
    BIOCGHDRCMPLT: "BIOCGHDRCMPLT",
    BIOCSHDRCMPLT: "BIOCSHDRCMPLT",
    BIOCGSEESENT: "BIOCGSEESENT",
    BIOCSSEESENT: "BIOCSSEESENT",
    BIOCSDLT: "BIOCSDLT",
}

# BPF 方向位（XNU bpfdesc.h：BPF_D_IN=1, BPF_D_OUT=2, BPF_D_INOUT=3）
BPF_D_IN = 1
BPF_D_OUT = 2
BPF_D_INOUT = 3

# DLT（XNU bpf.h）
DLT_NULL = 0
DLT_EN10MB = 1
DLT_RAW = 12
DLT_IEEE802_11 = 105
DLT_IEEE802_11_RADIO = 127

DLT_NAMES = {
    DLT_NULL: "DLT_NULL(0) 无链路层头/回环",
    DLT_EN10MB: "DLT_EN10MB(1) 以太网",
    DLT_RAW: "DLT_RAW(12) 裸 IP",
    DLT_IEEE802_11: "DLT_IEEE802_11(105) 802.11",
    DLT_IEEE802_11_RADIO: "DLT_IEEE802_11_RADIO(127) 802.11+radiotap",
}

ETHERTYPE_ARP = 0x0806
ETHERTYPE_IPV4 = 0x0800
# 0x88B5/0x88B6 = IEEE Local Experimental Ethertype，标准协议栈没有 handler，
# 用它做探针帧不会触发任何主机/路由器的上层协议处理（唯一副作用是广播泛洪）。
ETHERTYPE_A0_PROBE = 0x88B5

BPF_BUFFER_DEFAULT = 262144
MAX_BPF_OPEN = 64
TOKEN_PREFIX = b"A0P-"

# ============================================================================
# 2. utun 相关 ABI 常量（macOS sys/socket.h，见 checks_utun.py）
# ============================================================================

AF_SYSTEM = 32
AF_SYS_CONTROL = 2
SYSPROTO_CONTROL = 2
CTLIOCGINFO = 0xC0644E03  # _IOWR('N', 3, struct ctl_info)，struct ctl_info = 100 字节
UTUN_CONTROL_NAME = b"com.apple.net.utun_control"
UTUN_OPT_IFNAME = 2
