"""A0 平台承载层可行性检查（macOS Apple Silicon）。

分层模块：
    constants     检查元数据与 IOC/BPF/DLT/EtherType/utun ABI 常量
    host          宿主平台事实、_run 与 JSON envelope
    bpf           BPF ioctl、设备读写、缓冲区解析与只读 preflight
    ethernet      MAC/IP、以太网/ARP/探针帧与 token
    netif         ifconfig/route/networksetup/arp/system_profiler 采集
    checks_tap    A0-1 tuntaposx kext 可用性
    checks_utun   A0-2 utun 是否只支持 L3
    checks_uplink A0-7 上行网卡与射频数量
    checks_bpf    A0-3 写可达、A0-5 回环抑制、A0-6 宿主协议栈
    checks_srcmac A0-4 源 MAC 保留
    checks_common 发帧检查共用的计划、预检与观察整理
    matrix        7 项结果汇总为 A1/A2/A3/VM 决策矩阵
    selftest      离线自检（run_self_test/self_test）
    cli           mmcd a0 命令行入口
"""
