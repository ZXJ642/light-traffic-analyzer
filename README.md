# 轻量级网络流量分析工具（Light Traffic Analyzer）

基于 Python + Scapy 的流量分析命令行工具，支持**离线文件复盘**与**实时抓包监控**两种模式：
解析报文、统计协议分布与 TOP 流量，基于简单规则识别 ARP 欺骗与 DNS 多地址异常，
输出控制台摘要和一份带图表的 Markdown 报告。

面向网络工程与安全方向的初学者：把 TCP/IP、ARP、DNS 学到的报文结构，变成一个能跑、能讲、能排错的小工具。

> 定位是**学习型流量复盘工具**，不是 IDS/IPS，不做入侵检测、不做主动探测、不做端口扫描。

---

## 功能

| 模块 | 内容 |
| --- | --- |
| 报文解析 | 读取本地 `.pcap` / `.pcapng`，逐包解析以太网、IP、TCP、UDP、ICMP、ARP、DNS |
| 协议分布 | TCP / UDP / ICMP / ARP / DNS / 其他 六类占比 + 字节数，输出饼图 |
| TOP 统计 | 源 IP、目的 IP、会话（五元组）、目的端口 |
| TCP 分析 | 跟踪 TCP 流，统计完成三次握手、SYN 无应答、RST 复位的数量 |
| DNS 分析 | 查询/应答数量、出现过查询的域名、每个域名的 A/AAAA 解析结果集合 |
| 异常检测 | ARP：IP-MAC 映射冲突、单 MAC 声明多 IP；DNS：同一域名多 IP 且跨 /16 网段 |
| 报告输出 | 控制台摘要 + Markdown 报告（含协议饼图、TOP IP 条形图） |
| 过滤 | 按 IP、按协议（tcp/udp/icmp/arp/dns/other）只看关心的流量 |
| 实时监控 | `--live` 按时间窗口边抓边统计，实时显示速率、协议占比、活跃源 IP，Ctrl+C 随时中断出报告 |
| 网卡选择 | `--list-ifs` 列出可用网卡，自动过滤 Npcap 虚拟接口，避免选错设备抓不到包 |

---

## 环境要求

- Python 3.8+
- 依赖：`scapy`、`matplotlib`
- 实时抓包另需 Npcap（Windows）/ libpcap（Linux、macOS）

```bash
pip install -r requirements.txt
```

---

## 快速开始

```bash
# 1. 分析自己的抓包文件，生成 report.md 与 charts/ 图表
python main.py test_pcaps/sample_mixed.pcap -o report.md

# 2. 仓库自带的合成样本（用于冒烟验证，非真实流量）
python tools/make_sample_pcap.py
python main.py test_pcaps/sample_mixed.pcap
```

控制台输出示例：

```text
流量分析结果
--------------------------------------------------------------
来源        : sample_mixed.pcap
报文数      : 37    字节数 : 2.82 KB
抓包时长    : 43.00 s    平均速率 : 536.37 bps
--------------------------------------------------------------
协议分布
  TCP       13   35.1%  ##########
  ICMP       2    5.4%  #
  ARP       14   37.8%  ###########
  DNS        8   21.6%  ######
--------------------------------------------------------------
异常检测：命中 4 条（高 1 / 中 2 / 低 1）
  1. [高] IP 192.168.1.1 出现多个 MAC 映射
  2. [中] MAC de:ad:be:ef:00:66 声明了 5 个不同 IP
  3. [中] 域名 www.bank-demo.com 出现 2 个解析结果，涉及 2 个网段
  4. [低] 域名 cdn.demo-site.com 出现 2 个解析结果，涉及 1 个网段
```

完整示例报告见 [docs/sample_report.md](docs/sample_report.md)，对应图表在 `docs/charts/`。

---

## 实时抓包（边抓边看）

`--live` 不是「抓完再分析」，而是**按时间窗口边抓边输出统计**，结束时自动汇总并生成报告。

```bash
# 1. 先看有哪些网卡（自动过滤 Npcap 虚拟接口）
python main.py --list-ifs

# 2. 在 WLAN 上抓 30 秒，每 5 秒打一行
python main.py --live --iface WLAN --window 5 --duration 30 --confirm-authorized -o report_live.md

# 3. 只看 TCP，并且不需要每窗口明细
python main.py --live --iface WLAN --filter "tcp" --quiet --duration 20 --confirm-authorized

# 4. 一直抓到按 Ctrl+C
python main.py --live --iface WLAN --duration 0 --confirm-authorized
```

在 WLAN 网卡上的真实输出（窗口 2 秒）：

```text
实时流量监控
------------------------------------------------------------------------------------------------
网卡      : WLAN
过滤器    : 无（抓全部报文）
窗口      : 2.0 s 切一次统计
总时长    : 6 s
------------------------------------------------------------------------------------------------
窗口 | 时刻      |        报文 |       字节 |        速率 | 协议占比               | 活跃源 IP
------------------------------------------------------------------------------------------------
  #1 | 21:29:21  |       37 包 |    10.1 KB |  41.37 Kbps | TCP 84% UDP 11% ARP 5% | 114.112.215.4(15)、10.32.152.223(11)
  #2 | 21:29:23  |       25 包 |     5.9 KB |  24.13 Kbps | TCP 100%               | 10.32.152.223(10)、123.6.180.123(8)
  #3 | 21:29:25  |       12 包 |     4.8 KB |  21.89 Kbps | TCP 100%               | -
```

设计要点：

- **窗口按墙钟切**，不是按报文时间戳。所以网卡上确实没流量时也会打一行 `0 包`，能立刻区分「网卡选错」和「这段时间没流量」，而不是干等几分钟什么都没看到；
- 连续 3 个空窗口会提示一次检查网卡名与过滤器；
- `Ctrl+C` 随时中断，已抓到的数据照样汇总出报告；
- 实时模式与离线模式共用 `TrafficAnalyzer` 和同一套检测规则，报告口径完全一致；
- 抓包跑在后台线程（`AsyncSniffer`），窗口推进在主线程，即使没有报文窗口也照常切分；
- 支持 BPF 过滤表达式，减少无关报文打扰，如 `--filter "tcp port 443"`、`--filter "arp"`；
- IPv6 源地址也会计入「活跃源 IP」，过长时截断显示。

权限说明：

| 系统 | 要求 |
| --- | --- |
| Windows | 安装 Npcap（Wireshark 自带），部分安装选项下需要以管理员身份运行 |
| Linux | root 或 `CAP_NET_RAW` 能力 |
| macOS | 需授权终端使用网络设备 |

`--list-ifs` 会自动过滤 Npcap 的 `Packet Driver`、`WFP`、`QoS Packet Scheduler`、`WAN Miniport`、
`Wi-Fi Direct` 等虚拟接口，只留真实可用的网卡，避免选到抓不到包的设备。

---

## 参数说明
```text
python main.py <pcap文件> [选项]
python main.py --live --iface <网卡> [选项]

通用
-o, --output PATH      Markdown 报告路径（离线默认 report.md，实时默认 report_live.md）
--top N                TOP 列表长度（默认 10）
--max-packets N        最多处理 N 个报文（离线抽样 / 实时到量停止）
--no-chart             不生成图表（只出 Markdown 文本）
-v, --version          版本号

离线模式
--ip ADDR              只统计与该 IP 相关的报文
--proto {tcp,udp,icmp,arp,dns,other}
                       只统计某一类协议

实时模式
--live                 开启实时抓包，边抓边按窗口统计
--iface NAME           抓包网卡，如 WLAN / eth0
--window SEC           统计窗口秒数（默认 5）
--duration N           总时长秒数（默认 30，填 0 表示直到 Ctrl+C）
--filter EXPR          BPF 过滤表达式，如 "tcp" 或 "arp or icmp"
--quiet                不打印每窗口明细，只在结束时汇总
--list-ifs             列出可用网卡后退出
--all-ifs              配合 --list-ifs，把虚拟接口也一并列出
--confirm-authorized   配合 --live，确认目标为自有网络
```

常用组合：

```bash
python main.py capture.pcapng --ip 192.168.1.10 -o a.md          # 只看某台主机
python main.py capture.pcap --proto dns --no-chart                # 只复盘 DNS
python main.py big.pcap --max-packets 50000 --no-chart            # 抽样看趋势
python main.py --live --iface WLAN --window 2 --duration 60 --confirm-authorized   # 盯一分钟
python main.py --live --iface WLAN --filter "arp" --quiet --duration 120 --confirm-authorized  # 专门盯 ARP
```

---

## 检测规则

规则都是启发式判断，命中不等于攻击，需要结合抓包点人工复核。

| 规则 ID | 类型 | 判断条件 | 说明与常见误报 |
| --- | --- | --- | --- |
| `arp_ip_mac_conflict` | ARP | 同一 IP 在 ARP 报文里出现 ≥2 个不同 MAC | ARP 欺骗/网关冒充的典型特征；网关迁移、网卡更换、双机热备也会命中 |
| `arp_mac_multi_ip` | ARP | 单个 MAC 声明 ≥5 个不同 IP | ARP 扫描、伪造应答；代理 ARP、DHCP 频繁续租也会命中 |
| `dns_multi_ip` | DNS | 同一域名解析到 ≥2 个 IP，且分布在 ≥2 个 /16 网段时升级为「中」；跨 ≥3 个网段为「高」 | DNS 劫持、缓存投毒；大型 CDN 返回多地域节点是主要误报来源 |
| `dns_multi_ip`（低） | DNS | 同一域名 ≥2 个 IP 但都在同一 /16 内 | 负载均衡的正常表现，只做备案提示 |

分级：`高` / `中` / `低`，报告中按等级排序，并给出每条告警的证据与排查建议。

---

## 输出文件

```text
report.md            离线分析报告（表格 + 告警详情 + 复现命令）
report_live.md       实时抓包会话报告（默认文件名，可用 -o 指定）
charts/
├── protocol_pie.png 协议分布饼图
└── top_ips.png      源/目的 IP TOP 条形图
```

报告里的图片使用相对路径，把 `report.md` 和 `charts/` 一起搬走即可，GitHub 上也能直接预览。
中文字体缺失时图表自动回退英文标签，不会出现方块字。

---

## 仓库结构

```text
light-traffic-analyzer/
├── main.py                 # 命令行入口、参数解析、控制台摘要
├── traffic_parser.py       # 报文读取、分类、统计、TCP/DNS 状态跟踪
├── live_monitor.py         # 实时抓包、时间窗口切分、网卡枚举与控制台输出
├── anomaly_detect.py       # ARP / DNS 规则检测
├── report_generator.py     # 图表绘制与 Markdown 报告
├── tools/
│   └── make_sample_pcap.py # 合成测试抓包
├── tests/
│   └── test_live.py        # 实时窗口切分与对齐的单元测试
├── test_pcaps/
│   └── sample_mixed.pcap   # 合成样本（含正常流量 + ARP/DNS 异常）
├── docs/
│   ├── sample_report.md    # 示例报告
│   └── charts/             # 示例报告图表
├── requirements.txt
├── LICENSE
└── README.md
```

运行单元测试（不依赖网卡和真实流量）：

```bash
python -m unittest discover -s tests -t .
```

---

## 实现要点（面试可讲的部分）

1. **逐包流式解析**：用 `PcapReader` / `PcapNgReader` 迭代读取，不在内存里堆整份抓包，大文件只保留聚合计数；`.pcap` 与 `.pcapng` 读失败会自动换另一种读取器重试一次。
2. **协议分类优先级**：ARP > DNS > TCP > UDP > ICMP > 其他，保证饼图六类互斥且占比之和为 100%，避免 DNS 被同时算进 UDP 造成重复计数。
3. **TCP 三次握手判定**：以「客户端四元组」为键，记录 `SYN → SYN+ACK → ACK` 三个阶段，只有看到对向 SYN+ACK 且随后出现纯 ACK 才计为「握手完成」，因此能区分「只发起未建立」和「建立了」。
4. **ARP 映射表**：维护 `IP → {MAC: 次数}` 与 `MAC → {IP}` 两个方向，既能发现「一个 IP 多个 MAC」，也能发现「一个 MAC 冒充多个 IP」。
5. **DNS 记录聚合**：按 `域名 → {解析 IP 集合}` 聚合应答里的 A/AAAA 记录；Scapy 新版本 `an`/`qd` 字段可能是列表、旧版本是链式结构，代码里统一做了兼容。
6. **告警可解释**：每条告警都带规则 ID、原始证据（MAC 出现次数、IP 列表）和排查建议，避免只给一个「可疑」结论。
7. **合规设计**：默认只读本地文件；实时抓包要 `--live` 加 `--confirm-authorized` 双开关，README 与报告都写明禁止对公网抓包。
8. **实时与离线共用一条解析链**：`LiveMonitor` 继承 `TrafficAnalyzer`，只在父类加了一个 `_on_packet` 钩子做窗口累计，检测规则和报告生成完全复用，因此「现场看到的数」和「报告里的数」口径一致，不会出现两套逻辑对不上的情况。
9. **后台线程抓包 + 主线程切窗口**：用 `AsyncSniffer` 抓包、主线程每 0.2 秒检查一次窗口是否到期，这样即使某段时间一个包都没有，窗口也会照常推进并输出 `0 包`，避免「以为程序卡住了」。

---

## 局限与误报

- 实时模式只观察不干预，不做阻断、不做流量重放；
- ARP 检测依赖抓到 ARP 报文，跨网段或交换后抓包可能看不到冲突；
- DNS 检测无法区分 CDN 与劫持，多 A 记录场景建议对照权威 DNS 解析结果；
- 不解析 IPv6 扩展头的完整链路，IPv6 流量多数归入「其他」；
- 大流量下 TCP 流表有上限（2 万条），超出后停止跟踪新流，统计会略有偏差。

把“误报”写清楚，比强行宣称 100% 准确更专业。

---

## 测试流量怎么造

1. **自己抓真实流量**：Wireshark 选自己网卡抓 30 秒（或在 eNSP/HCL 里抓实验拓扑），保存为 `.pcap`，只抓内网，不上公网镜像；
2. **合成流量**：`python tools/make_sample_pcap.py` 用 Scapy 构造 37 个报文，包含一次完整 HTTP 握手、TLS 握手、ICMP 往返、DNS 正常解析，以及网关被冒充、同一域名跨网段解析等异常；
3. **异常复现**：想验证 ARP 规则，可在虚拟机里用 `arpspoof` 对自己的实验网络做一次网关冒充（仅限隔离实验环境），再抓包分析。

**不要**下载来源不明的恶意流量数据集：许可不清、可能夹带真实隐私数据。

---

## 打包成 Windows 可执行程序

```bash
pip install pyinstaller
python -m PyInstaller --noconfirm --clean --console --name lta --onedir main.py
python -m PyInstaller --noconfirm --clean --console --name lta-portable --onefile main.py
```

| 产物 | 说明 |
| --- | --- |
| `dist/lta/` | 目录版，含 `lta.exe` 与 `_internal/`，启动快、最稳定，整个目录一起分发 |
| `dist/lta-portable.exe` | 单文件版（约 40 MB），传输方便，首次启动解压约 7 秒 |

打包注意：

- 目录版不能单独拷走 `lta.exe`，必须和 `_internal/` 放在一起；
- 打包后 Windows 控制台默认按 GBK 解码，`main.py` 启动时会重设代码页为 UTF-8，避免告警文字乱码；
- PyInstaller 产物容易被杀软误报，属于打包器特征，可添加信任或改用目录版分发；
- `build/`、`dist/`、`*.spec` 已在 `.gitignore` 中忽略，不要把二进制推进仓库。

**关于 APK**：本项目依赖 Scapy 的原始套接字抓包和 Matplotlib 绘图，不适合直接转成 Android 应用；真要做移动端需要 Kivy/BeeWare 重写界面，且 Android 上抓包通常需要 root。因此只提供 Windows 桌面版。

---

## 合规声明

本工具仅用于**分析自己有权抓取的流量**，用于学习、复盘与排错。

- 禁止对公网、他人网络或未授权设备抓包、探测；
- 禁止将本工具改造为扫描器、爆破工具或攻击工具；
- 由使用者自行承担使用范围合规责任。

---

## 后续可扩展

- 增加 TCP 重传、零窗口、异常 MSS 的识别；
- 支持 IPv6 与 ICMPv6（NDP 欺骗检测）；
- 导出 JSON 结果，便于接入 Grafana 或做批量对比；
- 在实时窗口计数的基础上做周期性 Beacon 检测（当前只做窗口聚合，未做周期分析）。

---

## License

MIT，见 [LICENSE](LICENSE)。
