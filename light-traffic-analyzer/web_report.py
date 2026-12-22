# -*- coding: utf-8 -*-
"""生成可视化 HTML 仪表盘报告：深色科技风，适合截图放 PPT。"""
import argparse
import base64
import os
import sys

from anomaly_detect import run_all, summarize
from report_generator import human_bytes, human_rate, plot_protocol_pie, plot_top_ips, setup_font
from traffic_parser import TrafficAnalyzer

CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: "Microsoft YaHei", "PingFang SC", sans-serif;
       background: linear-gradient(135deg, #0a1a3a 0%, #0d2350 50%, #0a1a3a 100%);
       color: #e6f0ff; padding: 32px; min-width: 1100px; }
.wrap { max-width: 1200px; margin: 0 auto; }
.header { border-left: 6px solid #3aa0ff; padding: 8px 0 8px 18px; margin-bottom: 24px; }
.header h1 { font-size: 28px; letter-spacing: 2px; }
.header .sub { color: #8fb8e8; font-size: 13px; margin-top: 6px; }
.kpis { display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-bottom: 24px; }
.kpi { background: rgba(255,255,255,0.06); border: 1px solid rgba(58,160,255,0.35);
       border-radius: 10px; padding: 16px 18px; }
.kpi .num { font-size: 26px; font-weight: 700; color: #5cc8ff; }
.kpi .label { font-size: 12px; color: #9db8d8; margin-top: 6px; }
.kpi.alert .num { color: #ff6b6b; }
.row { display: grid; grid-template-columns: 5fr 6fr; gap: 20px; margin-bottom: 20px; }
.card { background: rgba(255,255,255,0.05); border: 1px solid rgba(58,160,255,0.25);
        border-radius: 12px; padding: 20px; }
.card h3 { font-size: 16px; color: #7fc4ff; margin-bottom: 14px;
           border-bottom: 1px solid rgba(58,160,255,0.2); padding-bottom: 8px; }
.card img { width: 100%; border-radius: 8px; }
.findings { list-style: none; }
.findings li { display: flex; align-items: center; gap: 12px;
               padding: 12px 14px; border-radius: 8px; margin-bottom: 10px;
               background: rgba(255,255,255,0.04); font-size: 14px; }
.badge { padding: 3px 12px; border-radius: 20px; font-size: 12px; font-weight: 700; }
.badge.high { background: #ff4d4f; color: #fff; }
.badge.mid { background: #fa8c16; color: #fff; }
.badge.low { background: #1890ff; color: #fff; }
.stats-row { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 20px; }
.stat-box { background: rgba(255,255,255,0.05); border-radius: 10px; padding: 16px; font-size: 13px; line-height: 1.9; }
.foot { text-align: center; color: #5a7aa5; font-size: 12px; margin-top: 24px; }
"""


def b64(path):
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("-o", default="report.html")
    args = ap.parse_args()

    analyzer = TrafficAnalyzer(args.pcap).parse()
    findings = run_all(analyzer)
    sev = summarize(findings)

    chinese_ok = setup_font()
    tmp = os.path.join(os.path.dirname(os.path.abspath(args.o)), "_charts")
    os.makedirs(tmp, exist_ok=True)
    pie_p = os.path.join(tmp, "p.png")
    top_p = os.path.join(tmp, "t.png")
    plot_protocol_pie(analyzer.protocol_counts, pie_p, chinese_ok)
    plot_top_ips(analyzer.src_ip_counts, analyzer.dst_ip_counts, top_p, 8, chinese_ok)

    tcp = analyzer.tcp_stats()
    dns = analyzer.dns_stats()

    items = ""
    for it in findings:
        cls = {"高": "high", "中": "mid", "低": "low"}.get(it["severity"], "low")
        items += f'<li><span class="badge {cls}">{it["severity"]}危</span><span>{it["title"]}</span></li>'
    if not findings:
        items = '<li><span class="badge low">OK</span><span>未命中 ARP / DNS 异常规则</span></li>'

    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>流量分析仪表盘</title><style>{CSS}</style></head><body><div class="wrap">
<div class="header">
  <h1>轻量级网络流量分析仪表盘</h1>
  <div class="sub">来源：{analyzer.source_label}　|　{analyzer.start_time_text} → {analyzer.end_time_text}</div>
</div>
<div class="kpis">
  <div class="kpi"><div class="num">{analyzer.total_packets}</div><div class="label">报文数</div></div>
  <div class="kpi"><div class="num">{human_bytes(analyzer.total_bytes)}</div><div class="label">总字节数</div></div>
  <div class="kpi"><div class="num">{analyzer.duration:.1f} s</div><div class="label">抓包时长</div></div>
  <div class="kpi"><div class="num">{human_rate(analyzer.bits_per_second)}</div><div class="label">平均速率</div></div>
  <div class="kpi alert"><div class="num">{len(findings)}</div><div class="label">异常告警（高{sev.get('高',0)}/中{sev.get('中',0)}/低{sev.get('低',0)}）</div></div>
</div>
<div class="row">
  <div class="card"><h3>协议分布</h3><img src="data:image/png;base64,{b64(pie_p)}"></div>
  <div class="card"><h3>源 / 目的 IP TOP</h3><img src="data:image/png;base64,{b64(top_p)}"></div>
</div>
<div class="stats-row">
  <div class="stat-box"><b>TCP 会话</b><br>
    流：{tcp['flows']} 条　完成握手：{tcp['completed']} 条<br>
    SYN 无应答：{tcp['unanswered']} 条　RST 报文：{tcp['rst_packets']} 个</div>
  <div class="stat-box"><b>DNS 解析</b><br>
    查询：{dns['queries']} 个　应答：{dns['responses']} 个<br>
    解析域名：{dns['domains']} 个　多 IP 可疑域名：{dns['multi_ip_domains']} 个</div>
</div>
<div class="card"><h3>异常流量检测（ARP 欺骗 / DNS 劫持）</h3>
  <ul class="findings">{items}</ul></div>
<div class="foot">Light Traffic Analyzer v1.1.0 · 仅用于授权范围内的流量分析</div>
</div></body></html>"""

    with open(args.o, "w", encoding="utf-8") as f:
        f.write(html)
    print("HTML 报告：", os.path.abspath(args.o))


if __name__ == "__main__":
    sys.exit(main())
