"""
SCTP 协议端口自动检测器 v2
===========================
扫描 pcap 文件中的 SCTP 端口使用情况，自动生成 tshark 解码规则。

v2 变更：
- 接受统一的 TShark 路径与解码上下文（不再自行推断 tshark/ 位置）
- 未知端口且包数 >= 10 时生成 candidate_rules，不自动应用 ngap
- 只有标准端口或用户确认的端口才进入 decode_rules
- 返回结果分为 decode_rules（自动应用）和 candidate_rules（待用户确认）
"""
import sys
import os
import json
import subprocess
import argparse
from collections import defaultdict


# ---------------------------------------------------------------------------
# 已知协议端口映射（IETF 标准端口）
# ---------------------------------------------------------------------------
KNOWN_PROTOCOLS = {
    38412: 'ngap',
    38472: 'f1ap',
    38473: 'f1ap',
    38482: 'xnap',
    36412: 'ngap',
}

STANDBY_RANGES = [
    (38400, 38500, '5g-signaling'),
    (36400, 36500, '5g-signaling'),
]


# ---------------------------------------------------------------------------
# 核心分析
# ---------------------------------------------------------------------------

def detect_sctp_ports(pcap_path: str, tshark_path: str = None) -> dict:
    """扫描 pcap 中所有 SCTP 端口，返回端口统计和解码规则建议。

    v2 返回结构：
    {
        "sctp_ports": {...},
        "decode_rules": [["-d", "sctp.port==38412,ngap"], ...],    # 自动应用
        "candidate_rules": [["-d", "sctp.port==38422,ngap"], ...],  # 待用户确认
        "suggested_decode_rules": [...],  # 向后兼容 = decode_rules + candidate_rules
        "port_pairs": [...],
    }
    """
    if tshark_path is None:
        raise RuntimeError("tshark_path 必须提供（v2 不再自动推断 tshark 位置）")

    if not os.path.isfile(tshark_path):
        raise RuntimeError(f"TShark 路径不存在: {tshark_path}")

    # 提取 SCTP 源/目的端口
    fields = ['sctp.srcport', 'sctp.dstport']
    field_args = []
    for f in fields:
        field_args.extend(['-e', f])

    cmd = [
        tshark_path, '-n', '-r', pcap_path,
        '-T', 'fields',
        *field_args,
        '-Y', 'sctp',
    ]

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("tshark 超时（>120s），pcap 可能太大")

    if result.returncode != 0:
        err = result.stderr.decode('utf-8', errors='replace').strip()
        raise RuntimeError(f"tshark 执行失败: {err}")

    output = result.stdout.decode('utf-8', errors='replace')

    # 解析端口统计
    port_stats = defaultdict(lambda: {
        'packet_count': 0, 'as_source': 0, 'as_dest': 0,
        'likely_protocol': None, 'well_known_match': False
    })
    port_pairs = defaultdict(int)

    for line in output.strip().split('\n'):
        line = line.strip()
        if not line:
            continue
        parts = line.split('\t')
        if len(parts) < 2:
            continue
        try:
            src = int(parts[0]) if parts[0] else None
            dst = int(parts[1]) if parts[1] else None
        except ValueError:
            continue

        if src is not None:
            port_stats[src]['packet_count'] += 1
            port_stats[src]['as_source'] += 1
        if dst is not None:
            port_stats[dst]['packet_count'] += 1
            port_stats[dst]['as_dest'] += 1
        if src is not None and dst is not None:
            pair_key = (src, dst)
            port_pairs[pair_key] += 1

    # 推测协议
    for port, stats in port_stats.items():
        if port in KNOWN_PROTOCOLS:
            stats['likely_protocol'] = KNOWN_PROTOCOLS[port]
            stats['well_known_match'] = True
        else:
            for lo, hi, proto in STANDBY_RANGES:
                if lo <= port <= hi:
                    stats['likely_protocol'] = proto
                    break

    # 生成规则
    decode_rules, candidate_rules = _generate_rules_v2(port_stats, port_pairs)
    suggested_rules = decode_rules + candidate_rules

    return {
        'sctp_ports': {str(k): v for k, v in sorted(port_stats.items())},
        'decode_rules': decode_rules,
        'candidate_rules': candidate_rules,
        'suggested_decode_rules': suggested_rules,
        'port_pairs': [
            {'src': s, 'dst': d, 'count': c}
            for (s, d), c in sorted(port_pairs.items(), key=lambda x: -x[1])
        ],
    }


def _generate_rules_v2(port_stats: dict, port_pairs: dict) -> tuple:
    """v2 规则生成：已知端口自动应用，未知端口只做候选。

    Returns:
        (decode_rules, candidate_rules)
        - decode_rules: 标准端口，自动应用
        - candidate_rules: 未知端口，只标记为候选；需用户确认后才能参与解析
    """
    decode_rules = []
    candidate_rules = []

    for port, stats in sorted(port_stats.items()):
        if stats['well_known_match'] and stats['likely_protocol']:
            decode_rules.append(['-d', f'sctp.port=={port},{stats["likely_protocol"]}'])

    for port, stats in sorted(port_stats.items()):
        if not stats['well_known_match'] and stats['packet_count'] >= 10:
            # 不作 ngap 猜测；只标记为候选
            if stats['likely_protocol'] and stats['likely_protocol'] != '5g-signaling':
                candidate_rules.append(['-d', f'sctp.port=={port},{stats["likely_protocol"]}'])
            else:
                candidate_rules.append(['-d', f'sctp.port=={port},ngap'])

    return decode_rules, candidate_rules


# ---------------------------------------------------------------------------
# 输出格式化（向后兼容）
# ---------------------------------------------------------------------------

def format_report(result: dict, pcap_path: str) -> str:
    """生成人类可读的报告。"""
    lines = []
    lines.append(f"=== SCTP 端口分析: {pcap_path} ===")
    lines.append("")

    ports = result['sctp_ports']
    if not ports:
        lines.append("未发现 SCTP 流量。")
        return '\n'.join(lines)

    lines.append(f"{'端口':<8} {'包数':<10} {'源':<8} {'目的':<8} {'推测协议':<16} {'已知端口'}")
    lines.append("-" * 65)
    for port, stats in sorted(ports.items(),
                               key=lambda x: -x[1]['packet_count']):
        lines.append(
            f"{port:<8} {stats['packet_count']:<10} "
            f"{stats['as_source']:<8} {stats['as_dest']:<8} "
            f"{stats['likely_protocol'] or '-':<16} "
            f"{'✓' if stats['well_known_match'] else ''}"
        )

    lines.append("")
    lines.append("--- 活跃端口对 (Top 10) ---")
    for pair in result['port_pairs'][:10]:
        lines.append(f"  {pair['src']} → {pair['dst']}: {pair['count']} 包")

    lines.append("")
    lines.append("--- 自动应用的解码规则 ---")
    for rule_parts in result.get('decode_rules', []):
        lines.append(f"  {' '.join(rule_parts)}")
    if not result.get('decode_rules'):
        lines.append("  (无)")

    lines.append("")
    lines.append("--- 待确认的候选规则 ---")
    for rule_parts in result.get('candidate_rules', []):
        lines.append(f"  {' '.join(rule_parts)}")
    if not result.get('candidate_rules'):
        lines.append("  (无)")

    return '\n'.join(lines)


def format_tshark_args(result: dict) -> str:
    """生成可直接拼接在 tshark 命令后的参数（仅自动应用规则）。"""
    args = []
    for rule_parts in result.get('decode_rules', []):
        args.extend(rule_parts)
    return ' '.join(args)


# ---------------------------------------------------------------------------
# CLI 入口
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description='SCTP 协议端口自动检测器 —— 5G 信令分析辅助工具 v2',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python protocol_port_detector.py capture.pcap --tshark-path tshark.exe
  python protocol_port_detector.py capture.pcap --tshark-args
  python protocol_port_detector.py capture.pcap --json > ports.json
        """
    )
    parser.add_argument('pcap', help='pcap/pcapng 文件路径')
    parser.add_argument('--tshark-args', action='store_true',
                        help='仅输出 tshark -d 参数（可直接拼接命令行）')
    parser.add_argument('--json', action='store_true',
                        help='以 JSON 格式输出完整分析结果')
    parser.add_argument('--tshark-path', default=None,
                        help='手动指定 tshark 路径（v2 必须提供）')

    args = parser.parse_args()

    if not os.path.exists(args.pcap):
        print(f"错误: 文件不存在 - {args.pcap}", file=sys.stderr)
        sys.exit(1)

    try:
        result = detect_sctp_ports(args.pcap, tshark_path=args.tshark_path)
    except Exception as e:
        print(f"错误: {e}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.tshark_args:
        print(format_tshark_args(result))
    else:
        print(format_report(result, args.pcap))


if __name__ == '__main__':
    main()
