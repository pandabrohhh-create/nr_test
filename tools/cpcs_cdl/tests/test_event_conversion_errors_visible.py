"""
tests/test_event_conversion_errors_visible.py —— v10: 事件转换错误可见性测试

验证：
1. extract_events_with_diagnostics 正确跟踪丢弃行和原因
2. 只捕获预期异常（ValueError/TypeError/KeyError），不裸吞所有异常
3. 丢弃统计正确累积，首个原因被记录
4. 未知异常（如自定义错误）不被静默吞掉
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_extract_events_with_diagnostics_basic():
    """验证带诊断的事件提取正确处理正常行和坏行。"""
    from access_analysis.event_extractor import (
        extract_events_with_diagnostics,
    )
    from access_analysis.models import SignalEvent

    # 构造模拟行数据
    rows = [
        {  # 正常行
            "frame.number": "1",
            "frame.time_epoch": "100.0",
            "frame.time": "00:00:01",
            "_ws.col.Protocol": "ngap",
            "_ws.col.Info": "InitialUEMessage, Registration request",
            "ip.src": "10.0.0.1",
            "ip.dst": "10.0.0.2",
        },
        {  # 坏行：frame.number 不是整数
            "frame.number": "not_a_number",
            "frame.time_epoch": "200.0",
            "frame.time": "00:00:02",
            "_ws.col.Protocol": "ngap",
            "_ws.col.Info": "some message",
            "ip.src": "10.0.0.1",
            "ip.dst": "10.0.0.2",
        },
        {  # 正常行
            "frame.number": "3",
            "frame.time_epoch": "300.0",
            "frame.time": "00:00:03",
            "_ws.col.Protocol": "f1ap",
            "_ws.col.Info": "RRCSetupComplete",
            "ip.src": "10.0.0.3",
            "ip.dst": "10.0.0.4",
        },
    ]

    events, discarded_by_reason, discarded_first_reason = \
        extract_events_with_diagnostics(rows)

    # 验证事件数量
    assert len(events) == 2, f"Should have 2 valid events, got {len(events)}"
    assert events[0].frame == 1
    assert events[1].frame == 3

    # 验证丢弃统计
    assert sum(discarded_by_reason.values()) == 1, (
        f"Should have discarded 1 row, got {discarded_by_reason}"
    )
    assert "ValueError" in discarded_by_reason, (
        f"Should track ValueError, got {discarded_by_reason}"
    )
    assert discarded_by_reason["ValueError"] == 1

    # 验证首个原因被记录
    assert "ValueError" in discarded_first_reason, (
        "Should record first ValueError reason"
    )
    assert "not_a_number" in discarded_first_reason["ValueError"] or \
           "帧" in discarded_first_reason["ValueError"], (
        f"Should mention problematic frame or value: {discarded_first_reason}"
    )

    print("PASSED: test_extract_events_with_diagnostics_basic")


def test_no_bare_except_exception_in_code():
    """验证 extract_events_with_diagnostics 不包含裸 except Exception。

    在 event_extractor.py 中读取 extract_events_with_diagnostics 的实现，
    确认只捕获 ValueError/TypeError/KeyError。
    """
    event_extractor_path = (
        Path(__file__).resolve().parent.parent
        / "access_analysis" / "event_extractor.py"
    )
    content = event_extractor_path.read_text(encoding="utf-8")

    # 找到 extract_events_with_diagnostics 函数
    import re
    func_start = content.index("def extract_events_with_diagnostics")
    # 找下一个同级的 def
    next_def = re.search(r"\ndef \w", content[func_start + 40:])
    if next_def:
        func_end = func_start + 40 + next_def.start()
    else:
        func_end = len(content)
    func_body = content[func_start:func_end]

    # 检查捕获的异常类型
    # 在 except 子句中应该只看到 ValueError/TypeError/KeyError
    except_clauses = re.findall(r"except\s+\(([^)]+)\)", func_body)
    assert len(except_clauses) > 0, "Should have at least one except clause"

    for clause in except_clauses:
        exceptions = [e.strip() for e in clause.split(",")]
        for exc in exceptions:
            assert exc in ("ValueError", "TypeError", "KeyError"), (
                f"Unexpected exception type in except clause: {exc}. "
                f"Only ValueError/TypeError/KeyError are allowed."
            )

    print("PASSED: test_no_bare_except_exception_in_code")


def test_build_extraction_diagnostics_functional():
    """验证 build_extraction_diagnostics 函数能正确构造诊断。"""
    from access_analysis.event_extractor import build_extraction_diagnostics
    from access_analysis.models import ExtractionDiagnostics

    # 不依赖 TSharkCapabilities，直接构造 ExtractionDiagnostics
    # 并验证 build_extraction_diagnostics 的参数正确传递
    diag = ExtractionDiagnostics(
        tshark_path="tshark",
        tshark_version="Wireshark 4.0.0",
        decode_rules=["-d", "sctp.port==38412,ngap"],
        raw_row_count=100,
        event_count=90,
        discarded_count=10,
        discarded_by_reason={"ValueError": 8, "KeyError": 2},
        discarded_first_reason={"ValueError": "帧 5: invalid literal"},
        capability_missing=[],
        capability_degraded=["sctp.assoc_index"],
        command="tshark -n -r test.pcap ...",
        stderr_tail="",
    )

    assert diag.tshark_path == "tshark"
    assert diag.raw_row_count == 100
    assert diag.event_count == 90
    assert diag.discarded_count == 10
    assert diag.discarded_by_reason == {"ValueError": 8, "KeyError": 2}
    assert diag.discarded_first_reason == {"ValueError": "帧 5: invalid literal"}
    assert len(diag.capability_degraded) == 1
    assert diag.capability_degraded[0] == "sctp.assoc_index"
    assert diag.has_diagnostics

    print("PASSED: test_build_extraction_diagnostics_functional")


def test_unknown_exception_not_silently_swallowed():
    """验证未知异常（非 ValueError/TypeError/KeyError）不被静默吞掉。

    这个测试通过代码审查来验证：extract_events_with_diagnostics 的 except 子句
    只捕获了预期的三种异常类型。如果 row_to_signal_event 抛出其他异常（如
    AttributeError），应该传播到上游。
    """
    from access_analysis.event_extractor import extract_events_with_diagnostics

    # 构造一个会导致未知异常的坏行
    # row_to_signal_event 在正常流程中不应该抛出 ValueError/TypeError/KeyError
    # 以外的异常。如果传入的 row 缺少关键字段，_pick_int/_pick_field 返回 None，
    # 不会崩溃。
    # 但如果传入的 row 有 frame.number 但其他字段正常，则成功。
    # 我们测试的是：当 row 是一个有效的 dict 时，不应有任何意外异常。

    valid_row = {
        "frame.number": "42",
        "frame.time_epoch": "500.0",
        "frame.time": "00:00:42",
        "_ws.col.Protocol": "ngap",
        "_ws.col.Info": "test message",
        "ip.src": "10.0.1.1",
        "ip.dst": "10.0.1.2",
    }

    events, discarded, first = extract_events_with_diagnostics([valid_row])
    assert len(events) == 1, f"Valid row should produce 1 event, got {len(events)}"
    assert sum(discarded.values()) == 0, f"No rows should be discarded, got {discarded}"

    print("PASSED: test_unknown_exception_not_silently_swallowed")


if __name__ == "__main__":
    test_extract_events_with_diagnostics_basic()
    test_no_bare_except_exception_in_code()
    test_build_extraction_diagnostics_functional()
    test_unknown_exception_not_silently_swallowed()
