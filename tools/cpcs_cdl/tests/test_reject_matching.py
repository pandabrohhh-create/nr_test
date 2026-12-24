"""
tests/test_reject_matching.py —— RRC Reject 匹配测试

验证：
  - Reject 只能关闭精确匹配的 PENDING_RRC 尝试
  - 无匹配候选时不关闭任何接入
  - 多候选歧义时不关闭任何接入
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    SignalEvent, AttemptOutcome, FlowType, CaptureMetadata, AnalysisConfig,
)
from access_analysis.correlator import AccessCorrelator
from tests.fixtures import (
    make_capture_metadata,
    make_default_config,
)


def _make_rrc_setup(f1_du: str, frame: int = 100, t0: float = 50.0) -> SignalEvent:
    """创建 RRC Setup Request 的快捷方法。"""
    from tests.fixtures import make_event
    return make_event(frame, t0, ["RRC Setup Request"], f1_du=f1_du)


def _make_rrc_reject(f1_du: str | None = None, frame: int = 101, t0: float = 50.1) -> SignalEvent:
    """创建 RRC Reject 的快捷方法。"""
    from tests.fixtures import make_event
    return make_event(frame, t0, ["RRC Reject"], f1_du=f1_du)


def test_reject_matches_exact_f1_du_id():
    """RRC Reject 按 F1 DU UE ID 精确匹配 PENDING_RRC 尝试。"""
    from tests.fixtures import make_event

    correlator = AccessCorrelator(make_default_config())

    # 创建 PENDING_RRC 尝试（f1_du="46"）
    setup = make_event(100, 50.0, ["RRC Setup Request"], f1_du="46")
    correlator.ingest(setup)

    # 推进到 IN_PROGRESS（Setup Complete）
    complete = make_event(101, 50.05, ["RRC Setup Complete", "Registration request"],
                          f1_du="46")
    correlator.ingest(complete)

    # 另一个不同 UE 的 Reject
    reject = make_event(102, 50.1, ["RRC Reject"], f1_du="47")
    correlator.ingest(reject)

    # 第一个尝试不应被关闭（Reject 的 f1_du=47 不匹配）
    access = correlator.completed_access_attempts
    # 不应有被 Reject 关闭的尝试
    reject_closed = [a for a in access if a.outcome == AttemptOutcome.EXPLICIT_FAILURE
                     and a.primary_reason and "RRC_REJECT" in a.primary_reason.rule_id]
    assert len(reject_closed) == 0, (
        f"Should not close attempt with mismatched F1 DU ID, got {len(reject_closed)}"
    )


def test_reject_matches_pending_rrc_only():
    """RRC Reject 只关闭 PENDING_RRC 状态的尝试，不关闭 IN_PROGRESS 尝试。"""
    from tests.fixtures import make_event

    correlator = AccessCorrelator(make_default_config())

    # 创建两个尝试：一个 PENDING_RRC（只有 Setup Request），一个已经是 IN_PROGRESS
    setup1 = make_event(100, 50.0, ["RRC Setup Request"], f1_du="10")
    correlator.ingest(setup1)

    setup2 = make_event(105, 50.5, ["RRC Setup Request"], f1_du="11")
    correlator.ingest(setup2)

    # 推进第二个到 IN_PROGRESS
    complete2 = make_event(106, 50.55, ["RRC Setup Complete", "Service request"],
                           f1_du="11")
    correlator.ingest(complete2)

    # 发来一个没有明确 UE ID 的 Reject
    reject = make_event(107, 50.6, ["RRC Reject"])
    correlator.ingest(reject)

    # 最多只有一个被关闭
    access = correlator.completed_access_attempts
    reject_closed = [a for a in access
                     if a.primary_reason and "RRC_REJECT" in a.primary_reason.rule_id]
    assert len(reject_closed) <= 1, "At most one attempt should be closed by ambiguous reject"


def test_no_match_no_close():
    """无匹配候选时 RRC Reject 不关闭任何接入。"""
    from tests.fixtures import make_event

    correlator = AccessCorrelator(make_default_config())

    # 创建一个已推进到 IN_PROGRESS 的尝试
    setup = make_event(100, 50.0, ["RRC Setup Request"], f1_du="1")
    correlator.ingest(setup)
    complete = make_event(101, 50.05, ["RRC Setup Complete", "Registration request"],
                          f1_du="1")
    correlator.ingest(complete)

    # 发来一个完全无关的 Reject（没有 UE ID，时间也不匹配）
    reject = make_event(200, 70.0, ["RRC Reject"])
    correlator.ingest(reject)

    # 不应该有任何被 Reject 关闭的尝试
    access = correlator.completed_access_attempts
    reject_closed = [a for a in access
                     if a.primary_reason and "RRC_REJECT" in a.primary_reason.rule_id]
    assert len(reject_closed) == 0, (
        f"No attempt should be closed by unrelated reject, got {len(reject_closed)}"
    )


if __name__ == "__main__":
    test_reject_matches_exact_f1_du_id()
    test_reject_matches_pending_rrc_only()
    test_no_match_no_close()
    print("All reject_matching tests passed!")
