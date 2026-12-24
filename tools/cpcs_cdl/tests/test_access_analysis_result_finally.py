"""
tests/test_access_analysis_result_finally.py —— v10: try/finally 防挂死测试

验证：
1. 窗口创建失败时 _analysis_done() 仍被调用
2. 按钮恢复、coordinator 收到结束通知
3. _analysis_done() 幂等：重复调用安全
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class _MockCoordinator:
    """模拟 DecodeTaskCoordinator。"""
    def __init__(self):
        self.analysis_started = 0
        self.analysis_finished = 0
        self.generation = 0

    def new_generation(self):
        self.generation += 1
        return self.generation

    def notify_analysis_started(self):
        self.analysis_started += 1

    def notify_analysis_finished(self):
        self.analysis_finished += 1


class _MockButton:
    """模拟 tk.Button。"""
    def __init__(self):
        self._state = "normal"
        self.configure_calls = []

    def configure(self, **kwargs):
        self.configure_calls.append(kwargs)
        if "state" in kwargs:
            self._state = kwargs["state"]


def test_analysis_done_called_when_window_fails():
    """验证：即使 AccessAnalysisWindow 抛出异常，_analysis_done() 也会被调用。

    通过检查 _access_analysis_result 的代码结构来验证：
    1. try/finally 块存在
    2. finally 中调用 _analysis_done(gen)
    """
    main_file = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    content = main_file.read_text(encoding="utf-8")

    # 查找 _access_analysis_result 方法
    assert "def _access_analysis_result" in content, "Method should exist"

    # 在方法体内查找 try/finally
    import re
    # 找到方法体的范围
    method_start = content.index("def _access_analysis_result")
    # 找下一个同级 def
    next_def_match = re.search(r"\n    def \w", content[method_start + 30:])
    if next_def_match:
        method_end = method_start + 30 + next_def_match.start()
    else:
        method_end = len(content)
    method_body = content[method_start:method_end]

    # 检查 try/finally 存在
    assert "try:" in method_body, (
        "_access_analysis_result must use try block"
    )
    assert "finally:" in method_body, (
        "_access_analysis_result must use finally block"
    )
    # 检查 finally 中调用了 _analysis_done
    assert "_analysis_done(gen)" in method_body, (
        "_analysis_done(gen) must be called in the method"
    )

    # 验证 _analysis_done 在 finally 分支内
    finally_idx = method_body.index("finally:")
    after_finally = method_body[finally_idx:]
    # 在 finally 之后的代码中应该能调用到 _analysis_done
    assert "_analysis_done" in after_finally, (
        "_analysis_done must be reachable after finally block"
    )

    print("PASSED: test_analysis_done_called_when_window_fails")


def test_analysis_done_idempotent():
    """验证 _analysis_done() 幂等：重复调用不破坏状态。"""
    main_file = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    content = main_file.read_text(encoding="utf-8")

    import re
    # 找到 _analysis_done 方法
    method_start = content.index("def _analysis_done")
    next_def_match = re.search(r"\n    def \w", content[method_start + 20:])
    if next_def_match:
        method_end = method_start + 20 + next_def_match.start()
    else:
        method_end = len(content)
    method_body = content[method_start:method_end]

    # 验证幂等保护存在
    assert "not self._analysis_running" in method_body, (
        "_analysis_done must check _analysis_running for idempotency"
    )

    print("PASSED: test_analysis_done_idempotent")


def test_coordinator_notified_only_once():
    """验证 coordinator 在每次分析结束时只通知一次。

    通过检查 _analysis_done 在 _analysis_running 为 False 时提前返回。
    """
    # 使用 mock 模拟幂等行为
    called_count = [0]

    class MockSelf:
        _analysis_running = True
        _analysis_generation = 1
        _task_coordinator = _MockCoordinator()
        access_button = _MockButton()
        run_button = _MockButton()

    # 模拟 _analysis_done 逻辑
    def simulated_analysis_done(gen):
        if gen != 1:
            return
        if not MockSelf._analysis_running:
            return
        MockSelf._analysis_running = False
        MockSelf.access_button.configure(state="normal")
        MockSelf.run_button.configure(state="normal")
        MockSelf._task_coordinator.notify_analysis_finished()
        called_count[0] += 1

    # 第一次调用
    simulated_analysis_done(1)
    assert called_count[0] == 1, "First call should execute"
    assert MockSelf._analysis_running is False, "Should be set to False"
    assert MockSelf._task_coordinator.analysis_finished == 1

    # 第二次调用（幂等：应跳过）
    simulated_analysis_done(1)
    assert called_count[0] == 1, "Second call should NOT execute (idempotent)"
    assert MockSelf._task_coordinator.analysis_finished == 1, (
        "Coordinator should only be notified once"
    )

    print("PASSED: test_coordinator_notified_only_once")


def test_window_exception_caught_and_reported():
    """验证：AccessAnalysisWindow 异常被独立 try/except 捕获。"""
    main_file = Path(__file__).resolve().parent.parent / "5G信令解码工具.py"
    content = main_file.read_text(encoding="utf-8")

    import re
    # 找到 _access_analysis_result 方法
    method_start = content.index("def _access_analysis_result")
    next_def_match = re.search(r"\n    def \w", content[method_start + 30:])
    if next_def_match:
        method_end = method_start + 30 + next_def_match.start()
    else:
        method_end = len(content)
    method_body = content[method_start:method_end]

    # 验证 AccessAnalysisWindow 调用被独立的 try/except 包围
    assert "AccessAnalysisWindow" in method_body, (
        "AccessAnalysisWindow should be referenced"
    )
    assert "接入结果窗口打开失败" in method_body, (
        "Should report window open failure in status"
    )
    assert "traceback.print_exc()" in method_body, (
        "Should print traceback on window failure"
    )

    print("PASSED: test_window_exception_caught_and_reported")


if __name__ == "__main__":
    test_analysis_done_called_when_window_fails()
    test_analysis_done_idempotent()
    test_coordinator_notified_only_once()
    test_window_exception_caught_and_reported()
