"""
test_access_window_maximize.py
测试：主窗口和接入分析窗口默认最大化，详情窗口不最大化。
不依赖实际 GUI 渲染，验证方法存在性、调用方式和回退逻辑。
"""
from __future__ import annotations

import inspect
import pytest


# ═══════════════════════════════════════════════════════════════════
# 代码级检查（不创建窗口）
# ═══════════════════════════════════════════════════════════════════

class TestMaximizeMethodsExist:
    """验证最大化方法存在且命名正确。"""

    def test_access_window_has_maximize_method(self):
        """AccessAnalysisWindow 有 _maximize_window 方法。"""
        from ui.access_analysis_window import AccessAnalysisWindow
        assert hasattr(AccessAnalysisWindow, "_maximize_window"), \
            "AccessAnalysisWindow 缺少 _maximize_window 方法"
        assert callable(AccessAnalysisWindow._maximize_window)

    def test_decoder_has_maximize_method(self):
        """Decoder 有 _maximize_main 方法。"""
        # 动态导入，避免 tkinter 初始化
        import importlib
        spec = importlib.util.spec_from_file_location(
            "main", "D:\\cc\\tool\\Cpcs_Cdl\\ori\\5G信令解码工具.py")
        # 不实际导入（会初始化 tk），改为检查源码
        # 直接读取方法定义
        with open("D:\\cc\\tool\\Cpcs_Cdl\\ori\\5G信令解码工具.py",
                  "r", encoding="utf-8") as f:
            source = f.read()
        assert "def _maximize_main" in source, \
            "Decoder 缺少 _maximize_main 方法"

    def test_detail_window_no_maximize(self):
        """DetailWindow 不应有最大化相关方法。"""
        with open("D:\\cc\\tool\\Cpcs_Cdl\\ori\\5G信令解码工具.py",
                  "r", encoding="utf-8") as f:
            source = f.read()

        # DetailWindow 类体（行 935-1930+）
        class_start = source.find("class DetailWindow")
        class_end = source.find("\nclass ", class_start + 20)
        detail_body = source[class_start:class_end] if class_end > 0 \
            else source[class_start:]

        # 不应包含最大化代码
        assert "zoomed" not in detail_body, \
            "DetailWindow 不应包含 zoomed 调用"
        assert "maximize" not in detail_body.lower(), \
            "DetailWindow 不应包含 maximize 相关方法"


class TestMaximizeCalledViaAfterIdle:
    """验证最大化在 __init__ 中通过 after_idle 调度。"""

    def test_access_window_calls_after_idle_maximize(self):
        """AccessAnalysisWindow.__init__ 中 after_idle 调用 _maximize_window。"""
        import inspect
        from ui.access_analysis_window import AccessAnalysisWindow
        source = inspect.getsource(AccessAnalysisWindow.__init__)
        assert "after_idle" in source, \
            "AccessAnalysisWindow.__init__ 应使用 after_idle"
        assert "_maximize_window" in source, \
            "应通过 after_idle 调用 _maximize_window"

    def test_decoder_calls_after_idle_maximize(self):
        """Decoder.__init__ 中 after_idle 调用 _maximize_main。"""
        with open("D:\\cc\\tool\\Cpcs_Cdl\\ori\\5G信令解码工具.py",
                  "r", encoding="utf-8") as f:
            source = f.read()
        # 在 Decoder.__init__ 中检查
        init_start = source.find("class Decoder")
        next_class = source.find("\nclass ", init_start + 15)
        decoder_body = source[init_start:next_class] if next_class > 0 \
            else source[init_start:]
        init_body = decoder_body[
            decoder_body.find("def __init__"):
            decoder_body.find("\n    def ", decoder_body.find("def __init__") + 15)
        ]
        assert "after_idle" in init_body, \
            "Decoder.__init__ 应使用 after_idle"
        assert "_maximize_main" in init_body, \
            "应通过 after_idle 调用 _maximize_main"


class TestMaximizeUsesZoomed:
    """最大化使用 state('zoomed')，保留标题栏和控制按钮。"""

    def test_access_window_uses_zoomed(self):
        """AccessAnalysisWindow._maximize_window 使用 state('zoomed')。"""
        import inspect
        from ui.access_analysis_window import AccessAnalysisWindow
        source = inspect.getsource(AccessAnalysisWindow._maximize_window)
        assert '"zoomed"' in source or "'zoomed'" in source, \
            "应使用 state('zoomed') 最大化"

    def test_decoder_uses_zoomed(self):
        """Decoder._maximize_main 使用 state('zoomed')。"""
        with open("D:\\cc\\tool\\Cpcs_Cdl\\ori\\5G信令解码工具.py",
                  "r", encoding="utf-8") as f:
            source = f.read()
        # 在 _maximize_main 方法中检查
        method_start = source.find("def _maximize_main")
        next_method = source.find("\n    def ", method_start + 20)
        method_body = source[method_start:next_method] if next_method > 0 \
            else source[method_start:method_start + 500]
        assert '"zoomed"' in method_body or "'zoomed'" in method_body, \
            "应使用 state('zoomed') 最大化"


class TestMaximizeFallbackGeometry:
    """在平台不支持 zoomed 时回退为屏幕工作区 geometry。"""

    def test_access_window_has_geometry_fallback(self):
        """AccessAnalysisWindow._maximize_window 有 geometry 回退。"""
        import inspect
        from ui.access_analysis_window import AccessAnalysisWindow
        source = inspect.getsource(AccessAnalysisWindow._maximize_window)
        assert "winfo_screenwidth" in source, \
            "回退应读取屏幕尺寸"
        assert "geometry" in source, \
            "回退应设置 geometry"

    def test_decoder_has_geometry_fallback(self):
        """Decoder._maximize_main 有 geometry 回退。"""
        with open("D:\\cc\\tool\\Cpcs_Cdl\\ori\\5G信令解码工具.py",
                  "r", encoding="utf-8") as f:
            source = f.read()
        method_start = source.find("def _maximize_main")
        next_method = source.find("\n    def ", method_start + 20)
        method_body = source[method_start:next_method] if next_method > 0 \
            else source[method_start:method_start + 500]
        assert "winfo_screenwidth" in method_body, \
            "回退应读取屏幕尺寸"
        assert "geometry" in method_body, \
            "回退应设置 geometry"


class TestAccessWindowInitMaximize:
    """AccessAnalysisWindow.__init__ 在 UI 构建完成后调度最大化。"""

    def test_maximize_called_after_build_ui(self):
        """after_idle 调度应在 _build_ui 和 _populate 之后。"""
        import inspect
        from ui.access_analysis_window import AccessAnalysisWindow
        source = inspect.getsource(AccessAnalysisWindow.__init__)
        # _build_ui 和 _populate 在 after_idle 之前调用
        build_pos = source.find("_build_ui")
        populate_pos = source.find("_populate")
        after_idle_pos = source.find("after_idle")
        assert build_pos < after_idle_pos, \
            "_build_ui 应在 after_idle 之前"
        assert populate_pos < after_idle_pos, \
            "_populate 应在 after_idle 之前"


class TestNoFullscreen:
    """不使用 kiosk 式 attributes('-fullscreen', True)。"""

    def test_no_fullscreen_in_access_window(self):
        """AccessAnalysisWindow 不应使用 -fullscreen。"""
        import inspect
        from ui.access_analysis_window import AccessAnalysisWindow
        source = inspect.getsource(AccessAnalysisWindow._maximize_window)
        assert "fullscreen" not in source.lower(), \
            "不应使用 fullscreen 模式"

    def test_no_fullscreen_in_decoder(self):
        """Decoder 不应使用 -fullscreen。"""
        with open("D:\\cc\\tool\\Cpcs_Cdl\\ori\\5G信令解码工具.py",
                  "r", encoding="utf-8") as f:
            source = f.read()
        method_start = source.find("def _maximize_main")
        next_method = source.find("\n    def ", method_start + 20)
        method_body = source[method_start:next_method] if next_method > 0 \
            else source[method_start:method_start + 500]
        assert "fullscreen" not in method_body.lower(), \
            "不应使用 fullscreen 模式"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
