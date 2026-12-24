"""
File: 5G NR PHY频偏日志分析工具_cpcs
Author: Original by LSF, Enhanced for 5G NR
Date created: 20260422

Description:
    5G NR PHY频偏日志分析工具，专为处理PUSCH_FREOFF_LOG数据设计
    1. 智能解析u32/u16格式的频偏数据（双流支持）
    2. 自动过滤无效数据（0值）
    3. 完整统计分析（正负最大值、平均值、中位数等）
    4. 交互式数据可视化与结果保存
    
Dependencies:
    - Python 3.x
    - numpy
    - matplotlib
    - pandas
    - tkinter
"""

import re
import tkinter as tk
from tkinter import filedialog, messagebox
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from datetime import datetime
import os
import sys

def check_dependencies():
    """检查并安装必要的依赖"""
    required_packages = {
        'numpy': 'numpy',
        'pandas': 'pandas',
        'matplotlib': 'matplotlib'
    }
    
    missing_packages = []
    for package, pip_name in required_packages.items():
        try:
            __import__(package)
        except ImportError:
            missing_packages.append(pip_name)
    
    if missing_packages:
        print("缺少必要的依赖包，请安装以下包：")
        print("pip install " + " ".join(missing_packages))
        return False
    return True

def convert_freq_value(value_str):
    """
    自动识别并转换频偏数值到有符号整数
    int32 (u32): ≥ 0x80000000 → 原值 - 2^32 (4294967296)
    int16 (u16): ≥ 0x8000 → 原值 - 2^16 (65536)
    小于0x8000: 正数，直接使用
    """
    if isinstance(value_str, str):
        if value_str.startswith('0x'):
            int_val = int(value_str, 16)
        else:
            int_val = int(value_str)
    else:
        int_val = int(value_str)
    
    # int32格式: ≥ 0x80000000
    if int_val >= 0x80000000:
        return int_val - 0x100000000  # 2^32 = 4294967296
    # int16格式: ≥ 0x8000 (且 < 0x80000000)
    elif int_val >= 0x8000:
        return int_val - 0x10000      # 2^16 = 65536
    # 正数: 直接使用
    else:
        return int_val

class FreqOffsetAnalyzer:
    def __init__(self):
        # 配置参数
        self.config = {
            'figure_size': (16, 8),
            'font_size': 12,
            'marker_size': 4,
            'line_width': 1.0,
            'output_folder': 'output',
        }
        
        # 设置绘图样式
        self._setup_plot_style()
        
        # 初始化数据结构
        self.data = None
        self.filtered_data_1 = None  # 流1过滤后数据
        self.filtered_data_2 = None  # 流2过滤后数据
        self.stats = None
        self.is_single_stream = False
        self.output_path = None
        
        # 创建输出目录
        self._create_output_folder()
    
    def _create_output_folder(self):
        """创建带时间戳的输出文件夹"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_path = os.path.join(self.config['output_folder'], f"analysis_{timestamp}")
        os.makedirs(self.output_path, exist_ok=True)
        print(f"输出目录: {self.output_path}")
    
    def _setup_plot_style(self):
        """设置绘图样式，解决中文显示问题"""
        plt.style.use('seaborn-v0_8-darkgrid')
        
        # 尝试设置中文字体
        font_options = ['Microsoft YaHei', 'SimHei', 'DejaVu Sans', 'Arial Unicode MS', 'Arial']
        
        # 检查系统字体
        import matplotlib.font_manager as fm
        available_fonts = [f.name for f in fm.fontManager.ttflist]
        
        selected_font = 'DejaVu Sans'  # 默认字体
        for font in font_options:
            if any(font.lower() in f.lower() for f in available_fonts):
                selected_font = font
                break
        
        plt.rcParams.update({
            'font.sans-serif': [selected_font],
            'axes.unicode_minus': False,
            'font.size': self.config['font_size'],
            'figure.figsize': self.config['figure_size'],
            'axes.grid': True,
            'grid.alpha': 0.3,
            'axes.labelsize': 13,
            'axes.titlesize': 14,
            'xtick.labelsize': 12,
            'ytick.labelsize': 12,
            'legend.fontsize': 11,
            'lines.linewidth': 1.2,
        })
    
    def _check_single_stream(self, stream2_values):
        """
        检查流2是否持续30个以上为0，判断是否为上行单流
        返回: True=单流, False=双流
        """
        zero_count = 0
        for val in stream2_values:
            if val == 0:
                zero_count += 1
                if zero_count >= 30:
                    return True
            else:
                zero_count = 0
        return False
    
    def _compute_stream_stats(self, original_count, stream_values, zero_count):
        """计算单个流的统计信息"""
        freq_values = stream_values
        
        # 分离正负值
        positive_values = freq_values[freq_values > 0]
        negative_values = freq_values[freq_values < 0]
        
        return {
            '总样本数': original_count,
            '有效样本数': len(freq_values),
            '剔除0值数': zero_count,
            '最大值': freq_values.max(),
            '最小值': freq_values.min(),
            '平均值': freq_values.mean(),
            '中位数': freq_values.median(),
            '标准差': freq_values.std(),
            '正样本数': len(positive_values),
            '负样本数': len(negative_values),
            '正数最大值': positive_values.max() if len(positive_values) > 0 else 0,
            '负数最小值': negative_values.min() if len(negative_values) > 0 else 0,
            '正数平均值': positive_values.mean() if len(positive_values) > 0 else 0,
            '负数平均值': negative_values.mean() if len(negative_values) > 0 else 0,
        }
    
    def load_log_file(self):
        """加载并解析5G NR PHY频偏日志文件"""
        root = tk.Tk()
        root.withdraw()
        
        file_path = filedialog.askopenfilename(
            title="选择5G NR PHY频偏日志文件",
            filetypes=[("Log files", "*.log *.txt"), ("All files", "*.*")]
        )
        
        if not file_path:
            return False
            
        try:
            # 尝试不同的编码方式读取文件
            encodings = ['utf-8', 'utf-16', 'gb2312', 'gbk', 'latin-1']
            log_data = None
            
            for encoding in encodings:
                try:
                    with open(file_path, 'r', encoding=encoding, errors='ignore') as file:
                        log_data = file.read()
                        print(f"使用编码: {encoding}, 文件大小: {len(log_data)} 字符")
                        break
                except UnicodeDecodeError:
                    continue
                    
            if log_data is None:
                raise Exception("无法识别文件编码，请检查文件格式")
            
            print(f"文件读取成功，开始解析...")
            
            # 解析PUSCH_FREOFF_LOG数据（排除PUSCH_FREOFF_LOG_TIME）
            # 匹配格式: PUSCH_FREOFF_LOG 值1 值2 (两个数值代表流1和流2的频偏)
            # 支持int32和int16两种格式
            pattern = r'PUSCH_FREOFF_LOG(?!_TIME)[\s:=]+(\d+)\s+(\d+)'
            matches = re.findall(pattern, log_data)
            
            if not matches:
                # 尝试其他可能的格式（单个数值兼容）
                pattern2 = r'PUSCH_FREOFF_LOG\s*[:=]\s*(\d+)'
                single_matches = re.findall(pattern2, log_data)
                if single_matches:
                    # 单值模式，构造双值元组
                    matches = [(m, '0') for m in single_matches]
            
            if not matches:
                raise Exception("未找到有效的PUSCH_FREOFF_LOG数据")
            
            print(f"找到 {len(matches)} 组频偏数据（每组含流1和流2两个数值）")
            
            # 转换数值为有符号整数
            stream1_values = []
            stream2_values = []
            raw_values_1 = []
            raw_values_2 = []
            
            for match in matches:
                try:
                    val1 = convert_freq_value(match[0])
                    val2 = convert_freq_value(match[1])
                    stream1_values.append(val1)
                    stream2_values.append(val2)
                    raw_values_1.append(match[0])
                    raw_values_2.append(match[1])
                except ValueError as e:
                    print(f"警告: 无法解析值 '{match}': {e}")
                    continue
            
            if not stream1_values:
                raise Exception("所有数据点解析失败")
            
            # 检查是否为上行单流（流2持续30个以上为0）
            self.is_single_stream = self._check_single_stream(stream2_values)
            stream_type = "上行单流" if self.is_single_stream else "双流"
            print(f"流类型检测: {stream_type}")
            
            # 创建DataFrame（包含两流数据）
            self.data = pd.DataFrame({
                '序号': range(1, len(stream1_values) + 1),
                '流1_原始值': raw_values_1,
                '流1_频偏值': stream1_values,
                '流2_原始值': raw_values_2,
                '流2_频偏值': stream2_values,
            })
            
            print(f"成功解析 {len(stream1_values)} 组数据点（流1 + 流2）")
            return True
            
        except Exception as e:
            messagebox.showerror("错误", f"文件加载失败: {str(e)}")
            import traceback
            traceback.print_exc()
            return False
    
    def filter_data(self):
        """数据过滤与处理（双流独立过滤）"""
        if self.data is None or self.data.empty:
            messagebox.showerror("错误", "没有数据可供处理")
            return
        
        print("开始数据过滤...")
        
        # ---- 流1过滤 ----
        original_count_1 = len(self.data)
        filtered_1 = self.data[self.data['流1_频偏值'] != 0].copy()
        zero_count_1 = original_count_1 - len(filtered_1)
        
        if zero_count_1 > 0:
            print(f"流1: 剔除了 {zero_count_1} 个0值（无意义数据）")
        
        if filtered_1.empty:
            messagebox.showerror("错误", "流1过滤后没有有效数据（全部为0值）")
            return
        
        self.filtered_data_1 = filtered_1
        print(f"流1: 过滤后剩余 {len(self.filtered_data_1)} 个有效数据点")
        
        # ---- 流2过滤 ----
        if not self.is_single_stream:
            filtered_2 = self.data[self.data['流2_频偏值'] != 0].copy()
            zero_count_2 = original_count_1 - len(filtered_2)
            if zero_count_2 > 0:
                print(f"流2: 剔除了 {zero_count_2} 个0值（无意义数据）")
            self.filtered_data_2 = filtered_2
            print(f"流2: 过滤后剩余 {len(self.filtered_data_2)} 个有效数据点")
        else:
            # 单流模式：流2全部为0，不进行过滤
            self.filtered_data_2 = self.data.copy()
            zero_count_2 = 0
            print("流2: 上行单流模式，流2数据全部为0")
        
        # ---- 计算统计信息 ----
        # 流1统计
        stats_1 = self._compute_stream_stats(
            original_count_1, 
            self.filtered_data_1['流1_频偏值'], 
            zero_count_1
        )
        
        # 流2统计
        stats_2 = self._compute_stream_stats(
            original_count_1,
            self.filtered_data_2['流2_频偏值'],
            zero_count_2
        )
        
        self.stats = {
            '流类型': '上行单流' if self.is_single_stream else '双流',
            '流1': stats_1,
            '流2': stats_2,
        }
        
        # 打印统计信息
        print("\n" + "="*50)
        print("统计分析结果:")
        print("="*50)
        print(f"流类型: {self.stats['流类型']}")
        print("\n--- 流1 ---")
        for key, value in stats_1.items():
            if isinstance(value, float):
                print(f"{key}: {value:.2f}")
            else:
                print(f"{key}: {value}")
        print("\n--- 流2 ---")
        for key, value in stats_2.items():
            if isinstance(value, float):
                print(f"{key}: {value:.2f}")
            else:
                print(f"{key}: {value}")
    
    def save_results(self):
        """保存分析结果到文件（双流合并为一个CSV）"""
        if self.filtered_data_1 is None or self.stats is None:
            return
        
        try:
            # ---- 保存合并CSV数据（两流合并为一个文件） ----
            csv_path = os.path.join(self.output_path, "频偏数据.csv")
            # 准备合并数据
            csv_data = pd.DataFrame({
                '序号': self.data['序号'],
                '流1_原始值': self.data['流1_原始值'],
                '流1_频偏值': self.data['流1_频偏值'],
                '流2_原始值': self.data['流2_原始值'],
                '流2_频偏值': self.data['流2_频偏值'],
            })
            csv_data.to_csv(csv_path, index=False, encoding='utf-8-sig')
            print(f"CSV数据已保存（双流合并）: {csv_path}")
            
            # ---- 保存统计信息 ----
            stats_path = os.path.join(self.output_path, "统计信息.txt")
            with open(stats_path, 'w', encoding='utf-8') as f:
                f.write("5G NR PHY频偏分析统计报告\n")
                f.write("="*50 + "\n")
                f.write(f"分析时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"流类型: {self.stats['流类型']}\n")
                f.write("="*50 + "\n\n")
                
                for stream_name in ['流1', '流2']:
                    s = self.stats[stream_name]
                    f.write(f"【{stream_name}统计】\n")
                    f.write(f"总样本数: {s['总样本数']}\n")
                    f.write(f"有效样本数: {s['有效样本数']}\n")
                    f.write(f"剔除0值数: {s['剔除0值数']}\n")
                    f.write(f"正样本数: {s['正样本数']}\n")
                    f.write(f"负样本数: {s['负样本数']}\n")
                    f.write(f"最大值: {s['最大值']:.2f} Hz\n")
                    f.write(f"最小值: {s['最小值']:.2f} Hz\n")
                    f.write(f"平均值: {s['平均值']:.2f} Hz\n")
                    f.write(f"中位数: {s['中位数']:.2f} Hz\n")
                    f.write(f"标准差: {s['标准差']:.2f} Hz\n")
                    f.write(f"正数最大值: {s['正数最大值']:.2f} Hz\n")
                    f.write(f"负数最小值: {s['负数最小值']:.2f} Hz\n")
                    f.write(f"正数平均值: {s['正数平均值']:.2f} Hz\n")
                    f.write(f"负数平均值: {s['负数平均值']:.2f} Hz\n\n")
            
            print(f"统计信息已保存: {stats_path}")
            return True
            
        except Exception as e:
            print(f"保存结果时出错: {e}")
            return False
    
    def _plot_single_stream(self, stream_name, stream_data, stats, color):
        """
        绘制单个流的频偏分析图
        参数:
            stream_name: "流1" 或 "流2"
            stream_data: 过滤后的DataFrame
            stats: 该流的统计信息字典
            color: 线条颜色
        返回: fig对象
        """
        fig, ax = plt.subplots(figsize=self.config['figure_size'])
        
        # 准备数据
        x_data = stream_data['序号']
        y_data = stream_data[f'{stream_name}_频偏值']
        
        # 绘制散点图+连线（打点画图）
        ax.plot(x_data, y_data, 'o-', 
               markersize=self.config['marker_size'],
               linewidth=self.config['line_width'],
               color=color,
               alpha=0.7,
               label=f'{stream_name}频偏变化')
        
        # 添加平均值参考线
        avg_value = stats['平均值']
        ax.axhline(y=avg_value, color='red', linestyle='--', 
                  linewidth=1.5, alpha=0.5, label=f'平均值: {avg_value:.2f} Hz')
        
        # 标注最大值和最小值
        max_idx = y_data.idxmax()
        min_idx = y_data.idxmin()
        
        ax.scatter(x_data[max_idx], y_data[max_idx], 
                  color='#d62728', s=100, zorder=5,
                  label=f'最大值: {y_data[max_idx]:.2f} Hz')
        ax.scatter(x_data[min_idx], y_data[min_idx],
                  color='#2ca02c', s=100, zorder=5,
                  label=f'最小值: {y_data[min_idx]:.2f} Hz')
        
        # 设置图表属性
        stream_label = f'{stream_name}（{self.stats["流类型"]}）'
        ax.set_xlabel('样本序号', fontsize=13)
        ax.set_ylabel('频偏值 (Hz)', fontsize=13)
        ax.set_title(f'5G NR PHY频偏分析 - {stream_label}', fontsize=16, fontweight='bold')
        ax.grid(True, alpha=0.3, linestyle='--')
        
        # 将图例放在右上角
        ax.legend(loc='upper right', fontsize=11)
        
        # 添加统计信息文本框（左上角）
        stats_text = (
            f'统计信息:\n'
            f'总样本数: {stats["总样本数"]}\n'
            f'有效样本: {stats["有效样本数"]}\n'
            f'剔除0值: {stats["剔除0值数"]}\n'
            f'最大值: {stats["最大值"]:.2f} Hz\n'
            f'最小值: {stats["最小值"]:.2f} Hz\n'
            f'平均值: {stats["平均值"]:.2f} Hz\n'
            f'中位数: {stats["中位数"]:.2f} Hz\n'
            f'标准差: {stats["标准差"]:.2f} Hz\n'
            f'正数最大: {stats["正数最大值"]:.2f} Hz\n'
            f'负数最小: {stats["负数最小值"]:.2f} Hz\n'
            f'正数平均: {stats["正数平均值"]:.2f} Hz\n'
            f'负数平均: {stats["负数平均值"]:.2f} Hz'
        )
        
        ax.text(0.02, 0.98, stats_text,
               transform=ax.transAxes,
               fontsize=9,
               verticalalignment='top',
               horizontalalignment='left',
               bbox=dict(boxstyle='round', facecolor='wheat', alpha=0.7))
        
        plt.tight_layout()
        return fig
    
    def plot_data(self):
        """绘制频偏分析图（两流分别保存和显示）"""
        if self.filtered_data_1 is None or self.filtered_data_1.empty:
            messagebox.showerror("错误", "无有效数据可供绘制")
            return
        
        try:
            # ---- 绘制流1 ----
            print("绘制流1频偏分析图...")
            fig1 = self._plot_single_stream('流1', self.filtered_data_1, 
                                           self.stats['流1'], '#1f77b4')
            
            # 保存流1图表
            img_path_1 = os.path.join(self.output_path, "流1_频偏分析图.png")
            fig1.savefig(img_path_1, dpi=300, bbox_inches='tight')
            print(f"流1图表已保存: {img_path_1}")
            
            pdf_path_1 = os.path.join(self.output_path, "流1_频偏分析图.pdf")
            fig1.savefig(pdf_path_1, bbox_inches='tight')
            
            # ---- 绘制流2 ----
            print("绘制流2频偏分析图...")
            fig2 = self._plot_single_stream('流2', self.filtered_data_2,
                                           self.stats['流2'], '#ff7f0e')
            
            # 保存流2图表
            img_path_2 = os.path.join(self.output_path, "流2_频偏分析图.png")
            fig2.savefig(img_path_2, dpi=300, bbox_inches='tight')
            print(f"流2图表已保存: {img_path_2}")
            
            pdf_path_2 = os.path.join(self.output_path, "流2_频偏分析图.pdf")
            fig2.savefig(pdf_path_2, bbox_inches='tight')
            
            # 显示图表
            plt.show()
            
            return True
            
        except Exception as e:
            print(f"绘图时出错: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def analyze_file(self, file_path=None):
        """完整的分析流程"""
        try:
            # 加载数据
            if not self.load_log_file():
                return False
            
            # 过滤数据
            self.filter_data()
            if self.filtered_data_1 is None or self.filtered_data_1.empty:
                return False
            
            # 保存结果
            self.save_results()
            
            # 绘制图表
            self.plot_data()
            
            # 显示完成消息
            msg = (f"分析完成！\n\n"
                   f"结果保存在:\n{self.output_path}\n\n"
                   f"包含:\n"
                   f"1. 频偏数据.csv（双流合并）\n"
                   f"2. 统计信息.txt\n"
                   f"3. 流1_频偏分析图.png/pdf\n"
                   f"4. 流2_频偏分析图.png/pdf")
            if self.is_single_stream:
                msg += "\n\n注：检测为上行单流，流2数据全部为0"
            
            messagebox.showinfo("分析完成", msg)
            
            return True
            
        except Exception as e:
            messagebox.showerror("分析错误", f"分析过程中出错: {str(e)}")
            return False

def main():
    """主函数"""
    # 检查依赖
    if not check_dependencies():
        input("按Enter键退出...")
        return
    
    print("="*60)
    print("5G NR PHY频偏日志分析工具 v4.0 (双流版)")
    print("="*60)
    print("功能说明:")
    print("1. 自动解析PUSCH_FREOFF_LOG数据（双流：流1+流2）")
    print("2. 支持int32(u32)和int16(u16)两种格式自动识别转换")
    print("3. 自动检测上行单流（流2连续30+个0）")
    print("4. 剔除0值（无意义数据）")
    print("5. 双流独立统计（正负最大值、平均值、中位数等）")
    print("6. 两流分别生成独立图表并保存")
    print("7. 双流数据合并为一个CSV文件")
    print("="*60)
    
    # 创建分析器
    analyzer = FreqOffsetAnalyzer()
    
    # 开始分析
    analyzer.analyze_file()

if __name__ == "__main__":
    main()
