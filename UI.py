import matplotlib
matplotlib.use('TkAgg')
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import queue
import time
import ctypes
import os

if os.name == "nt":
    for npcap_dir in (r"C:\Windows\System32\Npcap", r"C:\Windows\SysWOW64\Npcap"):
        if os.path.isdir(npcap_dir):
            os.environ["PATH"] = npcap_dir + os.pathsep + os.environ.get("PATH", "")
            try:
                os.add_dll_directory(npcap_dir)
            except (AttributeError, OSError):
                pass

import scapy.all as scapy
from scapy.utils import wrpcap
from scapy.compat import raw
from scapy.layers.inet import IP, TCP, UDP, ICMP
import subprocess
import re
import matplotlib
import winreg
matplotlib.use('Agg')  # 改用 Agg 后端
import matplotlib.pyplot as plt
import sys
if getattr(sys, 'frozen', False):
    matplotlib.use('Agg')  # 打包环境使用Agg
else:
    matplotlib.use('TkAgg')  # 开发环境使用TkAgg
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from collections import deque
from matplotlib import rcParams
from scapy.utils import rdpcap



# 设置中文字体为 SimHei
rcParams['font.sans-serif'] = ['SimHei']
rcParams['axes.unicode_minus'] = False  # 防止负号显示为方块


# ------------------------
# Helper: detect interfaces & type (启发式)
# ------------------------
def detect_interfaces_with_type():
    """改进的网络接口检测函数，避免资源泄漏"""
    results = []

    try:
        iface_list = scapy.get_if_list()
    except Exception:
        iface_list = []

    print(f"Scapy 发现的接口: {iface_list}")

    # 使用一次性 PowerShell 查询，避免频繁创建进程
    iface_info_map = {}
    try:
        ps_command = """
        Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -or $_.Status -eq 'Disconnected'} |
        Select-Object Name, InterfaceDescription, InterfaceGuid, MacAddress, Status, InterfaceType |
        ConvertTo-Json
        """

        # 使用超时机制，避免进程挂起
        process = subprocess.Popen(
            ['powershell', '-Command', ps_command],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW
        )

        # 等待进程完成，设置超时时间
        try:
            stdout, stderr = process.communicate(timeout=10)  # 10秒超时
            if process.returncode == 0 and stdout.strip():
                import json
                adapters = json.loads(stdout) if not stdout.startswith('[') else json.loads(stdout)

                if not isinstance(adapters, list):
                    adapters = [adapters]

                for adapter in adapters:
                    if adapter.get('Name'):
                        guid = adapter.get('InterfaceGuid', '').strip('{}')
                        iface_info_map[guid.upper()] = {
                            'name': adapter['Name'],
                            'description': adapter.get('InterfaceDescription', ''),
                            'type': adapter.get('InterfaceType', '')
                        }
            else:
                print(f"PowerShell 执行失败: {stderr}")

        except subprocess.TimeoutExpired:
            print("PowerShell 命令超时，强制终止进程")
            process.kill()
            stdout, stderr = process.communicate()

    except Exception as e:
        print(f"PowerShell 命令执行失败: {e}")

    # 处理每个接口
    for dev in iface_list:
        dev_str = str(dev)
        interface_type = "Unknown"
        friendly_name = dev_str

        # 从接口名称中提取 GUID
        guid_match = re.search(r'\{([A-F0-9-]+)\}', dev_str, re.IGNORECASE)
        if guid_match:
            guid = guid_match.group(1).upper()
            if guid in iface_info_map:
                info = iface_info_map[guid]
                friendly_name = info['name']
                interface_type = classify_interface_by_description(info['description'])

        # 最终分类
        if interface_type == "Unknown":
            interface_type = classify_interface_by_description(dev_str)

        display_name = f"{friendly_name}" if friendly_name != dev_str else dev_str
        results.append((dev, display_name, interface_type))

    return results


def classify_interface_by_description(description):
    """根据描述信息分类接口类型"""
    desc_lower = str(description).lower()

    if any(wireless in desc_lower for wireless in ['wireless', 'wifi', 'wlan', '802.11', '无线', 'wi-fi']):
        return "Wi-Fi"
    elif any(wired in desc_lower for wired in ['ethernet', 'gigabit', 'fast ethernet', 'lan', '有线']):
        return "Ethernet"
    elif 'bluetooth' in desc_lower:
        return "Bluetooth"
    elif any(virtual in desc_lower for virtual in ['virtual', 'vmware', 'virtualbox', 'vbox', 'hyper-v']):
        return "Virtual"
    elif 'loopback' in desc_lower:
        return "Loopback"
    else:
        return "Unknown"

# ------------------------
# Packet capture thread
# ------------------------
def sniff_background(iface, pkt_queue, stop_event):
    def _stop_filter(x):
        return stop_event.is_set()

    try:
        print(f"Sniffing on interface: {iface}")
        scapy.sniff(iface=iface,
                    prn=lambda p: pkt_queue.put((time.time(), p)),
                    store=False,
                    stop_filter=_stop_filter)
    except Exception as e:
        print(f"Error during sniffing: {str(e)}")
        pkt_queue.put(("__ERROR__", str(e)))


# Test
def hide_console():
    """隐藏控制台窗口 - 简化版"""
    if getattr(sys, 'frozen', False):
        try:
            import ctypes
            whnd = ctypes.windll.kernel32.GetConsoleWindow()
            if whnd:
                # 最简单有效的方法 - 直接隐藏
                ctypes.windll.user32.SetWindowLongPtrW(whnd, -20, 0x00000080)
                ctypes.windll.user32.SetWindowPos(whnd, 0, 0, 0, 1, 1, 0x0040)
        except:
            pass
 # Test

# ------------------------
# UI 主类
# ------------------------
class WiresharkLikeApp:
    def _configure_visual_style(self):
        self.colors = {
            "bg": "#0f172a",
            "panel": "#111827",
            "panel_alt": "#162033",
            "line": "#263449",
            "text": "#e5e7eb",
            "muted": "#94a3b8",
            "accent": "#38bdf8",
            "accent_dark": "#0ea5e9",
            "success": "#22c55e",
            "warning": "#f59e0b",
            "danger": "#ef4444",
            "tree": "#0b1220",
            "tree_alt": "#111827",
            "select": "#164e63",
        }

        self.root.configure(bg=self.colors["bg"])
        self.root.minsize(1080, 720)

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", font=("Microsoft YaHei UI", 10))
        style.configure("App.TFrame", background=self.colors["bg"])
        style.configure("Panel.TFrame", background=self.colors["panel"])
        style.configure("Card.TFrame", background=self.colors["panel_alt"])
        style.configure("TLabel", background=self.colors["bg"], foreground=self.colors["text"])
        style.configure("Muted.TLabel", background=self.colors["panel"], foreground=self.colors["muted"])
        style.configure("Title.TLabel", background=self.colors["bg"], foreground=self.colors["text"],
                        font=("Microsoft YaHei UI", 18, "bold"))
        style.configure("Subtitle.TLabel", background=self.colors["bg"], foreground=self.colors["muted"],
                        font=("Microsoft YaHei UI", 9))
        style.configure("Section.TLabel", background=self.colors["panel"], foreground=self.colors["text"],
                        font=("Microsoft YaHei UI", 11, "bold"))
        style.configure("Metric.TLabel", background=self.colors["panel_alt"], foreground=self.colors["text"],
                        font=("Microsoft YaHei UI", 15, "bold"))
        style.configure("MetricCaption.TLabel", background=self.colors["panel_alt"], foreground=self.colors["muted"],
                        font=("Microsoft YaHei UI", 9))
        style.configure("Status.TLabel", background="#0b1220", foreground=self.colors["muted"],
                        padding=(12, 7))

        style.configure("TButton", background="#1f2937", foreground=self.colors["text"],
                        bordercolor=self.colors["line"], focusthickness=0, padding=(12, 7))
        style.map("TButton", background=[("active", "#273449"), ("pressed", "#1b2535")])
        style.configure("Accent.TButton", background=self.colors["accent_dark"], foreground="#ffffff",
                        bordercolor=self.colors["accent_dark"], padding=(14, 8))
        style.map("Accent.TButton", background=[("active", self.colors["accent"]), ("pressed", "#0284c7")])

        style.configure("TCombobox", fieldbackground="#0b1220", background="#1f2937",
                        foreground=self.colors["text"], arrowcolor=self.colors["text"],
                        bordercolor=self.colors["line"], padding=6)
        style.map("TCombobox", fieldbackground=[("readonly", "#0b1220")],
                  foreground=[("readonly", self.colors["text"])])

        style.configure("Treeview", background=self.colors["tree"], foreground=self.colors["text"],
                        fieldbackground=self.colors["tree"], bordercolor=self.colors["line"],
                        rowheight=30, font=("Consolas", 10))
        style.configure("Treeview.Heading", background="#1e293b", foreground=self.colors["text"],
                        relief="flat", font=("Microsoft YaHei UI", 10, "bold"), padding=(8, 8))
        style.map("Treeview", background=[("selected", self.colors["select"])],
                  foreground=[("selected", "#ffffff")])

        style.configure("TNotebook", background=self.colors["panel"], borderwidth=0)
        style.configure("TNotebook.Tab", background="#1f2937", foreground=self.colors["muted"],
                        padding=(16, 8), borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", self.colors["panel_alt"])],
                  foreground=[("selected", self.colors["text"])])

        style.configure("Vertical.TPanedwindow", background=self.colors["bg"])
        style.configure("Horizontal.TPanedwindow", background=self.colors["panel"])
        style.configure("Vertical.TScrollbar", background="#1f2937", troughcolor="#0b1220",
                        bordercolor=self.colors["line"], arrowcolor=self.colors["muted"])
        style.configure("Horizontal.TScrollbar", background="#1f2937", troughcolor="#0b1220",
                        bordercolor=self.colors["line"], arrowcolor=self.colors["muted"])

    def _metric_card(self, parent, caption, variable):
        card = ttk.Frame(parent, style="Card.TFrame", padding=(18, 12))
        ttk.Label(card, text=caption, style="MetricCaption.TLabel").pack(anchor="w")
        ttk.Label(card, textvariable=variable, style="Metric.TLabel").pack(anchor="w", pady=(3, 0))
        return card

    def _build_text_view(self, parent, title, height):
        wrapper = ttk.Frame(parent, style="Panel.TFrame", padding=(14, 12))
        ttk.Label(wrapper, text=title, style="Section.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 8))

        body = ttk.Frame(wrapper, style="Panel.TFrame")
        body.grid(row=1, column=0, sticky="nsew")
        wrapper.columnconfigure(0, weight=1)
        wrapper.rowconfigure(1, weight=1)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)

        text = tk.Text(
            body,
            wrap="none",
            height=height,
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=self.colors["line"],
            highlightcolor=self.colors["accent"],
            bg="#0b1220",
            fg=self.colors["text"],
            insertbackground=self.colors["text"],
            selectbackground=self.colors["select"],
            font=("Consolas", 10),
            padx=10,
            pady=10,
        )
        text.grid(row=0, column=0, sticky="nsew")

        v_scroll = ttk.Scrollbar(body, orient="vertical", command=text.yview)
        h_scroll = ttk.Scrollbar(body, orient="horizontal", command=text.xview)
        v_scroll.grid(row=0, column=1, sticky="ns")
        h_scroll.grid(row=1, column=0, sticky="ew")
        text.configure(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set, state="disabled")
        return wrapper, text

    def _reset_flow_chart(self):
        self.ax.clear()
        self.fig.patch.set_facecolor(self.colors["panel"])
        self.ax.set_facecolor("#0b1220")
        self.ax.set_title("流量可视化", color=self.colors["text"], pad=14)
        self.ax.set_xlabel("时间 (秒)", color=self.colors["muted"])
        self.ax.set_ylabel("流量 (字节/秒)", color=self.colors["muted"])
        self.ax.tick_params(colors=self.colors["muted"])
        for spine in self.ax.spines.values():
            spine.set_color(self.colors["line"])
        self.ax.grid(True, linestyle="--", linewidth=0.8, color="#334155", alpha=0.55)
        self.ax.legend(["流量 (字节/秒)"], facecolor=self.colors["panel"], edgecolor=self.colors["line"],
                       labelcolor=self.colors["text"])
        self.fig.tight_layout()
        self.canvas.draw_idle()

    def update_flow_chart(self):
        """更新流量图表的线程函数"""
        print("流量图表更新线程启动")
        last_update_time = time.time()

        # 检查 matplotlib 后端
        print(f"Matplotlib 后端: {matplotlib.get_backend()}")

        while self.capturing:
            try:
                current_time = time.time()

                # 每秒更新一次图表
                if current_time - last_update_time >= self.flow_update_interval:
                    # 计算最近一秒内的总流量
                    one_second_ago = current_time - 1
                    total_bytes = 0

                    # 检查所有捕获的数据包
                    packet_count = 0
                    for ts, pkt in self.captured_packets:
                        if ts >= one_second_ago:
                            total_bytes += len(pkt)
                            packet_count += 1

                    print(f"当前流量: {total_bytes} 字节/秒, 包数: {packet_count}")

                    # 使用主线程更新图表
                    self.root.after(0, self._update_chart_gui, current_time, total_bytes)

                    last_update_time = current_time

                time.sleep(0.1)  # 短暂休眠以减少CPU使用

            except Exception as e:
                print(f"流量图表更新错误: {e}")
                import traceback
                traceback.print_exc()
                time.sleep(1)

    def _update_chart_gui(self, current_time, total_bytes):
        """在主线程中更新GUI"""
        try:
            # 更新流量数据
            self.flow_time_window.append(current_time)
            self.flow_data_window.append(total_bytes)

            # 如果数据点超过窗口大小，移除旧数据
            if len(self.flow_time_window) > self.flow_window_size:
                self.flow_time_window.popleft()
                self.flow_data_window.popleft()

            if not self.flow_time_window:
                return

            # 计算相对时间（从第一个时间点开始）
            if len(self.flow_time_window) > 1:
                start_time = self.flow_time_window[0]
                relative_times = [t - start_time for t in self.flow_time_window]

                self.ax.clear()
                self.ax.plot(relative_times, list(self.flow_data_window),
                             label='流量 (字节/秒)', color=self.colors["accent"],
                             marker='o', markersize=4, linewidth=2.2)
                self.ax.fill_between(relative_times, list(self.flow_data_window),
                                     color=self.colors["accent"], alpha=0.16)
                self.fig.patch.set_facecolor(self.colors["panel"])
                self.ax.set_facecolor("#0b1220")
                self.ax.set_title('流量可视化 (最近{}秒)'.format(self.flow_window_size),
                                  color=self.colors["text"], pad=14)
                self.ax.set_xlabel('时间 (秒)', color=self.colors["muted"])
                self.ax.set_ylabel('流量 (字节/秒)', color=self.colors["muted"])
                self.ax.tick_params(colors=self.colors["muted"])
                for spine in self.ax.spines.values():
                    spine.set_color(self.colors["line"])
                self.ax.grid(True, linestyle='--', linewidth=0.8, color="#334155", alpha=0.55)
                self.ax.legend(facecolor=self.colors["panel"], edgecolor=self.colors["line"],
                               labelcolor=self.colors["text"])
                self.fig.tight_layout()

                # 使用 draw_idle() 替代 draw() 以提高兼容性
                self.canvas.draw_idle()

                print(f"图表更新: {len(self.flow_data_window)} 个数据点")
        except Exception as e:
            print(f"图表更新错误: {e}")

    def on_closing(self):
        """处理窗口关闭事件，确保所有线程正确退出"""
        print("正在关闭应用程序...")

        # 设置停止标志
        self.capturing = False

        # 如果有停止事件，设置它
        if self.stop_event:
            self.stop_event.set()

        # 等待抓包线程结束（最多等待3秒）
        if self.capture_thread and self.capture_thread.is_alive():
            print("等待抓包线程结束...")
            self.capture_thread.join(timeout=3.0)
            if self.capture_thread.is_alive():
                print("抓包线程未正常结束，强制退出")

        # 等待流量图表线程结束（最多等待2秒）
        if self.flow_thread and self.flow_thread.is_alive():
            print("等待流量图表线程结束...")
            self.flow_thread.join(timeout=2.0)
            if self.flow_thread.is_alive():
                print("流量图表线程未正常结束，强制退出")

        # 关闭matplotlib图形以释放资源
        if hasattr(self, 'fig'):
            plt.close(self.fig)

        # 销毁主窗口
        self.root.destroy()

        # 强制退出进程（确保所有线程终止）
        print("应用程序已关闭")
        os._exit(0)  # 强制退出进程

    def __init__(self, root):
        self.root = root
        self.root.title("Network Capture Studio")
        self.root.geometry("1280x840")
        self._configure_visual_style()

        self.packet_count_var = tk.StringVar(value="0")
        self.capture_state_var = tk.StringVar(value="待命")
        self.interface_count_var = tk.StringVar(value="0")

        shell = ttk.Frame(root, style="App.TFrame", padding=(18, 16, 18, 10))
        shell.pack(fill="both", expand=True)
        shell.columnconfigure(0, weight=1)
        shell.rowconfigure(2, weight=1)

        # 顶部标题与操作区
        header = ttk.Frame(shell, style="App.TFrame")
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)

        title_box = ttk.Frame(header, style="App.TFrame")
        title_box.grid(row=0, column=0, sticky="w")
        ttk.Label(title_box, text="Network Capture Studio", style="Title.TLabel").pack(anchor="w")
        ttk.Label(title_box, text="实时抓包、PCAP 导入导出与流量可视化工作台",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(2, 0))

        actions = ttk.Frame(header, style="App.TFrame")
        actions.grid(row=0, column=1, sticky="e")
        ttk.Button(actions, text="导出全部", command=self.export_all_pcap).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="导出选中", command=self.export_selected_pcap).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="打开 PCAP", command=self.open_pcap_file).pack(side="left")

        control_panel = ttk.Frame(shell, style="Panel.TFrame", padding=(16, 14))
        control_panel.grid(row=1, column=0, sticky="ew", pady=(16, 12))
        control_panel.columnconfigure(1, weight=1)

        ttk.Label(control_panel, text="网络接口", style="Muted.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.iface_var = tk.StringVar()
        self.iface_combo = ttk.Combobox(control_panel, textvariable=self.iface_var, state="readonly")
        self.iface_combo.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        ttk.Button(control_panel, text="刷新", command=self.refresh_ifaces).grid(row=0, column=2, padx=(0, 10))
        self.start_btn = ttk.Button(control_panel, text="开始抓包", command=self.toggle_capture, style="Accent.TButton")
        self.start_btn.grid(row=0, column=3)

        metric_row = ttk.Frame(control_panel, style="Panel.TFrame")
        metric_row.grid(row=1, column=0, columnspan=4, sticky="ew", pady=(14, 0))
        for i in range(3):
            metric_row.columnconfigure(i, weight=1, uniform="metric")
        self._metric_card(metric_row, "数据包", self.packet_count_var).grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self._metric_card(metric_row, "状态", self.capture_state_var).grid(row=0, column=1, sticky="ew", padx=(0, 10))
        self._metric_card(metric_row, "接口数", self.interface_count_var).grid(row=0, column=2, sticky="ew")

        # 主工作区
        workspace = ttk.PanedWindow(shell, orient="vertical", style="Vertical.TPanedwindow")
        workspace.grid(row=2, column=0, sticky="nsew")

        list_panel = ttk.Frame(workspace, style="Panel.TFrame", padding=(14, 12))
        list_panel.columnconfigure(0, weight=1)
        list_panel.rowconfigure(1, weight=1)
        ttk.Label(list_panel, text="数据包列表", style="Section.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 8))

        cols = ("No", "Time", "Source", "Destination", "Proto", "Len", "Info")
        self.tree = ttk.Treeview(list_panel, columns=cols, show="headings", selectmode="browse")
        for c in cols:
            self.tree.heading(c, text=c)
            if c == "Info":
                self.tree.column(c, width=360, anchor="w", stretch=True)
            elif c == "No":
                self.tree.column(c, width=56, anchor="center", stretch=False)
            elif c == "Len":
                self.tree.column(c, width=76, anchor="center", stretch=False)
            elif c == "Proto":
                self.tree.column(c, width=88, anchor="center", stretch=False)
            elif c == "Time":
                self.tree.column(c, width=110, anchor="center", stretch=False)
            else:
                self.tree.column(c, width=170, anchor="w")

        tree_scroll = ttk.Scrollbar(list_panel, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)

        self.tree.grid(row=1, column=0, sticky="nsew")
        tree_scroll.grid(row=1, column=1, sticky="ns")

        self.tree.bind("<<TreeviewSelect>>", self.on_tree_select)

        # 详情和图表区域
        detail_panel = ttk.Frame(workspace, style="Panel.TFrame", padding=(0, 0))
        detail_panel.columnconfigure(0, weight=1)
        detail_panel.rowconfigure(0, weight=1)
        workspace.add(list_panel, weight=3)
        workspace.add(detail_panel, weight=2)

        self.notebook = ttk.Notebook(detail_panel)
        self.notebook.grid(row=0, column=0, sticky="nsew")

        # 详情标签页
        detail_frame = ttk.Frame(self.notebook, style="Panel.TFrame", padding=(12, 12))
        detail_frame.columnconfigure(0, weight=1)
        detail_frame.rowconfigure(0, weight=1)
        self.notebook.add(detail_frame, text="包详情")

        detail_split = ttk.PanedWindow(detail_frame, orient="horizontal", style="Horizontal.TPanedwindow")
        detail_split.grid(row=0, column=0, sticky="nsew")
        detail_text_frame, self.detail_text = self._build_text_view(detail_split, "Packet Details", 12)
        hex_text_frame, self.hex_text = self._build_text_view(detail_split, "Hex Dump", 12)
        detail_split.add(detail_text_frame, weight=3)
        detail_split.add(hex_text_frame, weight=2)

        # 流量图标签页
        flow_frame = ttk.Frame(self.notebook, style="Panel.TFrame", padding=(14, 14))
        flow_frame.columnconfigure(0, weight=1)
        flow_frame.rowconfigure(0, weight=1)
        self.notebook.add(flow_frame, text="流量图")

        # 创建图表并嵌入Tkinter窗口
        self.fig, self.ax = plt.subplots(figsize=(10, 6))
        self.canvas = FigureCanvasTkAgg(self.fig, master=flow_frame)
        canvas_widget = self.canvas.get_tk_widget()
        canvas_widget.configure(bg=self.colors["panel"], highlightthickness=0)
        canvas_widget.grid(row=0, column=0, sticky="nsew")

        # 初始化图表
        self._reset_flow_chart()

        # status bar
        self.status = tk.StringVar(value="准备就绪")
        ttk.Label(root, textvariable=self.status, style="Status.TLabel", anchor="w").pack(side="bottom", fill="x")

        # state
        self.pkt_queue = queue.Queue()
        self.captured_packets = []
        self.capture_thread = None
        self.flow_thread = None
        self.stop_event = None
        self.capturing = False
        self.pkt_counter = 0
        self.exported_pcap_path = None

        # flow update settings
        self.flow_window_size = 30
        self.flow_time_window = deque(maxlen=self.flow_window_size)
        self.flow_data_window = deque(maxlen=self.flow_window_size)
        self.flow_update_interval = 1

        # 添加窗口关闭事件处理
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)

        # 初始化界面
        self.refresh_ifaces()
        self.root.after(200, self._poll_queue_and_update_ui)

    def refresh_ifaces(self):
        try:
            items = []
            for dev, desc, t in detect_interfaces_with_type():
                friendly = f"{dev}   ({desc})   [{t}]"
                items.append(friendly)
            self.iface_combo["values"] = items
            if items:
                self.iface_combo.current(0)
            self.interface_count_var.set(str(len(items)))
            self.status.set(f"接口已刷新，共检测到 {len(items)} 个接口")
        except Exception as e:
            messagebox.showerror("错误", f"获取接口失败: {e}")

    def _extract_devname(self, combo_value):
        if not combo_value:
            return ""
        return combo_value.split("   (")[0].strip()

    def toggle_capture(self):
        if not self.capturing:
            iface_sel = self.iface_var.get()
            if not iface_sel:
                messagebox.showwarning("提示", "请先选择接口")
                return
            iface = self._extract_devname(iface_sel)
            self.stop_event = threading.Event()

            # 启动抓包线程
            self.capture_thread = threading.Thread(
                target=sniff_background,
                args=(iface, self.pkt_queue, self.stop_event),
                daemon=True
            )
            self.capture_thread.start()

            # 启动流量更新线程
            self.flow_thread = threading.Thread(
                target=self.update_flow_chart,
                daemon=True
            )
            self.flow_thread.start()

            self.capturing = True
            self.start_btn.config(text="停止抓包")
            self.capture_state_var.set("抓包中")
            self.status.set(f"正在抓包：{iface}")

            # 清空数据
            self.captured_packets.clear()
            self.pkt_counter = 0
            self.packet_count_var.set("0")
            for item in self.tree.get_children():
                self.tree.delete(item)

            # 清空流量数据
            self.flow_time_window.clear()
            self.flow_data_window.clear()

            # 重置图表
            self._reset_flow_chart()

        else:
            self.stop_event.set()
            self.capturing = False
            self.start_btn.config(text="开始抓包")
            self.capture_state_var.set("已停止")
            self.status.set("停止抓包")

    def _poll_queue_and_update_ui(self):
        updated = False
        while True:
            try:
                item = self.pkt_queue.get_nowait()
            except queue.Empty:
                break

            if isinstance(item, tuple) and item and item[0] == "__ERROR__":
                err = item[1]
                messagebox.showerror("抓包错误", f"抓包线程出错: {err}")
                self.status.set("抓包异常停止")
                self.capturing = False
                self.start_btn.config(text="开始抓包")
                self.capture_state_var.set("异常")
                continue

            ts, pkt = item
            self.captured_packets.append((ts, pkt))
            self.pkt_counter += 1

            # 格式化时间
            try:
                t_str = time.strftime("%H:%M:%S", time.localtime(ts))
            except Exception:
                t_str = str(ts)

            # 获取源和目的地址
            src = pkt[IP].src if IP in pkt else (pkt.src if hasattr(pkt, "src") else "")
            dst = pkt[IP].dst if IP in pkt else (pkt.dst if hasattr(pkt, "dst") else "")

            # 协议识别
            proto = "Unknown"
            if TCP in pkt:
                proto = "TCP"
            elif UDP in pkt:
                proto = "UDP"
            elif ICMP in pkt:
                proto = "ICMP"
            elif IP in pkt:
                proto = f"IP({pkt[IP].proto})"

            length = len(pkt)
            info = pkt.summary()

            # 插入到树形视图
            self.tree.insert("", "end", iid=str(self.pkt_counter - 1),
                             values=(self.pkt_counter, t_str, src, dst, proto, length, info))
            updated = True

        if updated:
            self.packet_count_var.set(str(len(self.captured_packets)))
            self.status.set(f"已抓到 {len(self.captured_packets)} 个数据包")
        self.root.after(200, self._poll_queue_and_update_ui)

    def on_tree_select(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx < 0 or idx >= len(self.captured_packets):
            return

        ts, pkt = self.captured_packets[idx]

        # 在详情开头添加时间戳信息
        timestamp_info = f"=== 数据包捕获时间戳 ===\n"
        timestamp_info += f"格式化时间: {time.ctime(ts)}\n"
        timestamp_info += f"时间戳 (秒): {ts}\n"
        timestamp_info += f"相对时间: {ts - self.captured_packets[0][0]:.6f} 秒 (相对于第一个包)\n"
        timestamp_info += "=" * 50 + "\n\n"

        # 包详情
        try:
            layers = pkt.show(dump=True)
        except Exception:
            layers = str(pkt.summary())

        # 十六进制转储
        try:
            raw_bytes = raw(pkt)
            hex_lines = []
            width = 16
            for i in range(0, len(raw_bytes), width):
                chunk = raw_bytes[i:i + width]
                hex_bytes = " ".join(f"{b:02x}" for b in chunk)
                ascii_part = "".join((chr(b) if 32 <= b < 127 else ".") for b in chunk)
                hex_lines.append(f"{i:08x}  {hex_bytes:<48}  {ascii_part}")
            hex_text = "\n".join(hex_lines)
        except Exception:
            hex_text = "无法获取原始数据"

        # 更新详情文本
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert(tk.END, timestamp_info + layers)
        self.detail_text.configure(state="disabled")

        # 更新十六进制文本
        self.hex_text.configure(state="normal")
        self.hex_text.delete("1.0", tk.END)
        self.hex_text.insert(tk.END, hex_text)
        self.hex_text.configure(state="disabled")

    def export_all_pcap(self):
        if not self.captured_packets:
            messagebox.showwarning("提示", "当前没有抓到任何包")
            return
        filename = filedialog.asksaveasfilename(
            defaultextension=".pcap",
            filetypes=[("PCAP 文件", "*.pcap"), ("All files", "*.*")]
        )
        if not filename:
            return
        try:
            pkts_only = [pkt for (_, pkt) in self.captured_packets]
            wrpcap(filename, pkts_only)
            self.exported_pcap_path = filename
            messagebox.showinfo("成功", f"已导出 {len(pkts_only)} 个包到:\n{filename}")
            self.status.set(f"已导出 pcap：{filename}")
        except Exception as e:
            messagebox.showerror("导出失败", f"写入 pcap 失败: {e}")

    def export_selected_pcap(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("提示", "请先选择一行包")
            return
        idx = int(sel[0])
        if idx >= len(self.captured_packets):
            return

        ts, pkt = self.captured_packets[idx]
        filename = filedialog.asksaveasfilename(
            defaultextension=".pcap",
            filetypes=[("PCAP 文件", "*.pcap"), ("All files", "*.*")]
        )
        if not filename:
            return
        try:
            wrpcap(filename, pkt)
            messagebox.showinfo("成功", f"已导出选中报文到:\n{filename}")
            self.exported_pcap_path = filename
            self.status.set(f"已导出 pcap：{filename}")
        except Exception as e:
            messagebox.showerror("导出失败", f"写入 pcap 失败: {e}")

    def open_pcap_file(self):
        # 选择文件
        ppath = filedialog.askopenfilename(
            filetypes=[("PCAP 文件", "*.pcap"), ("All files", "*.*")]
        )
        if not ppath:
            return

        try:
            # 清空旧数据
            self.captured_packets.clear()
            self.pkt_counter = 0
            for item in self.tree.get_children():
                self.tree.delete(item)
            self.packet_count_var.set("0")
            self.capture_state_var.set("载入中")

            # 读取 pcap 文件
            pkts = rdpcap(ppath)

            for pkt in pkts:
                ts = time.time()  # 没有原始时间戳，用当前时间代替
                self.captured_packets.append((ts, pkt))
                self.pkt_counter += 1

                # 格式化时间
                t_str = time.strftime("%H:%M:%S", time.localtime(ts))

                # 获取源和目的地址
                src = pkt[IP].src if IP in pkt else (pkt.src if hasattr(pkt, "src") else "")
                dst = pkt[IP].dst if IP in pkt else (pkt.dst if hasattr(pkt, "dst") else "")

                # 协议识别
                proto = "Unknown"
                if TCP in pkt:
                    proto = "TCP"
                elif UDP in pkt:
                    proto = "UDP"
                elif ICMP in pkt:
                    proto = "ICMP"
                elif IP in pkt:
                    proto = f"IP({pkt[IP].proto})"

                length = len(pkt)
                info = pkt.summary()

                # 插入到树形视图
                self.tree.insert("", "end", iid=str(self.pkt_counter - 1),
                                 values=(self.pkt_counter, t_str, src, dst, proto, length, info))

            self.packet_count_var.set(str(len(pkts)))
            self.capture_state_var.set("已载入")
            self.status.set(f"已从 pcap 加载 {len(pkts)} 个数据包")

        except Exception as e:
            self.capture_state_var.set("载入失败")
            messagebox.showerror("打开失败", f"读取 pcap 文件失败: {e}")


if __name__ == "__main__":
    # 如果是打包版本，启动隐藏线程
    if getattr(sys, 'frozen', False):
        hide_thread = threading.Thread(target=hide_console, daemon=True)
        hide_thread.start()
    root = tk.Tk()
    app = WiresharkLikeApp(root)
    root.mainloop()
