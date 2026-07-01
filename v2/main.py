"""
DH 密钥协商仿真系统 — GUI 主程序
=================================

本模块基于 PySide6 构建图形界面，模拟 Diffie-Hellman 密钥交换的完整流程，
并支持中间人攻击（MITM）演示。

三层角色：
- 客户端：发起 DH 协商，生成素数 p 和私钥，发送加密消息
- 服务端：响应协商，生成私钥，回复加密消息
- 中间人：可选加入，拦截并解密/篡改/转发两端通信

界面分为上下两部分：
- 上部分 (70%)：客户端/中间人/服务端三个面板，呈三列分布
- 下部分 (30%)：实时操作日志，追加写入 simulation.log
"""

import sys
import datetime
import random
import hashlib
from pathlib import Path
from utils import get_random
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGroupBox,
    QPushButton, QLabel, QLineEdit, QSpinBox, QTextEdit, QSplitter,
    QApplication, QFormLayout, QFrame, QScrollArea, QGridLayout,
)
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QFont, QColor, QPalette

from my_prime import MyPrime
from crypto_engine import DHSession, aes_encrypt, aes_decrypt
from utils import quick_pow

# 日志文件路径，与 main.py 同级
LOG_FILE = Path(__file__).parent / "simulation.log"

# ── 全局样式表：深色科技风主题 ─────────────────────────────────────────
STYLE = """
QMainWindow {
    background-color: #1a1a2e;
}
QGroupBox {
    font-size: 14px;
    font-weight: bold;
    color: #e0e0e0;
    border: 2px solid #3a3a5c;
    border-radius: 10px;
    margin-top: 14px;
    padding: 12px 8px 8px 8px;
    background-color: #16213e;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 8px;
    color: #7ec8e3;
}
QLabel {
    color: #b0b0c0;
    font-size: 12px;
}
QLineEdit, QSpinBox {
    background-color: #0f0f23;
    color: #e0e0e0;
    border: 1px solid #3a3a5c;
    border-radius: 5px;
    padding: 4px 6px;
    font-size: 12px;
}
QLineEdit:focus, QSpinBox:focus {
    border-color: #7ec8e3;
}
QTextEdit {
    background-color: #0f0f23;
    color: #c0c0d0;
    border: 1px solid #3a3a5c;
    border-radius: 5px;
    font-size: 11px;
    padding: 4px;
}
QPushButton {
    background-color: #2a2a4a;
    color: #d0d0e0;
    border: 1px solid #4a4a6a;
    border-radius: 6px;
    padding: 5px 14px;
    font-size: 12px;
    font-weight: bold;
    min-width: 60px;
}
QPushButton:hover {
    background-color: #3a3a5a;
    border-color: #7ec8e3;
}
QPushButton:pressed {
    background-color: #1a1a3a;
}
QPushButton:disabled {
    background-color: #1a1a2e;
    color: #606070;
}
QPushButton#resetBtn {
    background-color: #5a3040;
    border-color: #8a5060;
}
QPushButton#resetBtn:hover {
    background-color: #7a4050;
}
QPushButton#mitmBtn {
    background-color: #3a2040;
    border-color: #6a4070;
}
QPushButton#mitmBtn:checked {
    background-color: #6a2080;
    border-color: #a040c0;
    color: #f0a0ff;
}
QPushButton#genPrimeBtn, QPushButton#negotiateBtn {
    background-color: #2a4040;
    border-color: #4a8080;
    color: #80e0e0;
}
QPushButton#genPrimeBtn:hover, QPushButton#negotiateBtn:hover {
    background-color: #3a6060;
}
QPushButton#encryptBtn {
    background-color: #2a4a2a;
    border-color: #4a8a4a;
    color: #80e080;
}
QPushButton#encryptBtn:hover {
    background-color: #3a6a3a;
}
QPushButton#sendBtn {
    background-color: #4a3a20;
    border-color: #8a6a40;
    color: #e0c080;
}
QPushButton#sendBtn:hover {
    background-color: #6a5a30;
}
QPushButton#decryptBtn {
    background-color: #2a2a4a;
    border-color: #4a4a8a;
    color: #8080e0;
}
QPushButton#decryptBtn:hover {
    background-color: #3a3a6a;
}
QFrame#infoFrame {
    background-color: #0d1b2a;
    border: 1px solid #2a3a4a;
    border-radius: 6px;
    padding: 4px;
}
QFrame#separator {
    background-color: #3a3a5c;
    max-height: 2px;
}
QSplitter::handle {
    background-color: #3a3a5c;
    height: 3px;
}
QScrollBar:vertical {
    background: #1a1a2e;
    width: 8px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #4a4a6a;
    border-radius: 4px;
    min-height: 20px;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
"""


class LogHandler:
    """日志处理器：将带颜色的日志同时输出到界面 QTextEdit 和 simulation.log 文件。"""

    def __init__(self, widget: QTextEdit):
        """
        初始化日志处理器。

        参数:
            widget: 界面中用于显示日志的只读文本框
        """
        self.widget = widget
        self.widget.setReadOnly(True)

    def log(self, msg: str, color: str = "#c0c0d0"):
        """写入一条日志，带时间戳和颜色，同时追加到日志文件。"""
        ts = datetime.datetime.now().strftime("[%H:%M:%S] ")
        line = ts + msg
        self.widget.append(f'<span style="color:{color}">{line}</span>')
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(ts + msg + "\n")

    def success(self, msg: str):
        """写入绿色成功日志。"""
        self.log(msg, "#80e080")

    def warning(self, msg: str):
        """写入橙色警告日志。"""
        self.log(msg, "#e0c080")

    def error(self, msg: str):
        """写入红色错误日志。"""
        self.log(msg, "#e08080")

    def info(self, msg: str):
        """写入蓝色信息日志。"""
        self.log(msg, "#80c0e0")


class PrimeWorker(QThread):
    """
    素数生成的异步工作线程。

    大素数生成是耗时操作（可能需要数秒）。如果在主线程中直接执行会导致界面卡死。
    本类将素数生成放到独立的 QThread 中，通过 Qt 信号 (Signal) 与主界面安全通信。

    信号:
        finished(str): 素数生成完毕，携带素数字符串
        log_signal(str): 中间进度日志，用于界面实时显示
    """

    finished = Signal(str)
    log_signal = Signal(str)

    def __init__(self, decimal_digits: int, parent=None):
        """
        初始化工作线程。

        参数:
            decimal_digits: 要生成的素数的十进制位数（100-1000）
            parent: 父 QObject，用于 Qt 的对象树管理
        """
        super().__init__(parent)
        self.decimal_digits = decimal_digits

    def run(self):
        """
        线程入口函数。

        由 Qt 在新线程中自动调用。执行流程:
        1. 发送进度日志
        2. 创建 MyPrime 实例并调用 get_prime() 生成大素数
        3. 发送结果日志
        4. 通过 finished 信号将素数传回主线程
        """
        self.log_signal.emit(f"正在生成{self.decimal_digits}位十进制素数 ...")
        mp = MyPrime()
        p = mp.get_prime(self.decimal_digits)
        self.log_signal.emit(f"素数 p={p}")
        self.finished.emit(str(p))


class InfoRow(QWidget):
    """紧凑型键值信息行组件，用于在面板中显示 DH 参数（p/g/sk/pk 等）。"""

    def __init__(self, key: str, parent=None):
        """
        初始化信息行。

        参数:
            key: 键名标签，如 "p", "sk", "peer"
        """
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(2, 1, 2, 1)
        layout.setSpacing(4)
        self.key_label = QLabel(f"<b>{key}:</b>")
        self.key_label.setFixedWidth(42)
        self.key_label.setStyleSheet("color:#8090b0; font-size:11px;")
        layout.addWidget(self.key_label)
        self.value_label = QLabel("—")
        self.value_label.setStyleSheet("color:#a0b0d0; font-size:11px;")
        self.value_label.setWordWrap(True)
        self.value_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.value_label, 1)

    def set_value(self, text: str, color: str = "#a0b0d0"):
        """设置显示值并可选地改变文字颜色。"""
        self.value_label.setText(text)
        self.value_label.setStyleSheet(f"color:{color}; font-size:11px;")


class PartyPanel(QGroupBox):
    """
    DH 参与方的统一面板基类。

    提供公共的信息显示区域（p/g/sk/pk/peer/key 等 InfoRow）和状态指示器。
    客户端、服务端、中间人面板均使用此基类，通过子类或外部组装添加各自的控件和回调。
    """

    def __init__(self, title: str, color: str, parent=None):
        """
        初始化参与方面板。

        参数:
            title: 面板标题，如 "客户端"、"中间人"、"服务端"
            color: 主题色，用于标题和状态指示
            parent: 父 QWidget
        """
        super().__init__(title, parent)
        self.party_color = color
        self.setStyleSheet(self.styleSheet().replace(
            "QGroupBox::title", f"QGroupBox::title {{ color:{color}; }}"
        ))
        self.main_layout = QVBoxLayout(self)
        self.main_layout.setSpacing(6)

        # 状态指示器：圆点 + 状态文字
        status_row = QHBoxLayout()
        self.status_dot = QLabel("●")
        self.status_dot.setStyleSheet(f"color:#606060; font-size:14px;")
        self.status_dot.setFixedWidth(18)
        status_row.addWidget(self.status_dot)
        self.status_label = QLabel("等待操作")
        self.status_label.setStyleSheet("color:#808090; font-size:11px;")
        status_row.addWidget(self.status_label)
        status_row.addStretch()
        self.main_layout.addLayout(status_row)

        # 参数信息区：p/g/sk/pk/peer/key
        self.info_frame = QFrame()
        self.info_frame.setObjectName("infoFrame")
        self.info_layout = QVBoxLayout(self.info_frame)
        self.info_layout.setSpacing(2)
        self.info_layout.setContentsMargins(6, 4, 6, 4)

        self.p_row = InfoRow("p")        # 素数
        self.g_row = InfoRow("g")        # 本原根
        self.sk_row = InfoRow("sk")      # 私钥 (secret key)
        self.pk_row = InfoRow("pk")      # 公钥 (public key)
        self.peer_row = InfoRow("peer")  # 对方公钥
        self.secret_row = InfoRow("key") # 共享秘密/AES 密钥

        for row in [self.p_row, self.g_row, self.sk_row, self.pk_row, self.peer_row, self.secret_row]:
            self.info_layout.addWidget(row)

        self.main_layout.addWidget(self.info_frame)

        # 分隔线
        sep = QFrame()
        sep.setObjectName("separator")
        sep.setFrameShape(QFrame.HLine)
        self.main_layout.addWidget(sep)

        # 自定义控件区：子类或外部通过 controls_layout 添加按钮/输入框
        self.controls_layout = QVBoxLayout()
        self.controls_layout.setSpacing(4)
        self.main_layout.addLayout(self.controls_layout)

        # 消息显示区：密文接收、解密结果等
        self.msg_layout = QVBoxLayout()
        self.msg_layout.setSpacing(2)
        self.main_layout.addLayout(self.msg_layout)

    def set_status(self, text: str, state: str = "idle"):
        """
        更新面板状态指示。

        参数:
            text: 状态文字，如 "等待操作"、"已与服务器协商"
            state: 状态类型 — "idle"(灰), "active"(黄), "ok"(绿), "error"(红)
        """
        colors = {"idle": "#606060", "active": "#e0c040", "ok": "#40e040", "error": "#e04040"}
        self.status_dot.setStyleSheet(f"color:{colors.get(state, '#606060')}; font-size:14px;")
        self.status_label.setText(text)
        self.status_label.setStyleSheet(f"color:{colors.get(state, '#c0c0c0')}; font-size:11px;")

    def clear_info(self):
        """重置所有 InfoRow 显示为默认值 '—'。"""
        rows = [self.p_row, self.g_row, self.sk_row, self.pk_row, self.peer_row, self.secret_row]
        # 中间人面板有额外的 peer2/key2 行，需要一并清理
        for attr in ('peer2_row', 'key2_row'):
            if hasattr(self, attr):
                rows.append(getattr(self, attr))
        for row in rows:
            row.set_value("—")


class MainWindow(QMainWindow):
    """
    应用主窗口。

    管理三个 DHSession（客户端/服务端/中间人）和三个 PartyPanel，
    协调 DH 协商的全流程，包括中间人拦截模式。

    关键字段:
        mitm_active: 中间人是否激活
        client_session / server_session / mitm_session: 三方 DH 会话对象
        _intercepted_client_pk: 中间人模式下截获的客户端公钥
        mitm_public_for_client / mitm_public_for_server: 中间人对两端的伪造公钥
        mitm_private: 中间人私钥（可能尚未写入 mitm_session）
        _mitm_client_shared / _mitm_server_shared: 中间人与两端各自的共享密钥
        _mitm_client_aes_key / _mitm_server_aes_key: 中间人与两端各自的 AES 密钥
    """

    def __init__(self):
        """初始化主窗口：创建 UI、DH 会话、日志系统。"""
        super().__init__()
        self.setWindowTitle("DH密钥协商仿真")
        self.resize(1500, 950)

        # 中间人是否激活的开关状态
        self.mitm_active = False

        # 三方 DH 会话对象
        self.client_session = DHSession("客户端")
        self.server_session = DHSession("服务端")
        self.mitm_session = DHSession("中间人")

        # 中间人拦截的客户端公钥
        self._intercepted_client_pk: int | None = None

        # 构建界面
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(8, 8, 8, 8)

        # ── 顶部标题栏 ──
        top_bar = QHBoxLayout()
        title_label = QLabel("🔐 DH 密钥协商仿真系统")
        title_label.setStyleSheet("color:#7ec8e3; font-size:18px; font-weight:bold;")
        top_bar.addWidget(title_label)
        top_bar.addStretch()

        self.reset_btn = QPushButton("⟳ 重置")
        self.reset_btn.setObjectName("resetBtn")
        self.reset_btn.clicked.connect(self._on_reset)
        top_bar.addWidget(self.reset_btn)

        self.mitm_toggle_btn = QPushButton("⚡ 加入中间人")
        self.mitm_toggle_btn.setObjectName("mitmBtn")
        self.mitm_toggle_btn.setCheckable(True)
        self.mitm_toggle_btn.toggled.connect(self._on_toggle_mitm)
        top_bar.addWidget(self.mitm_toggle_btn)

        main_layout.addLayout(top_bar)

        # ── 图例说明 ──
        legend = QHBoxLayout()
        legend.addStretch()
        for text, color in [("p=素数", "#80e0e0"), ("g=本原根", "#80c0e0"),
                             ("sk=私钥", "#e0a0a0"), ("pk=公钥", "#a0c0e0"),
                             ("peer=对方公钥", "#c0a0e0"), ("key=AES密钥", "#80e080")]:
            lbl = QLabel(f"<span style='color:{color};font-size:10px;'>● {text}</span>")
            legend.addWidget(lbl)
        legend.addStretch()
        main_layout.addLayout(legend)

        # ── 可拖拽分割布局：上部分7，下部分3 ──
        splitter = QSplitter(Qt.Vertical)
        top_widget = QWidget()
        top_layout = QHBoxLayout(top_widget)
        top_layout.setSpacing(12)
        top_layout.setContentsMargins(0, 4, 0, 0)

        # 三个参与方面板
        self.client_panel = self._build_client_panel()
        self.mitm_panel = self._build_mitm_panel()
        self.server_panel = self._build_server_panel()

        top_layout.addWidget(self.client_panel, 1)
        top_layout.addWidget(self.mitm_panel, 1)
        top_layout.addWidget(self.server_panel, 1)

        self.mitm_panel.setVisible(False)  # 默认隐藏中间人面板

        splitter.addWidget(top_widget)

        # ── 日志区域 ──
        log_container = QWidget()
        log_layout = QVBoxLayout(log_container)
        log_layout.setContentsMargins(0, 0, 0, 0)
        log_header = QLabel("📋 操作日志")
        log_header.setStyleSheet("color:#8090b0; font-size:12px; font-weight:bold; padding: 2px 0;")
        log_layout.addWidget(log_header)
        self.log_widget = QTextEdit()
        self.log = LogHandler(self.log_widget)
        log_layout.addWidget(self.log_widget)

        splitter.addWidget(log_container)
        splitter.setStretchFactor(0, 7)  # 上部分占70%
        splitter.setStretchFactor(1, 3)  # 下部分占30%

        main_layout.addWidget(splitter)

        self.log.log("应用启动完成", "#7ec8e3")

    # ══════════════════════════════════════════════════════════════════
    #  面板构建方法
    # ══════════════════════════════════════════════════════════════════

    def _build_client_panel(self) -> PartyPanel:
        """构建客户端面板，包含素数生成、私钥管理、协商、加解密等全部控件。"""
        panel = PartyPanel("🖥  客户端", "#7ec8e3")

        # 素数位数选择
        r1 = QHBoxLayout()
        r1.addWidget(QLabel("位数:"))
        self.client_digits = QSpinBox()
        self.client_digits.setRange(100, 1000)
        self.client_digits.setValue(100)
        self.client_digits.setToolTip("素数p的位数(100-1000)")
        r1.addWidget(self.client_digits)
        r1.addStretch()
        panel.controls_layout.addLayout(r1)

        # 生成素数按钮
        self.client_gen_p_btn = QPushButton("🔢 生成素数 p")
        self.client_gen_p_btn.setObjectName("genPrimeBtn")
        self.client_gen_p_btn.clicked.connect(self._on_client_gen_p)
        panel.controls_layout.addWidget(self.client_gen_p_btn)

        # 私钥生成和手动输入
        r2 = QHBoxLayout()
        self.client_sk_btn = QPushButton("🔑 生成私钥")
        self.client_sk_btn.clicked.connect(self._on_client_gen_sk)
        r2.addWidget(self.client_sk_btn)
        self.client_sk_input = QLineEdit()
        self.client_sk_input.setPlaceholderText("或手动输入私钥")
        self.client_sk_input.editingFinished.connect(self._on_client_sk_edited)
        r2.addWidget(self.client_sk_input)
        panel.controls_layout.addLayout(r2)

        # 协商按钮：发送 p, g, pk 给对方
        self.client_negotiate_btn = QPushButton("🤝 协商")
        self.client_negotiate_btn.setObjectName("negotiateBtn")
        self.client_negotiate_btn.clicked.connect(self._on_client_negotiate)
        panel.controls_layout.addWidget(self.client_negotiate_btn)

        # 明文输入
        r3 = QHBoxLayout()
        r3.addWidget(QLabel("明文:"))
        self.client_plaintext = QLineEdit()
        self.client_plaintext.setPlaceholderText("输入要加密的明文")
        r3.addWidget(self.client_plaintext)
        panel.controls_layout.addLayout(r3)

        # 加密并发送按钮
        self.client_send_btn = QPushButton("🔒 加密并发送")
        self.client_send_btn.setObjectName("sendBtn")
        self.client_send_btn.clicked.connect(self._on_client_send)
        panel.controls_layout.addWidget(self.client_send_btn)

        # 接收密文显示区
        panel.msg_layout.addWidget(QLabel("<span style='color:#8090b0;'>📥 收到密文:</span>"))
        self.client_received_cipher = QTextEdit()
        self.client_received_cipher.setReadOnly(True)
        self.client_received_cipher.setMaximumHeight(60)
        self.client_received_cipher.setPlaceholderText("收到的密文将显示在此")
        panel.msg_layout.addWidget(self.client_received_cipher)

        # 解密按钮和解密结果
        r5 = QHBoxLayout()
        self.client_decrypt_btn = QPushButton("🔓 解密")
        self.client_decrypt_btn.setObjectName("decryptBtn")
        self.client_decrypt_btn.clicked.connect(self._on_client_decrypt)
        r5.addWidget(self.client_decrypt_btn)
        self.client_decrypted_output = QTextEdit()
        self.client_decrypted_output.setReadOnly(True)
        self.client_decrypted_output.setMaximumHeight(50)
        self.client_decrypted_output.setPlaceholderText("解密后的明文")
        r5.addWidget(self.client_decrypted_output)
        panel.msg_layout.addLayout(r5)

        return panel

    def _build_mitm_panel(self) -> PartyPanel:
        """构建中间人面板，包含与两端独立的协商、拦截、解密和转发控件。"""
        panel = PartyPanel("⚠  中间人", "#e0a040")

        # 复用默认的 peer/secret 行作为 client-side (peer1/key1)
        panel.peer_row.key_label.setText("<b>peer1:</b>")
        panel.secret_row.key_label.setText("<b>key1:</b>")

        # 添加 server-side 的额外信息行 (peer2/key2)
        panel.peer2_row = InfoRow("peer2")
        panel.key2_row = InfoRow("key2")
        panel.info_layout.addWidget(panel.peer2_row)
        panel.info_layout.addWidget(panel.key2_row)

        # 私钥生成按钮和手动输入（与两端共用一个私钥以简化演示）
        r1 = QHBoxLayout()
        self.mitm_sk_btn = QPushButton("🔑 生成私钥")
        self.mitm_sk_btn.clicked.connect(self._on_mitm_gen_sk)
        r1.addWidget(self.mitm_sk_btn)
        self.mitm_sk_input = QLineEdit()
        self.mitm_sk_input.setPlaceholderText("或手动输入(与两端相同)")
        self.mitm_sk_input.editingFinished.connect(self._on_mitm_sk_edited)
        r1.addWidget(self.mitm_sk_input)
        panel.controls_layout.addLayout(r1)

        # 协商按钮：分别与客户端和服务端协商
        r2 = QHBoxLayout()
        self.mitm_negotiate_client_btn = QPushButton("🤝 与客户端协商")
        self.mitm_negotiate_client_btn.setObjectName("negotiateBtn")
        self.mitm_negotiate_client_btn.clicked.connect(self._on_mitm_negotiate_client)
        r2.addWidget(self.mitm_negotiate_client_btn)
        self.mitm_negotiate_server_btn = QPushButton("🤝 与服务端协商")
        self.mitm_negotiate_server_btn.setObjectName("negotiateBtn")
        self.mitm_negotiate_server_btn.clicked.connect(self._on_mitm_negotiate_server)
        r2.addWidget(self.mitm_negotiate_server_btn)
        panel.controls_layout.addLayout(r2)

        # --- 客户端方向拦截区 ---
        panel.msg_layout.addWidget(QLabel("<span style='color:#e0a040;'>📥 客户端发来密文:</span>"))
        self.mitm_client_cipher = QTextEdit()
        self.mitm_client_cipher.setReadOnly(True)
        self.mitm_client_cipher.setMaximumHeight(55)
        self.mitm_client_cipher.setPlaceholderText("拦截的客户端密文")
        panel.msg_layout.addWidget(self.mitm_client_cipher)

        r3 = QHBoxLayout()
        self.mitm_decrypt_client_btn = QPushButton("🔓 解密")
        self.mitm_decrypt_client_btn.setObjectName("decryptBtn")
        self.mitm_decrypt_client_btn.clicked.connect(self._on_mitm_decrypt_client)
        r3.addWidget(self.mitm_decrypt_client_btn)
        self.mitm_client_plain = QTextEdit()
        self.mitm_client_plain.setReadOnly(True)
        self.mitm_client_plain.setMaximumHeight(45)
        self.mitm_client_plain.setPlaceholderText("解密后明文")
        r3.addWidget(self.mitm_client_plain)
        panel.msg_layout.addLayout(r3)

        # --- 服务端方向拦截区 ---
        panel.msg_layout.addWidget(QLabel("<span style='color:#e0a040;'>📥 服务端发来密文:</span>"))
        self.mitm_server_cipher = QTextEdit()
        self.mitm_server_cipher.setReadOnly(True)
        self.mitm_server_cipher.setMaximumHeight(55)
        self.mitm_server_cipher.setPlaceholderText("拦截的服务端密文")
        panel.msg_layout.addWidget(self.mitm_server_cipher)

        r4 = QHBoxLayout()
        self.mitm_decrypt_server_btn = QPushButton("🔓 解密")
        self.mitm_decrypt_server_btn.setObjectName("decryptBtn")
        self.mitm_decrypt_server_btn.clicked.connect(self._on_mitm_decrypt_server)
        r4.addWidget(self.mitm_decrypt_server_btn)
        self.mitm_server_plain = QTextEdit()
        self.mitm_server_plain.setReadOnly(True)
        self.mitm_server_plain.setMaximumHeight(45)
        self.mitm_server_plain.setPlaceholderText("解密后明文")
        r4.addWidget(self.mitm_server_plain)
        panel.msg_layout.addLayout(r4)

        # 中间人主动发送（篡改/伪造）区域
        r5 = QHBoxLayout()
        r5.addWidget(QLabel("明文:"))
        self.mitm_plaintext = QLineEdit()
        self.mitm_plaintext.setPlaceholderText("输入要伪造/转发的消息")
        r5.addWidget(self.mitm_plaintext)
        panel.controls_layout.addLayout(r5)

        r6 = QHBoxLayout()
        self.mitm_send_client_btn = QPushButton("📤 发给客户端")
        self.mitm_send_client_btn.setObjectName("sendBtn")
        self.mitm_send_client_btn.clicked.connect(self._on_mitm_send_client)
        r6.addWidget(self.mitm_send_client_btn)
        self.mitm_send_server_btn = QPushButton("📤 发给服务端")
        self.mitm_send_server_btn.setObjectName("sendBtn")
        self.mitm_send_server_btn.clicked.connect(self._on_mitm_send_server)
        r6.addWidget(self.mitm_send_server_btn)
        panel.controls_layout.addLayout(r6)

        return panel

    def _build_server_panel(self) -> PartyPanel:
        """构建服务端面板，与客户端对称，包含私钥管理、协商、加解密等控件。"""
        panel = PartyPanel("🖥  服务端", "#80e080")

        # 私钥生成和手动输入
        r1 = QHBoxLayout()
        self.server_sk_btn = QPushButton("🔑 生成私钥")
        self.server_sk_btn.clicked.connect(self._on_server_gen_sk)
        r1.addWidget(self.server_sk_btn)
        self.server_sk_input = QLineEdit()
        self.server_sk_input.setPlaceholderText("或手动输入私钥")
        self.server_sk_input.editingFinished.connect(self._on_server_sk_edited)
        r1.addWidget(self.server_sk_input)
        panel.controls_layout.addLayout(r1)

        # 协商按钮
        self.server_negotiate_btn = QPushButton("🤝 协商")
        self.server_negotiate_btn.setObjectName("negotiateBtn")
        self.server_negotiate_btn.clicked.connect(self._on_server_negotiate)
        panel.controls_layout.addWidget(self.server_negotiate_btn)

        # 明文输入
        r2 = QHBoxLayout()
        r2.addWidget(QLabel("明文:"))
        self.server_plaintext = QLineEdit()
        self.server_plaintext.setPlaceholderText("输入要加密的明文")
        r2.addWidget(self.server_plaintext)
        panel.controls_layout.addLayout(r2)

        # 加密并发送按钮
        self.server_send_btn = QPushButton("🔒 加密并发送")
        self.server_send_btn.setObjectName("sendBtn")
        self.server_send_btn.clicked.connect(self._on_server_send)
        panel.controls_layout.addWidget(self.server_send_btn)

        # 接收密文显示区
        panel.msg_layout.addWidget(QLabel("<span style='color:#8090b0;'>📥 收到密文:</span>"))
        self.server_received_cipher = QTextEdit()
        self.server_received_cipher.setReadOnly(True)
        self.server_received_cipher.setMaximumHeight(60)
        self.server_received_cipher.setPlaceholderText("收到的密文将显示在此")
        panel.msg_layout.addWidget(self.server_received_cipher)

        # 解密按钮和解密结果
        r4 = QHBoxLayout()
        self.server_decrypt_btn = QPushButton("🔓 解密")
        self.server_decrypt_btn.setObjectName("decryptBtn")
        self.server_decrypt_btn.clicked.connect(self._on_server_decrypt)
        r4.addWidget(self.server_decrypt_btn)
        self.server_decrypted_output = QTextEdit()
        self.server_decrypted_output.setReadOnly(True)
        self.server_decrypted_output.setMaximumHeight(50)
        self.server_decrypted_output.setPlaceholderText("解密后的明文")
        r4.addWidget(self.server_decrypted_output)
        panel.msg_layout.addLayout(r4)

        return panel

    # ══════════════════════════════════════════════════════════════════
    #  工具方法
    # ══════════════════════════════════════════════════════════════════

    def _trunc(self, val: int, n: int = 30) -> str:
        """超长数值截断显示：保留首尾各13字符，中间用'…'替代。"""
        s = str(val)
        if len(s) <= n:
            return s
        return s[:13] + "…" + s[-13:]

    def _refresh_client_info(self):
        """刷新客户端面板的所有 InfoRow 显示值。"""
        p = self.client_panel
        s = self.client_session
        p.p_row.set_value(self._trunc(s.p) if s.p else "—", "#80e0e0" if s.p else None)
        p.g_row.set_value(self._trunc(s.g) if s.g else "—", "#80c0e0" if s.g else None)
        p.sk_row.set_value(self._trunc(s.private_key) if s.private_key else "—", "#e0a0a0" if s.private_key else None)
        p.pk_row.set_value(self._trunc(s.public_key) if s.public_key else "—", "#a0c0e0" if s.public_key else None)
        # peer: MITM 模式下显示中间人的伪造公钥，正常模式下显示服务端公钥
        if self.mitm_active and hasattr(self, 'mitm_public_for_client') and self.mitm_public_for_client:
            p.peer_row.set_value(self._trunc(self.mitm_public_for_client), "#c0a0e0")
        elif not self.mitm_active and self.server_session.public_key:
            p.peer_row.set_value(self._trunc(self.server_session.public_key), "#c0a0e0")
        else:
            p.peer_row.set_value("—")
        p.secret_row.set_value(self._trunc(s.shared_secret) if s.shared_secret else "—", "#80e080" if s.shared_secret else None)

    def _refresh_server_info(self):
        """刷新服务端面板的所有 InfoRow 显示值。"""
        p = self.server_panel
        s = self.server_session
        p.p_row.set_value(self._trunc(s.p) if s.p else "—", "#80e0e0" if s.p else None)
        p.g_row.set_value(self._trunc(s.g) if s.g else "—", "#80c0e0" if s.g else None)
        p.sk_row.set_value(self._trunc(s.private_key) if s.private_key else "—", "#e0a0a0" if s.private_key else None)
        p.pk_row.set_value(self._trunc(s.public_key) if s.public_key else "—", "#a0c0e0" if s.public_key else None)
        p.peer_row.set_value(self._trunc(self.mitm_public_for_server) if self.mitm_active and hasattr(self, 'mitm_public_for_server') and self.mitm_public_for_server else (self._trunc(self._intercepted_client_pk) if not self.mitm_active and hasattr(self, '_intercepted_client_pk') and self._intercepted_client_pk else "—"), "#c0a0e0")
        p.secret_row.set_value(self._trunc(s.shared_secret) if s.shared_secret else "—", "#80e080" if s.shared_secret else None)

    def _refresh_mitm_info(self):
        """刷新中间人面板的所有 InfoRow 显示值（两端独立显示）。"""
        p = self.mitm_panel
        ms = self.mitm_session
        p.p_row.set_value(self._trunc(ms.p) if ms.p else "—", "#80e0e0" if ms.p else None)
        p.g_row.set_value(self._trunc(ms.g) if ms.g else "—", "#80c0e0" if ms.g else None)
        sk = int(self.mitm_sk_input.text()) if self.mitm_sk_input.text().strip() else (self.mitm_private if hasattr(self, 'mitm_private') else None)
        p.sk_row.set_value(self._trunc(sk) if sk else "—", "#e0a0a0" if sk else None)
        p.pk_row.set_value(self._trunc(ms.public_key) if ms.public_key else "—", "#a0c0e0" if ms.public_key else None)
        # peer1 = 截获的客户端公钥
        cpk = self._intercepted_client_pk if hasattr(self, '_intercepted_client_pk') else None
        p.peer_row.set_value(self._trunc(cpk) if cpk else "—", "#c0a0e0" if cpk else None)
        # key1 = 与客户端的共享密钥
        sk1 = self._mitm_client_shared if hasattr(self, '_mitm_client_shared') else None
        p.secret_row.set_value(self._trunc(sk1) if sk1 else "—", "#80e080" if sk1 else None)
        # peer2 = 服务端公钥
        spk = self.server_session.public_key
        p.peer2_row.set_value(self._trunc(spk) if spk else "—", "#c0a0e0" if spk else None)
        # key2 = 与服务端的共享密钥
        sk2 = self._mitm_server_shared if hasattr(self, '_mitm_server_shared') else None
        p.key2_row.set_value(self._trunc(sk2) if sk2 else "—", "#80e080" if sk2 else None)

    # ══════════════════════════════════════════════════════════════════
    #  客户端事件处理
    # ══════════════════════════════════════════════════════════════════

    def _on_client_gen_p(self):
        """点击"生成素数 p"：启动后台线程异步生成大素数。"""
        digits = self.client_digits.value()
        self.client_gen_p_btn.setEnabled(False)
        self.client_panel.set_status("正在生成素数...", "active")
        self.log.info(f"客户端: 正在生成{digits}位十进制素数 ...")
        self.worker = PrimeWorker(digits)
        self.worker.log_signal.connect(self.log.info)
        self.worker.finished.connect(self._on_client_p_ready)
        self.worker.start()

    def _on_client_p_ready(self, p_str: str):
        """素数生成完毕的回调：保存素数，计算本原根 g，刷新面板显示。"""
        self.client_gen_p_btn.setEnabled(True)
        p = int(p_str)
        mp = MyPrime()
        g = mp.get_primitive_root(p)
        self.client_session.p = p
        self.client_session.g = g
        self._refresh_client_info()
        self.client_panel.set_status("素数已生成", "ok")
        self.log.success(f"客户端: 生成 p={self._trunc(p)}, g={self._trunc(g)}")

    def _on_client_gen_sk(self):
        """点击"生成私钥"：随机生成50位十进制私钥并填入输入框。"""

        sk = get_random(50)
        self.client_sk_input.setText(str(sk))
        self._apply_client_sk(sk)

    def _on_client_sk_edited(self):
        """手动编辑私钥输入框后的处理：解析并应用输入的私钥值。"""
        txt = self.client_sk_input.text().strip()
        if txt:
            try:
                self._apply_client_sk(int(txt))
            except ValueError:
                self.log.error("客户端: 私钥格式错误")

    def _apply_client_sk(self, sk: int):
        """将私钥写入客户端会话，若 p/g 已就绪则同步计算公钥并刷新面板。"""
        self.client_session.set_private_key(sk)
        if self.client_session.p and self.client_session.g:
            self.client_session.compute_public_key()
            self._refresh_client_info()
            self.client_panel.set_status("密钥已就绪", "ok")
            self.log.success(f"客户端: sk={self._trunc(sk)}, pk={self._trunc(self.client_session.public_key)}")
        else:
            self._refresh_client_info()
            self.log.warning(f"客户端: sk={self._trunc(sk)} (等待p)")

    def _on_client_negotiate(self):
        """点击"协商"：将客户端的 p, g, pk 发送给对方（根据 MITM 模式路由）。"""
        if self.client_session.public_key is None or self.client_session.p is None:
            self.log.error("客户端: 请先生成素数p和私钥")
            return
        if self.mitm_active:
            # MITM 模式下：将 p, g 复制给中间人，截获客户端公钥
            self.mitm_session.p = self.client_session.p
            self.mitm_session.g = self.client_session.g
            self._intercepted_client_pk = self.client_session.public_key
            self._refresh_client_info()
            self._refresh_mitm_info()
            self.log.warning(f"客户端 → 中间人: p, g, pk={self._trunc(self.client_session.public_key)}")
        else:
            # 正常模式下：将 p, g 复制给服务端
            self.server_session.p = self.client_session.p
            self.server_session.g = self.client_session.g
            self._intercepted_client_pk = self.client_session.public_key
            self._refresh_server_info()
            self.log.info(f"客户端 → 服务端: p, g, pk={self._trunc(self.client_session.public_key)}")

    def _on_client_send(self):
        """点击"加密并发送"：使用 AES 加密明文，根据 MITM 模式路由密文。"""
        pt = self.client_plaintext.text()
        if not pt:
            self.log.error("客户端: 请输入明文")
            return
        if self.client_session.aes_key is None:
            self.log.error("客户端: 尚未协商，无会话密钥")
            return
        ct = aes_encrypt(self.client_session.aes_key, pt)
        self.log.success(f"客户端: 已加密 (密文长度={len(ct)}字符)")
        if self.mitm_active:
            self.mitm_client_cipher.setPlainText(ct)
            self.log.warning("客户端 → 中间人: 密文已发送")
        else:
            self.server_received_cipher.setPlainText(ct)
            self.log.info("客户端 → 服务端: 密文已发送")

    def _on_client_decrypt(self):
        """点击"解密"：使用客户端会话密钥解密收到的密文并显示明文。"""
        ct = self.client_received_cipher.toPlainText().strip()
        if not ct:
            self.log.error("客户端: 未收到密文")
            return
        if self.client_session.aes_key is None:
            self.log.error("客户端: 无会话密钥")
            return
        try:
            pt = aes_decrypt(self.client_session.aes_key, ct)
            self.client_decrypted_output.setPlainText(pt)
            self.log.success(f"客户端: 解密成功 — {pt}")
        except Exception as e:
            self.log.error(f"客户端: 解密失败 — {e}")

    # ══════════════════════════════════════════════════════════════════
    #  服务端事件处理
    # ══════════════════════════════════════════════════════════════════

    def _on_server_gen_sk(self):
        """点击"生成私钥"：随机生成50位十进制私钥并填入输入框。"""
        sk = get_random(50)
        self.server_sk_input.setText(str(sk))
        self._apply_server_sk(sk)

    def _on_server_sk_edited(self):
        """手动编辑私钥输入框后的处理：解析并应用输入的私钥值。"""
        txt = self.server_sk_input.text().strip()
        if txt:
            try:
                self._apply_server_sk(int(txt))
            except ValueError:
                self.log.error("服务端: 私钥格式错误")

    def _apply_server_sk(self, sk: int):
        """将私钥写入服务端会话，若 p/g 已就绪则同步计算公钥并刷新面板。"""
        self.server_session.set_private_key(sk)
        if self.server_session.p and self.server_session.g:
            self.server_session.compute_public_key()
            self._refresh_server_info()
            self.server_panel.set_status("密钥已就绪", "ok")
            self.log.success(f"服务端: sk={self._trunc(sk)}, pk={self._trunc(self.server_session.public_key)}")
        else:
            self._refresh_server_info()
            self.log.warning(f"服务端: sk={self._trunc(sk)} (等待p)")

    def _on_server_negotiate(self):
        """点击"协商"：服务端发起协商。

        行为分两种模式:
        - MITM 模式：向中间人的伪造公钥计算共享密钥，中间人同步计算与服务端的共享密钥
        - 正常模式：直接使用截获的客户端公钥计算共享密钥，同时通知客户端计算
        """
        if self.server_session.public_key is None:
            self.log.error("服务端: 请先生成私钥")
            return
        if self.mitm_active:
            # MITM 模式：服务端以为是和客户端协商，实际是中间人的伪造公钥
            peer_pk = self.mitm_public_for_server if hasattr(self, 'mitm_public_for_server') else None
            if peer_pk is None:
                self.log.error("服务端: 等待中间人协商")
                return
            self.server_session.compute_shared_secret(peer_pk)
            self._refresh_server_info()
            self.server_panel.set_status("已与中间人协商", "ok")
            self.log.success(f"服务端: 与中间人协商完成")

            # 中间人也计算与服务端的共享密钥（使用服务端的公钥）
            sk = int(self.mitm_sk_input.text()) if self.mitm_sk_input.text() else self.mitm_private
            self._mitm_server_shared = quick_pow(self.server_session.public_key, sk, self.server_session.p)
            self._mitm_server_aes_key = hashlib.sha256(str(self._mitm_server_shared).encode()).digest()
            self._refresh_mitm_info()
            self.mitm_panel.set_status("已获取两边会话密钥", "ok")
            self.log.warning(f"中间人: 已计算与服务端的共享密钥")
        else:
            # 正常模式：服务端直接与客户端协商
            peer_pk = self._intercepted_client_pk if hasattr(self, '_intercepted_client_pk') else None
            if peer_pk is None:
                self.log.error("服务端: 等待客户端协商")
                return
            self.server_session.compute_shared_secret(peer_pk)
            self._refresh_server_info()
            self.server_panel.set_status("已与客户端协商", "ok")
            # 客户端也完成协商计算
            self.client_session.compute_shared_secret(self.server_session.public_key)
            self._refresh_client_info()
            self.client_panel.set_status("已与服务器协商", "ok")
            self.log.success("客户端 ↔ 服务端: DH协商完成")

    def _on_server_send(self):
        """点击"加密并发送"：使用 AES 加密明文，根据 MITM 模式路由密文。"""
        pt = self.server_plaintext.text()
        if not pt:
            self.log.error("服务端: 请输入明文")
            return
        if self.server_session.aes_key is None:
            self.log.error("服务端: 尚未协商，无会话密钥")
            return
        ct = aes_encrypt(self.server_session.aes_key, pt)
        self.log.success(f"服务端: 已加密 (密文长度={len(ct)}字符)")
        if self.mitm_active:
            self.mitm_server_cipher.setPlainText(ct)
            self.log.warning("服务端 → 中间人: 密文已发送")
        else:
            self.client_received_cipher.setPlainText(ct)
            self.log.info("服务端 → 客户端: 密文已发送")

    def _on_server_decrypt(self):
        """点击"解密"：使用服务端会话密钥解密收到的密文并显示明文。"""
        ct = self.server_received_cipher.toPlainText().strip()
        if not ct:
            self.log.error("服务端: 未收到密文")
            return
        if self.server_session.aes_key is None:
            self.log.error("服务端: 无会话密钥")
            return
        try:
            pt = aes_decrypt(self.server_session.aes_key, ct)
            self.server_decrypted_output.setPlainText(pt)
            self.log.success(f"服务端: 解密成功 — {pt}")
        except Exception as e:
            self.log.error(f"服务端: 解密失败 — {e}")

    # ══════════════════════════════════════════════════════════════════
    #  中间人事件处理
    # ══════════════════════════════════════════════════════════════════

    def _on_mitm_gen_sk(self):
        """点击"生成私钥"：生成与两端统一的中间人私钥，并尝试计算公钥。"""
        sk = get_random(50)
        self.mitm_sk_input.setText(str(sk))
        self.mitm_private = sk
        self._mitm_try_compute_pk()
        self._refresh_mitm_info()
        self.mitm_panel.set_status("私钥已生成", "ok")
        self.log.warning(f"中间人: sk={self._trunc(sk)}")

    def _on_mitm_sk_edited(self):
        """手动编辑中间人私钥输入框后的处理。"""
        txt = self.mitm_sk_input.text().strip()
        if txt:
            try:
                self.mitm_private = int(txt)
                self._mitm_try_compute_pk()
                self._refresh_mitm_info()
                self.log.warning(f"中间人: 私钥已更新")
            except ValueError:
                self.log.error("中间人: 私钥格式错误")

    def _mitm_try_compute_pk(self):
        """当中间人的私钥、p、g 全部就绪时，计算公钥并写入 mitm_session。"""
        if (hasattr(self, 'mitm_private') and self.mitm_private is not None
                and self.mitm_session.p is not None
                and self.mitm_session.g is not None):
            self.mitm_session.set_private_key(self.mitm_private)
            self.mitm_session.compute_public_key()
            self.log.warning(f"中间人: pk={self._trunc(self.mitm_session.public_key)}")

    def _on_mitm_negotiate_client(self):
        """点击"与客户端协商"：中间人用伪造公钥与客户端完成 DH 协商。

        同时计算:
        - 客户端使用中间人的伪造公钥计算共享密钥
        - 中间人使用截获的客户端公钥计算共享密钥
        - 派生对应的 AES 密钥
        """
        if not hasattr(self, 'mitm_private') or self.mitm_private is None:
            self.log.error("中间人: 请先生成私钥")
            return
        if self.mitm_session.p is None:
            self.log.error("中间人: 等待客户端发送p,g")
            return
        if not hasattr(self, '_intercepted_client_pk') or self._intercepted_client_pk is None:
            self.log.error("中间人: 等待客户端协商")
            return

        sk = self.mitm_private
        self.mitm_session.set_private_key(sk)
        mpk = self.mitm_session.compute_public_key()
        self.mitm_public_for_client = mpk

        # 客户端使用中间人的伪造公钥计算共享密钥（被欺骗）
        self.client_session.compute_shared_secret(mpk)
        self._refresh_client_info()
        self.client_panel.peer_row.set_value(self._trunc(mpk), "#c0a0e0")
        self.client_panel.set_status("已与中间人协商(被欺骗)", "ok")

        # 中间人使用截获的客户端公钥计算共享密钥
        self._mitm_client_shared = quick_pow(self._intercepted_client_pk, sk, self.mitm_session.p)
        self._mitm_client_aes_key = hashlib.sha256(str(self._mitm_client_shared).encode()).digest()
        self._refresh_mitm_info()
        self.mitm_panel.set_status("已获取客户端会话密钥", "ok")
        self.log.warning(f"中间人 → 客户端: 伪造公钥={self._trunc(mpk)}")
        self.log.warning("中间人: 已计算与客户端的共享密钥")

    def _on_mitm_negotiate_server(self):
        """点击"与服务端协商"：中间人将 p, g 和伪造公钥转发给服务端，冒充客户端发起协商。

        前置条件：已与客户端完成协商（mitm_public_for_client 已生成）。
        """
        if not hasattr(self, 'mitm_private') or self.mitm_private is None:
            self.log.error("中间人: 请先生成私钥")
            return
        if self.mitm_public_for_client is None:
            self.log.error("中间人: 请先与客户端协商")
            return

        # 将客户端的 p, g 和中间人的伪造公钥转发给服务端
        self.server_session.p = self.mitm_session.p
        self.server_session.g = self.mitm_session.g
        self.mitm_public_for_server = self.mitm_public_for_client
        self._refresh_mitm_info()
        self._refresh_server_info()
        self.log.warning(f"中间人 → 服务端: 转发p,g和伪造公钥={self._trunc(self.mitm_public_for_server)}")
        self.log.info("服务端: 已收到参数，请生成私钥后协商")

    def _on_mitm_decrypt_client(self):
        """中间人使用与客户端的会话密钥解密拦截的密文。"""
        ct = self.mitm_client_cipher.toPlainText().strip()
        if not ct:
            self.log.error("中间人: 客户端未发来密文")
            return
        if not hasattr(self, '_mitm_client_aes_key'):
            self.log.error("中间人: 无客户端会话密钥")
            return
        try:
            pt = aes_decrypt(self._mitm_client_aes_key, ct)
            self.mitm_client_plain.setPlainText(pt)
            self.log.warning(f"中间人: 解密客户端消息 — {pt}")
        except Exception as e:
            self.log.error(f"中间人: 解密客户端失败 — {e}")

    def _on_mitm_decrypt_server(self):
        """中间人使用与服务端的会话密钥解密拦截的密文。"""
        ct = self.mitm_server_cipher.toPlainText().strip()
        if not ct:
            self.log.error("中间人: 服务端未发来密文")
            return
        if not hasattr(self, '_mitm_server_aes_key'):
            self.log.error("中间人: 无服务端会话密钥")
            return
        try:
            pt = aes_decrypt(self._mitm_server_aes_key, ct)
            self.mitm_server_plain.setPlainText(pt)
            self.log.warning(f"中间人: 解密服务端消息 — {pt}")
        except Exception as e:
            self.log.error(f"中间人: 解密服务端失败 — {e}")

    def _on_mitm_send_client(self):
        """中间人使用与客户端的会话密钥加密消息后发给客户端（可篡改/伪造）。"""
        pt = self.mitm_plaintext.text()
        if not pt:
            self.log.error("中间人: 请输入明文")
            return
        if not hasattr(self, '_mitm_client_aes_key'):
            self.log.error("中间人: 无客户端会话密钥")
            return
        ct = aes_encrypt(self._mitm_client_aes_key, pt)
        self.client_received_cipher.setPlainText(ct)
        self.log.warning(f"中间人 → 客户端: 加密消息已发送")

    def _on_mitm_send_server(self):
        """中间人使用与服务端的会话密钥加密消息后发给服务端（可篡改/伪造）。"""
        pt = self.mitm_plaintext.text()
        if not pt:
            self.log.error("中间人: 请输入明文")
            return
        if not hasattr(self, '_mitm_server_aes_key'):
            self.log.error("中间人: 无服务端会话密钥")
            return
        ct = aes_encrypt(self._mitm_server_aes_key, pt)
        self.server_received_cipher.setPlainText(ct)
        self.log.warning(f"中间人 → 服务端: 加密消息已发送")

    # ══════════════════════════════════════════════════════════════════
    #  全局事件处理
    # ══════════════════════════════════════════════════════════════════

    def _on_toggle_mitm(self, checked: bool):
        """切换中间人模式开关：激活时显示中间人面板和拦截日志，关闭时恢复直连。"""
        self.mitm_active = checked
        self.mitm_panel.setVisible(checked)
        if checked:
            self.mitm_toggle_btn.setText("⚡ 移除中间人")
            self.mitm_panel.set_status("等待拦截", "active")
            self.log.warning("=== ⚠ 中间人已加入，消息将被拦截 ===")
        else:
            self.mitm_toggle_btn.setText("⚡ 加入中间人")
            self.log.info("=== 中间人已移除，正常直连通信 ===")

    def _on_reset(self):
        """重置所有状态：重新创建三个 DHSession，清空所有 UI 控件和中间人临时属性。"""
        self.client_session = DHSession("客户端")
        self.server_session = DHSession("服务端")
        self.mitm_session = DHSession("中间人")

        # 清空面板显示
        for panel in [self.client_panel, self.server_panel, self.mitm_panel]:
            panel.clear_info()
            panel.set_status("等待操作", "idle")

        # 清除中间人相关的临时属性
        for attr in ('_intercepted_client_pk', 'mitm_public_for_client',
                     'mitm_public_for_server', 'mitm_private',
                     '_mitm_client_shared', '_mitm_server_shared',
                     '_mitm_client_aes_key', '_mitm_server_aes_key'):
            if hasattr(self, attr):
                delattr(self, attr)

        # 清空所有输入框和文本框
        self.client_sk_input.clear()
        self.server_sk_input.clear()
        self.mitm_sk_input.clear()
        self.client_plaintext.clear()
        self.server_plaintext.clear()
        self.mitm_plaintext.clear()
        self.client_received_cipher.clear()
        self.server_received_cipher.clear()
        self.mitm_client_cipher.clear()
        self.mitm_server_cipher.clear()
        self.client_decrypted_output.clear()
        self.server_decrypted_output.clear()
        self.mitm_client_plain.clear()
        self.mitm_server_plain.clear()

        self.log.info("=== 已重置所有状态 ===")


def run():
    """应用入口：创建 QApplication，应用全局样式，显示主窗口，进入事件循环。"""
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    run()