
"""
DH 密钥协商仿真系统 — GUI 主程序 (v3)
=====================================

v3 新特性：
- 缩小客户端/中间人/服务端面板，留出足够间距
- 消息发送时播放动画：虚线箭头 + 信封沿路径飞行，持续3秒
"""

import sys
import datetime
import time
import math
import hashlib
from pathlib import Path
from utils import get_random, quick_pow
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGroupBox,
    QPushButton, QLabel, QLineEdit, QSpinBox, QTextEdit, QSplitter,
    QApplication, QFrame, QSizePolicy,
)
from PySide6.QtCore import Qt, QThread, Signal, QTimer, QPointF, QPoint, QRectF, QEvent
from PySide6.QtGui import QFont, QColor, QPainter, QPen, QPainterPath, QPolygonF

from my_prime import MyPrime
from crypto_engine import DHSession, aes_encrypt, aes_decrypt

LOG_FILE = Path(__file__).parent / "simulation.log"

# ── 全局样式表：深色科技风主题 (v3 紧凑版) ────────────────────────────
STYLE = """
QMainWindow {
    background-color: #1a1a2e;
}
QGroupBox {
    font-size: 12px;
    font-weight: bold;
    color: #e0e0e0;
    border: 2px solid #3a3a5c;
    border-radius: 8px;
    margin-top: 12px;
    padding: 8px 6px 6px 6px;
    background-color: #16213e;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 6px;
    color: #7ec8e3;
}
QLabel {
    color: #b0b0c0;
    font-size: 11px;
}
QLineEdit, QSpinBox {
    background-color: #0f0f23;
    color: #e0e0e0;
    border: 1px solid #3a3a5c;
    border-radius: 4px;
    padding: 3px 5px;
    font-size: 11px;
}
QLineEdit:focus, QSpinBox:focus {
    border-color: #7ec8e3;
}
QTextEdit {
    background-color: #0f0f23;
    color: #c0c0d0;
    border: 1px solid #3a3a5c;
    border-radius: 4px;
    font-size: 10px;
    padding: 3px;
}
QPushButton {
    background-color: #2a2a4a;
    color: #d0d0e0;
    border: 1px solid #4a4a6a;
    border-radius: 5px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: bold;
    min-width: 50px;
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
    border-radius: 4px;
    padding: 2px;
}
QFrame#separator {
    background-color: #3a3a5c;
    max-height: 1px;
}
QSplitter::handle {
    background-color: #3a3a5c;
    height: 3px;
}
QScrollBar:vertical {
    background: #1a1a2e;
    width: 6px;
    border-radius: 3px;
}
QScrollBar::handle:vertical {
    background: #4a4a6a;
    border-radius: 3px;
    min-height: 16px;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
"""


class LogHandler:
    """日志处理器：将带颜色的日志同时输出到界面 QTextEdit 和 simulation.log 文件。"""

    def __init__(self, widget: QTextEdit):
        self.widget = widget
        self.widget.setReadOnly(True)

    def log(self, msg: str, color: str = "#c0c0d0"):
        ts = datetime.datetime.now().strftime("[%H:%M:%S] ")
        line = ts + msg
        self.widget.append(f'<span style="color:{color}">{line}</span>')
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(ts + msg + "\n")

    def success(self, msg: str):
        self.log(msg, "#80e080")

    def warning(self, msg: str):
        self.log(msg, "#e0c080")

    def error(self, msg: str):
        self.log(msg, "#e08080")

    def info(self, msg: str):
        self.log(msg, "#80c0e0")


class PrimeWorker(QThread):
    """素数生成的异步工作线程。"""

    finished = Signal(str)
    log_signal = Signal(str)

    def __init__(self, decimal_digits: int, parent=None):
        super().__init__(parent)
        self.decimal_digits = decimal_digits

    def run(self):
        self.log_signal.emit(f"正在生成{self.decimal_digits}位十进制素数 ...")
        mp = MyPrime()
        p = mp.get_prime(self.decimal_digits)
        self.log_signal.emit(f"素数 p={p}")
        self.finished.emit(str(p))


class InfoRow(QWidget):
    """紧凑型键值信息行组件。"""

    def __init__(self, key: str, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(1, 0, 1, 0)
        layout.setSpacing(2)
        self.key_label = QLabel(f"<b>{key}:</b>")
        self.key_label.setFixedWidth(36)
        self.key_label.setStyleSheet("color:#8090b0; font-size:10px;")
        layout.addWidget(self.key_label)
        self.value_label = QLabel("—")
        self.value_label.setStyleSheet("color:#a0b0d0; font-size:10px;")
        self.value_label.setWordWrap(True)
        self.value_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.value_label, 1)

    def set_value(self, text: str, color: str = "#a0b0d0"):
        self.value_label.setText(text)
        self.value_label.setStyleSheet(f"color:{color}; font-size:10px;")


class PartyPanel(QGroupBox):
    """DH 参与方的统一面板基类（v3 紧凑版）。"""

    def __init__(self, title: str, color: str, parent=None):
        super().__init__(title, parent)
        self.party_color = color
        self.main_layout = QVBoxLayout(self)
        self.main_layout.setSpacing(4)
        self.main_layout.setContentsMargins(4, 2, 4, 2)

        # 状态指示器
        status_row = QHBoxLayout()
        self.status_dot = QLabel("●")
        self.status_dot.setStyleSheet(f"color:#606060; font-size:11px;")
        self.status_dot.setFixedWidth(14)
        status_row.addWidget(self.status_dot)
        self.status_label = QLabel("等待操作")
        self.status_label.setStyleSheet("color:#808090; font-size:10px;")
        status_row.addWidget(self.status_label)
        status_row.addStretch()
        self.main_layout.addLayout(status_row)

        # 参数信息区
        self.info_frame = QFrame()
        self.info_frame.setObjectName("infoFrame")
        self.info_layout = QVBoxLayout(self.info_frame)
        self.info_layout.setSpacing(1)
        self.info_layout.setContentsMargins(3, 2, 3, 2)

        self.p_row = InfoRow("p")
        self.g_row = InfoRow("g")
        self.sk_row = InfoRow("sk")
        self.pk_row = InfoRow("pk")
        self.peer_row = InfoRow("peer")
        self.secret_row = InfoRow("key")

        for row in [self.p_row, self.g_row, self.sk_row, self.pk_row, self.peer_row, self.secret_row]:
            self.info_layout.addWidget(row)

        self.main_layout.addWidget(self.info_frame)

        # 分隔线
        sep = QFrame()
        sep.setObjectName("separator")
        sep.setFrameShape(QFrame.HLine)
        self.main_layout.addWidget(sep)

        # 自定义控件区
        self.controls_layout = QVBoxLayout()
        self.controls_layout.setSpacing(3)
        self.main_layout.addLayout(self.controls_layout)

        # 消息显示区
        self.msg_layout = QVBoxLayout()
        self.msg_layout.setSpacing(1)
        self.main_layout.addLayout(self.msg_layout)

    def set_status(self, text: str, state: str = "idle"):
        colors = {"idle": "#606060", "active": "#e0c040", "ok": "#40e040", "error": "#e04040"}
        self.status_dot.setStyleSheet(f"color:{colors.get(state, '#606060')}; font-size:11px;")
        self.status_label.setText(text)
        self.status_label.setStyleSheet(f"color:{colors.get(state, '#c0c0c0')}; font-size:10px;")

    def clear_info(self):
        rows = [self.p_row, self.g_row, self.sk_row, self.pk_row, self.peer_row, self.secret_row]
        for attr in ('peer2_row', 'key2_row'):
            if hasattr(self, attr):
                rows.append(getattr(self, attr))
        for row in rows:
            row.set_value("—")


# ══════════════════════════════════════════════════════════════════════════
#  动画系统：虚线箭头 + 信封飞行
# ══════════════════════════════════════════════════════════════════════════

class FlyingEnvelope:
    """单次消息发送的动画状态。"""

    def __init__(self, start: QPointF, end: QPointF, on_finished=None):
        self.start = start
        self.end = end
        self.start_time = time.time()
        self.duration = 3.0
        self.progress = 0.0
        self.alive = True
        self.on_finished = on_finished

    def current_pos(self) -> QPointF:
        t = self.progress
        eased = self._ease_in_out_cubic(t)
        p0 = self.start
        p3 = self.end
        dx = p3.x() - p0.x()
        p1 = QPointF(p0.x() + dx * 0.25, p0.y() - 35)
        p2 = QPointF(p3.x() - dx * 0.25, p3.y() - 35)
        return self._bezier(p0, p1, p2, p3, eased)

    @staticmethod
    def _bezier(p0, p1, p2, p3, t):
        mt = 1 - t
        x = mt**3 * p0.x() + 3*mt**2*t * p1.x() + 3*mt*t**2 * p2.x() + t**3 * p3.x()
        y = mt**3 * p0.y() + 3*mt**2*t * p1.y() + 3*mt*t**2 * p2.y() + t**3 * p3.y()
        return QPointF(x, y)

    @staticmethod
    def _ease_in_out_cubic(t):
        if t < 0.5:
            return 4 * t * t * t
        return 1 - (-2 * t + 2) ** 3 / 2


class ArrowOverlay(QWidget):
    """透明动画覆盖层，绘制虚线箭头和飞行信封。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WA_NoSystemBackground)
        self._envelopes: list[FlyingEnvelope] = []
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(30)
        self.hide()

    def launch(self, from_widget: QWidget, to_widget: QWidget, on_finished=None):
        """从 from_widget 近接收端边缘 → to_widget 近发送端边缘 发射动画。

        on_finished 回调在动画结束时（3秒后）调用，用于延迟更新接收方显示。
        """
        if not from_widget.isVisible() or not to_widget.isVisible():
            if on_finished:
                on_finished()
            return
        # 判断发送者在接收者的左边还是右边
        from_cx = from_widget.mapToGlobal(QPoint(from_widget.width() // 2, 0)).x()
        to_cx = to_widget.mapToGlobal(QPoint(to_widget.width() // 2, 0)).x()

        if from_cx < to_cx:
            start = self._edge_center(from_widget, "right")
            end = self._edge_center(to_widget, "left")
        else:
            start = self._edge_center(from_widget, "left")
            end = self._edge_center(to_widget, "right")

        self._envelopes.append(FlyingEnvelope(start, end, on_finished))
        if not self.isVisible():
            self.show()
            self.raise_()
        self.update()

    def _edge_center(self, w: QWidget, edge: str) -> QPointF:
        """获取 widget 指定边缘的中点坐标（相对于本 overlay）。"""
        if edge == "right":
            gp = w.mapToGlobal(QPoint(w.width(), w.height() // 2))
        else:
            gp = w.mapToGlobal(QPoint(0, w.height() // 2))
        return QPointF(self.mapFromGlobal(gp))

    def _tick(self):
        now = time.time()
        alive = []
        changed = False
        for env in self._envelopes:
            elapsed = now - env.start_time
            if elapsed >= env.duration:
                env.progress = 1.0
                env.alive = False
                changed = True
                if env.on_finished:
                    env.on_finished()
            else:
                env.progress = elapsed / env.duration
                alive.append(env)
                changed = True
        self._envelopes = alive
        if not self._envelopes:
            self.hide()
        if changed:
            self.update()

    def paintEvent(self, event):
        if not self._envelopes:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        for env in self._envelopes:
            t = env.progress
            p0 = env.start
            p3 = env.end
            dx = p3.x() - p0.x()
            p1 = QPointF(p0.x() + dx * 0.25, p0.y() - 35)
            p2 = QPointF(p3.x() - dx * 0.25, p3.y() - 35)
            pos = env.current_pos()

            # 虚线从起点到当前位置
            pen = QPen(QColor(130, 210, 255, 220), 2.5, Qt.DashLine)
            painter.setPen(pen)
            path = QPainterPath()
            path.moveTo(p0)
            path.cubicTo(p1, p2, pos)
            painter.drawPath(path)

            # 信封 emoji
            font = QFont("Segoe UI Emoji", 24)
            painter.setFont(font)
            painter.drawText(QRectF(pos.x() - 20, pos.y() - 20, 40, 40),
                             Qt.AlignCenter, "✉")

            # 箭头尖端
            if t > 0.15:
                tip = pos if t < 1.0 else p3
                prev_t = max(0, t - 0.02)
                prev = FlyingEnvelope._bezier(p0, p1, p2, p3,
                                              FlyingEnvelope._ease_in_out_cubic(prev_t))
                angle = math.atan2(tip.y() - prev.y(), tip.x() - prev.x())
                self._draw_arrow_head(painter, tip, angle)

        painter.end()

    def _draw_arrow_head(self, painter, tip: QPointF, angle: float):
        size = 10
        p1 = QPointF(tip.x() - size * math.cos(angle - 0.5),
                      tip.y() - size * math.sin(angle - 0.5))
        p2 = QPointF(tip.x() - size * math.cos(angle + 0.5),
                      tip.y() - size * math.sin(angle + 0.5))
        poly = QPolygonF([tip, p1, p2])
        painter.setBrush(QColor(130, 210, 255, 220))
        painter.setPen(Qt.NoPen)
        painter.drawPolygon(poly)

    def sync_geometry(self):
        if self.parent():
            self.setGeometry(self.parent().rect())


# ══════════════════════════════════════════════════════════════════════════
#  主窗口
# ══════════════════════════════════════════════════════════════════════════

class MainWindow(QMainWindow):

    def __init__(self):
        super().__init__()
        self.setWindowTitle("DH密钥协商仿真 v3")
        self.resize(1500, 950)

        self.mitm_active = False

        self.client_session = DHSession("客户端")
        self.server_session = DHSession("服务端")
        self.mitm_session = DHSession("中间人")

        self._intercepted_client_pk: int | None = None

        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(8, 8, 8, 8)

        # ── 顶部标题栏 ──
        top_bar = QHBoxLayout()
        title_label = QLabel("🔐 DH 密钥协商仿真系统")
        title_label.setStyleSheet("color:#7ec8e3; font-size:16px; font-weight:bold;")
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
            lbl = QLabel(f"<span style='color:{color};font-size:9px;'>● {text}</span>")
            legend.addWidget(lbl)
        legend.addStretch()
        main_layout.addLayout(legend)

        # ── 分割布局 ──
        splitter = QSplitter(Qt.Vertical)

        # 上部分：三列面板 + 动画覆盖层
        self.top_widget = QWidget()
        self.top_widget.setObjectName("topWidget")
        top_layout = QHBoxLayout(self.top_widget)
        top_layout.setSpacing(70)
        top_layout.setContentsMargins(30, 4, 30, 0)

        self.client_panel = self._build_client_panel()
        self.mitm_panel = self._build_mitm_panel()
        self.server_panel = self._build_server_panel()

        for p in [self.client_panel, self.mitm_panel, self.server_panel]:
            p.setMaximumWidth(380)
            p.setMinimumWidth(300)

        top_layout.addWidget(self.client_panel)
        top_layout.addWidget(self.mitm_panel)
        top_layout.addWidget(self.server_panel)

        self.mitm_panel.setVisible(False)

        # 动画覆盖层
        self.arrow_overlay = ArrowOverlay(self.top_widget)
        self.top_widget.installEventFilter(self)

        splitter.addWidget(self.top_widget)

        # ── 日志区域 ──
        log_container = QWidget()
        log_layout = QVBoxLayout(log_container)
        log_layout.setContentsMargins(0, 0, 0, 0)
        log_header = QLabel("📋 操作日志")
        log_header.setStyleSheet("color:#8090b0; font-size:11px; font-weight:bold; padding: 2px 0;")
        log_layout.addWidget(log_header)
        self.log_widget = QTextEdit()
        self.log = LogHandler(self.log_widget)
        log_layout.addWidget(self.log_widget)

        splitter.addWidget(log_container)
        splitter.setStretchFactor(0, 7)
        splitter.setStretchFactor(1, 3)

        main_layout.addWidget(splitter)

        self.log.log("应用启动完成 (v3)", "#7ec8e3")

    def eventFilter(self, obj, event):
        if obj is self.top_widget and event.type() == QEvent.Resize:
            self.arrow_overlay.sync_geometry()
        return False

    # ══════════════════════════════════════════════════════════════════════
    #  面板构建
    # ══════════════════════════════════════════════════════════════════════

    def _build_client_panel(self) -> PartyPanel:
        panel = PartyPanel("🖥  客户端", "#7ec8e3")

        r1 = QHBoxLayout()
        r1.addWidget(QLabel("位数:"))
        self.client_digits = QSpinBox()
        self.client_digits.setRange(100, 1000)
        self.client_digits.setValue(100)
        self.client_digits.setToolTip("素数p的位数(100-1000)")
        r1.addWidget(self.client_digits)
        r1.addStretch()
        panel.controls_layout.addLayout(r1)

        self.client_gen_p_btn = QPushButton("🔢 生成素数 p")
        self.client_gen_p_btn.setObjectName("genPrimeBtn")
        self.client_gen_p_btn.clicked.connect(self._on_client_gen_p)
        panel.controls_layout.addWidget(self.client_gen_p_btn)

        r2 = QHBoxLayout()
        self.client_sk_btn = QPushButton("🔑 生成私钥")
        self.client_sk_btn.clicked.connect(self._on_client_gen_sk)
        r2.addWidget(self.client_sk_btn)
        self.client_sk_input = QLineEdit()
        self.client_sk_input.setPlaceholderText("或手动输入私钥")
        self.client_sk_input.editingFinished.connect(self._on_client_sk_edited)
        r2.addWidget(self.client_sk_input)
        panel.controls_layout.addLayout(r2)

        self.client_negotiate_btn = QPushButton("🤝 协商")
        self.client_negotiate_btn.setObjectName("negotiateBtn")
        self.client_negotiate_btn.clicked.connect(self._on_client_negotiate)
        panel.controls_layout.addWidget(self.client_negotiate_btn)

        r3 = QHBoxLayout()
        r3.addWidget(QLabel("明文:"))
        self.client_plaintext = QLineEdit()
        self.client_plaintext.setPlaceholderText("输入要加密的明文")
        r3.addWidget(self.client_plaintext)
        panel.controls_layout.addLayout(r3)

        self.client_send_btn = QPushButton("🔒 加密并发送")
        self.client_send_btn.setObjectName("sendBtn")
        self.client_send_btn.clicked.connect(self._on_client_send)
        panel.controls_layout.addWidget(self.client_send_btn)

        panel.msg_layout.addWidget(QLabel("<span style='color:#8090b0;'>📥 收到密文:</span>"))
        self.client_received_cipher = QTextEdit()
        self.client_received_cipher.setReadOnly(True)
        self.client_received_cipher.setMaximumHeight(50)
        self.client_received_cipher.setPlaceholderText("收到的密文将显示在此")
        panel.msg_layout.addWidget(self.client_received_cipher)

        r5 = QHBoxLayout()
        self.client_decrypt_btn = QPushButton("🔓 解密")
        self.client_decrypt_btn.setObjectName("decryptBtn")
        self.client_decrypt_btn.clicked.connect(self._on_client_decrypt)
        r5.addWidget(self.client_decrypt_btn)
        self.client_decrypted_output = QTextEdit()
        self.client_decrypted_output.setReadOnly(True)
        self.client_decrypted_output.setMaximumHeight(40)
        self.client_decrypted_output.setPlaceholderText("解密后的明文")
        r5.addWidget(self.client_decrypted_output)
        panel.msg_layout.addLayout(r5)

        return panel

    def _build_mitm_panel(self) -> PartyPanel:
        panel = PartyPanel("⚠  中间人", "#e0a040")

        panel.peer_row.key_label.setText("<b>peer1:</b>")
        panel.secret_row.key_label.setText("<b>key1:</b>")

        panel.peer2_row = InfoRow("peer2")
        panel.key2_row = InfoRow("key2")
        panel.info_layout.addWidget(panel.peer2_row)
        panel.info_layout.addWidget(panel.key2_row)

        r1 = QHBoxLayout()
        self.mitm_sk_btn = QPushButton("🔑 生成私钥")
        self.mitm_sk_btn.clicked.connect(self._on_mitm_gen_sk)
        r1.addWidget(self.mitm_sk_btn)
        self.mitm_sk_input = QLineEdit()
        self.mitm_sk_input.setPlaceholderText("或手动输入(与两端相同)")
        self.mitm_sk_input.editingFinished.connect(self._on_mitm_sk_edited)
        r1.addWidget(self.mitm_sk_input)
        panel.controls_layout.addLayout(r1)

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

        panel.msg_layout.addWidget(QLabel("<span style='color:#e0a040;'>📥 客户端发来密文:</span>"))
        self.mitm_client_cipher = QTextEdit()
        self.mitm_client_cipher.setReadOnly(True)
        self.mitm_client_cipher.setMaximumHeight(45)
        self.mitm_client_cipher.setPlaceholderText("拦截的客户端密文")
        panel.msg_layout.addWidget(self.mitm_client_cipher)

        r3 = QHBoxLayout()
        self.mitm_decrypt_client_btn = QPushButton("🔓 解密")
        self.mitm_decrypt_client_btn.setObjectName("decryptBtn")
        self.mitm_decrypt_client_btn.clicked.connect(self._on_mitm_decrypt_client)
        r3.addWidget(self.mitm_decrypt_client_btn)
        self.mitm_client_plain = QTextEdit()
        self.mitm_client_plain.setReadOnly(True)
        self.mitm_client_plain.setMaximumHeight(35)
        self.mitm_client_plain.setPlaceholderText("解密后明文")
        r3.addWidget(self.mitm_client_plain)
        panel.msg_layout.addLayout(r3)

        panel.msg_layout.addWidget(QLabel("<span style='color:#e0a040;'>📥 服务端发来密文:</span>"))
        self.mitm_server_cipher = QTextEdit()
        self.mitm_server_cipher.setReadOnly(True)
        self.mitm_server_cipher.setMaximumHeight(45)
        self.mitm_server_cipher.setPlaceholderText("拦截的服务端密文")
        panel.msg_layout.addWidget(self.mitm_server_cipher)

        r4 = QHBoxLayout()
        self.mitm_decrypt_server_btn = QPushButton("🔓 解密")
        self.mitm_decrypt_server_btn.setObjectName("decryptBtn")
        self.mitm_decrypt_server_btn.clicked.connect(self._on_mitm_decrypt_server)
        r4.addWidget(self.mitm_decrypt_server_btn)
        self.mitm_server_plain = QTextEdit()
        self.mitm_server_plain.setReadOnly(True)
        self.mitm_server_plain.setMaximumHeight(35)
        self.mitm_server_plain.setPlaceholderText("解密后明文")
        r4.addWidget(self.mitm_server_plain)
        panel.msg_layout.addLayout(r4)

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
        panel = PartyPanel("🖥  服务端", "#80e080")

        r1 = QHBoxLayout()
        self.server_sk_btn = QPushButton("🔑 生成私钥")
        self.server_sk_btn.clicked.connect(self._on_server_gen_sk)
        r1.addWidget(self.server_sk_btn)
        self.server_sk_input = QLineEdit()
        self.server_sk_input.setPlaceholderText("或手动输入私钥")
        self.server_sk_input.editingFinished.connect(self._on_server_sk_edited)
        r1.addWidget(self.server_sk_input)
        panel.controls_layout.addLayout(r1)

        self.server_negotiate_btn = QPushButton("🤝 协商")
        self.server_negotiate_btn.setObjectName("negotiateBtn")
        self.server_negotiate_btn.clicked.connect(self._on_server_negotiate)
        panel.controls_layout.addWidget(self.server_negotiate_btn)

        r2 = QHBoxLayout()
        r2.addWidget(QLabel("明文:"))
        self.server_plaintext = QLineEdit()
        self.server_plaintext.setPlaceholderText("输入要加密的明文")
        r2.addWidget(self.server_plaintext)
        panel.controls_layout.addLayout(r2)

        self.server_send_btn = QPushButton("🔒 加密并发送")
        self.server_send_btn.setObjectName("sendBtn")
        self.server_send_btn.clicked.connect(self._on_server_send)
        panel.controls_layout.addWidget(self.server_send_btn)

        panel.msg_layout.addWidget(QLabel("<span style='color:#8090b0;'>📥 收到密文:</span>"))
        self.server_received_cipher = QTextEdit()
        self.server_received_cipher.setReadOnly(True)
        self.server_received_cipher.setMaximumHeight(50)
        self.server_received_cipher.setPlaceholderText("收到的密文将显示在此")
        panel.msg_layout.addWidget(self.server_received_cipher)

        r4 = QHBoxLayout()
        self.server_decrypt_btn = QPushButton("🔓 解密")
        self.server_decrypt_btn.setObjectName("decryptBtn")
        self.server_decrypt_btn.clicked.connect(self._on_server_decrypt)
        r4.addWidget(self.server_decrypt_btn)
        self.server_decrypted_output = QTextEdit()
        self.server_decrypted_output.setReadOnly(True)
        self.server_decrypted_output.setMaximumHeight(40)
        self.server_decrypted_output.setPlaceholderText("解密后的明文")
        r4.addWidget(self.server_decrypted_output)
        panel.msg_layout.addLayout(r4)

        return panel

    # ══════════════════════════════════════════════════════════════════════
    #  工具方法
    # ══════════════════════════════════════════════════════════════════════

    def _trunc(self, val: int, n: int = 30) -> str:
        s = str(val)
        if len(s) <= n:
            return s
        return s[:13] + "…" + s[-13:]

    def _refresh_client_info(self):
        p = self.client_panel
        s = self.client_session
        p.p_row.set_value(self._trunc(s.p) if s.p else "—", "#80e0e0" if s.p else None)
        p.g_row.set_value(self._trunc(s.g) if s.g else "—", "#80c0e0" if s.g else None)
        p.sk_row.set_value(self._trunc(s.private_key) if s.private_key else "—", "#e0a0a0" if s.private_key else None)
        p.pk_row.set_value(self._trunc(s.public_key) if s.public_key else "—", "#a0c0e0" if s.public_key else None)
        if self.mitm_active and hasattr(self, 'mitm_public_for_client') and self.mitm_public_for_client:
            p.peer_row.set_value(self._trunc(self.mitm_public_for_client), "#c0a0e0")
        elif not self.mitm_active and self.server_session.public_key:
            p.peer_row.set_value(self._trunc(self.server_session.public_key), "#c0a0e0")
        else:
            p.peer_row.set_value("—")
        p.secret_row.set_value(self._trunc(s.shared_secret) if s.shared_secret else "—", "#80e080" if s.shared_secret else None)

    def _refresh_server_info(self):
        p = self.server_panel
        s = self.server_session
        p.p_row.set_value(self._trunc(s.p) if s.p else "—", "#80e0e0" if s.p else None)
        p.g_row.set_value(self._trunc(s.g) if s.g else "—", "#80c0e0" if s.g else None)
        p.sk_row.set_value(self._trunc(s.private_key) if s.private_key else "—", "#e0a0a0" if s.private_key else None)
        p.pk_row.set_value(self._trunc(s.public_key) if s.public_key else "—", "#a0c0e0" if s.public_key else None)
        p.peer_row.set_value(
            self._trunc(self.mitm_public_for_server)
            if self.mitm_active and hasattr(self, 'mitm_public_for_server') and self.mitm_public_for_server
            else (self._trunc(self._intercepted_client_pk)
                  if not self.mitm_active and hasattr(self, '_intercepted_client_pk') and self._intercepted_client_pk
                  else "—"),
            "#c0a0e0")
        p.secret_row.set_value(self._trunc(s.shared_secret) if s.shared_secret else "—", "#80e080" if s.shared_secret else None)

    def _refresh_mitm_info(self):
        p = self.mitm_panel
        ms = self.mitm_session
        p.p_row.set_value(self._trunc(ms.p) if ms.p else "—", "#80e0e0" if ms.p else None)
        p.g_row.set_value(self._trunc(ms.g) if ms.g else "—", "#80c0e0" if ms.g else None)
        sk = int(self.mitm_sk_input.text()) if self.mitm_sk_input.text().strip() else (self.mitm_private if hasattr(self, 'mitm_private') else None)
        p.sk_row.set_value(self._trunc(sk) if sk else "—", "#e0a0a0" if sk else None)
        p.pk_row.set_value(self._trunc(ms.public_key) if ms.public_key else "—", "#a0c0e0" if ms.public_key else None)
        cpk = self._intercepted_client_pk if hasattr(self, '_intercepted_client_pk') else None
        p.peer_row.set_value(self._trunc(cpk) if cpk else "—", "#c0a0e0" if cpk else None)
        sk1 = self._mitm_client_shared if hasattr(self, '_mitm_client_shared') else None
        p.secret_row.set_value(self._trunc(sk1) if sk1 else "—", "#80e080" if sk1 else None)
        spk = self.server_session.public_key
        p.peer2_row.set_value(self._trunc(spk) if spk else "—", "#c0a0e0" if spk else None)
        sk2 = self._mitm_server_shared if hasattr(self, '_mitm_server_shared') else None
        p.key2_row.set_value(self._trunc(sk2) if sk2 else "—", "#80e080" if sk2 else None)

    # ══════════════════════════════════════════════════════════════════════
    #  动画辅助
    # ══════════════════════════════════════════════════════════════════════

    def _anim_send(self, from_panel, to_panel, on_finished=None):
        """触发从一个面板到另一个面板的发送动画，动画结束后执行回调。"""
        self.arrow_overlay.sync_geometry()
        self.arrow_overlay.launch(from_panel, to_panel, on_finished)

    # ══════════════════════════════════════════════════════════════════════
    #  客户端事件处理
    # ══════════════════════════════════════════════════════════════════════

    def _on_client_gen_p(self):
        digits = self.client_digits.value()
        self.client_gen_p_btn.setEnabled(False)
        self.client_panel.set_status("正在生成素数...", "active")
        self.log.info(f"客户端: 正在生成{digits}位十进制素数 ...")
        self.worker = PrimeWorker(digits)
        self.worker.log_signal.connect(self.log.info)
        self.worker.finished.connect(self._on_client_p_ready)
        self.worker.start()

    def _on_client_p_ready(self, p_str: str):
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
        sk = get_random(50)
        self.client_sk_input.setText(str(sk))
        self._apply_client_sk(sk)

    def _on_client_sk_edited(self):
        txt = self.client_sk_input.text().strip()
        if txt:
            try:
                self._apply_client_sk(int(txt))
            except ValueError:
                self.log.error("客户端: 私钥格式错误")

    def _apply_client_sk(self, sk: int):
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
        if self.client_session.public_key is None or self.client_session.p is None:
            self.log.error("客户端: 请先生成素数p和私钥")
            return
        if self.mitm_active:
            self._intercepted_client_pk = self.client_session.public_key
            self.log.warning(f"客户端 → 中间人: p, g, pk={self._trunc(self.client_session.public_key)}")
            self._anim_send(self.client_panel, self.mitm_panel, on_finished=lambda: (
                setattr(self.mitm_session, 'p', self.client_session.p),
                setattr(self.mitm_session, 'g', self.client_session.g),
                self._refresh_mitm_info(),
                self._refresh_client_info()
            ))
        else:
            self._intercepted_client_pk = self.client_session.public_key
            self.log.info(f"客户端 → 服务端: p, g, pk={self._trunc(self.client_session.public_key)}")
            self._anim_send(self.client_panel, self.server_panel, on_finished=lambda: (
                setattr(self.server_session, 'p', self.client_session.p),
                setattr(self.server_session, 'g', self.client_session.g),
                self._refresh_server_info()
            ))

    def _on_client_send(self):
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
            self._anim_send(self.client_panel, self.mitm_panel, on_finished=lambda: (
                self.mitm_client_cipher.setPlainText(ct),
                self.log.warning("客户端 → 中间人: 密文已发送")
            ))
        else:
            self._anim_send(self.client_panel, self.server_panel, on_finished=lambda: (
                self.server_received_cipher.setPlainText(ct),
                self.log.info("客户端 → 服务端: 密文已发送")
            ))

    def _on_client_decrypt(self):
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

    # ══════════════════════════════════════════════════════════════════════
    #  服务端事件处理
    # ══════════════════════════════════════════════════════════════════════

    def _on_server_gen_sk(self):
        sk = get_random(50)
        self.server_sk_input.setText(str(sk))
        self._apply_server_sk(sk)

    def _on_server_sk_edited(self):
        txt = self.server_sk_input.text().strip()
        if txt:
            try:
                self._apply_server_sk(int(txt))
            except ValueError:
                self.log.error("服务端: 私钥格式错误")

    def _apply_server_sk(self, sk: int):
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
        if self.server_session.public_key is None:
            self.log.error("服务端: 请先生成私钥")
            return
        if self.mitm_active:
            peer_pk = self.mitm_public_for_server if hasattr(self, 'mitm_public_for_server') else None
            if peer_pk is None:
                self.log.error("服务端: 等待中间人协商")
                return
            self.server_session.compute_shared_secret(peer_pk)
            self._refresh_server_info()
            self.server_panel.set_status("已与中间人协商", "ok")
            self.log.success(f"服务端: 与中间人协商完成")

            sk = int(self.mitm_sk_input.text()) if self.mitm_sk_input.text() else self.mitm_private
            self._mitm_server_shared = quick_pow(self.server_session.public_key, sk, self.server_session.p)
            self._mitm_server_aes_key = hashlib.sha256(str(self._mitm_server_shared).encode()).digest()
            self._refresh_mitm_info()
            self.mitm_panel.set_status("已获取两边会话密钥", "ok")
            self.log.warning(f"中间人: 已计算与服务端的共享密钥")
        else:
            peer_pk = self._intercepted_client_pk if hasattr(self, '_intercepted_client_pk') else None
            if peer_pk is None:
                self.log.error("服务端: 等待客户端协商")
                return
            self.server_session.compute_shared_secret(peer_pk)
            self._refresh_server_info()
            self.server_panel.set_status("已与客户端协商", "ok")
            self.log.success("客户端 ↔ 服务端: DH协商完成")
            server_pk = self.server_session.public_key
            self._anim_send(self.server_panel, self.client_panel, on_finished=lambda: (
                self.client_session.compute_shared_secret(server_pk),
                self._refresh_client_info(),
                self.client_panel.set_status("已与服务器协商", "ok")
            ))

    def _on_server_send(self):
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
            self._anim_send(self.server_panel, self.mitm_panel, on_finished=lambda: (
                self.mitm_server_cipher.setPlainText(ct),
                self.log.warning("服务端 → 中间人: 密文已发送")
            ))
        else:
            self._anim_send(self.server_panel, self.client_panel, on_finished=lambda: (
                self.client_received_cipher.setPlainText(ct),
                self.log.info("服务端 → 客户端: 密文已发送")
            ))

    def _on_server_decrypt(self):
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

    # ══════════════════════════════════════════════════════════════════════
    #  中间人事件处理
    # ══════════════════════════════════════════════════════════════════════

    def _on_mitm_gen_sk(self):
        sk = get_random(50)
        self.mitm_sk_input.setText(str(sk))
        self.mitm_private = sk
        self._mitm_try_compute_pk()
        self._refresh_mitm_info()
        self.mitm_panel.set_status("私钥已生成", "ok")
        self.log.warning(f"中间人: sk={self._trunc(sk)}")

    def _on_mitm_sk_edited(self):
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
        if (hasattr(self, 'mitm_private') and self.mitm_private is not None
                and self.mitm_session.p is not None
                and self.mitm_session.g is not None):
            self.mitm_session.set_private_key(self.mitm_private)
            self.mitm_session.compute_public_key()
            self.log.warning(f"中间人: pk={self._trunc(self.mitm_session.public_key)}")

    def _on_mitm_negotiate_client(self):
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

        self._mitm_client_shared = quick_pow(self._intercepted_client_pk, sk, self.mitm_session.p)
        self._mitm_client_aes_key = hashlib.sha256(str(self._mitm_client_shared).encode()).digest()
        self._refresh_mitm_info()
        self.mitm_panel.set_status("已获取客户端会话密钥", "ok")
        self.log.warning(f"中间人 → 客户端: 伪造公钥={self._trunc(mpk)}")
        self.log.warning("中间人: 已计算与客户端的共享密钥")
        self._anim_send(self.mitm_panel, self.client_panel, on_finished=lambda: (
            self.client_session.compute_shared_secret(mpk),
            self._refresh_client_info(),
            self.client_panel.peer_row.set_value(self._trunc(mpk), "#c0a0e0"),
            self.client_panel.set_status("已与中间人协商(被欺骗)", "ok")
        ))

    def _on_mitm_negotiate_server(self):
        if not hasattr(self, 'mitm_private') or self.mitm_private is None:
            self.log.error("中间人: 请先生成私钥")
            return
        if self.mitm_public_for_client is None:
            self.log.error("中间人: 请先与客户端协商")
            return

        self.mitm_public_for_server = self.mitm_public_for_client
        self.log.warning(f"中间人 → 服务端: 转发p,g和伪造公钥={self._trunc(self.mitm_public_for_server)}")
        self.log.info("服务端: 已收到参数，请生成私钥后协商")
        self._anim_send(self.mitm_panel, self.server_panel, on_finished=lambda: (
            setattr(self.server_session, 'p', self.mitm_session.p),
            setattr(self.server_session, 'g', self.mitm_session.g),
            self._refresh_mitm_info(),
            self._refresh_server_info()
        ))

    def _on_mitm_decrypt_client(self):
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
        pt = self.mitm_plaintext.text()
        if not pt:
            self.log.error("中间人: 请输入明文")
            return
        if not hasattr(self, '_mitm_client_aes_key'):
            self.log.error("中间人: 无客户端会话密钥")
            return
        ct = aes_encrypt(self._mitm_client_aes_key, pt)
        self._anim_send(self.mitm_panel, self.client_panel, on_finished=lambda: (
            self.client_received_cipher.setPlainText(ct),
            self.log.warning("中间人 → 客户端: 加密消息已发送")
        ))

    def _on_mitm_send_server(self):
        pt = self.mitm_plaintext.text()
        if not pt:
            self.log.error("中间人: 请输入明文")
            return
        if not hasattr(self, '_mitm_server_aes_key'):
            self.log.error("中间人: 无服务端会话密钥")
            return
        ct = aes_encrypt(self._mitm_server_aes_key, pt)
        self._anim_send(self.mitm_panel, self.server_panel, on_finished=lambda: (
            self.server_received_cipher.setPlainText(ct),
            self.log.warning("中间人 → 服务端: 加密消息已发送")
        ))

    # ══════════════════════════════════════════════════════════════════════
    #  全局事件处理
    # ══════════════════════════════════════════════════════════════════════

    def _on_toggle_mitm(self, checked: bool):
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
        self.client_session = DHSession("客户端")
        self.server_session = DHSession("服务端")
        self.mitm_session = DHSession("中间人")

        for panel in [self.client_panel, self.server_panel, self.mitm_panel]:
            panel.clear_info()
            panel.set_status("等待操作", "idle")

        for attr in ('_intercepted_client_pk', 'mitm_public_for_client',
                     'mitm_public_for_server', 'mitm_private',
                     '_mitm_client_shared', '_mitm_server_shared',
                     '_mitm_client_aes_key', '_mitm_server_aes_key'):
            if hasattr(self, attr):
                delattr(self, attr)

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
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    run()