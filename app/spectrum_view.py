"""信道占用图控件：纯 QPainter 绘制，不引入 QtCharts，零新增打包依赖。

只负责画（几何数据由 `wlan_spectrum.spectrum_model` 算好），
颜色每帧从 `theme.current()` 取，换肤时 Qt 会发 PaletteChange，重画即可。
"""

import math

from PySide6.QtCore import QEvent, QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QToolTip, QWidget

from app import i18n, theme

DBM_TOP = -25.0
DBM_BOTTOM = -95.0
MARGIN_LEFT = 46
MARGIN_RIGHT = 12
MARGIN_TOP = 10
MARGIN_BOTTOM = 44
SAMPLES = 28
TAPER = 3.6


class SpectrumView(QWidget):
    """把 spectrum_model 的结果画成信道占用图：包络、带宽带、刻度、图例。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._model = None
        self._hover = ""
        # 固定高度：图形条不参与纵向拉伸，表格才能拿到剩余空间
        self.setFixedHeight(200)
        self.setMouseTracking(True)

    # ------------------------------------------------------------ 外部接口
    def set_model(self, model):
        """接收绘图数据；None 表示还没扫描。"""
        self._model = model
        self._hover = ""
        self.update()

    def model(self) -> dict:
        """当前绘图数据，导出与测试都从这里取。"""
        return self._model or {}

    def _on_palette_change(self, event):
        """换肤会换调色板，重画一次让颜色跟上。"""
        if event.type() == QEvent.PaletteChange:
            self.update()
        super().changeEvent(event)

    changeEvent = _on_palette_change

    # ------------------------------------------------------------ 几何换算
    def _plot_rect(self) -> QRectF:
        width = max(40.0, self.width() - MARGIN_LEFT - MARGIN_RIGHT)
        height = max(60.0, self.height() - MARGIN_TOP - MARGIN_BOTTOM)
        return QRectF(MARGIN_LEFT, MARGIN_TOP, width, height)

    def _x(self, mhz, plot: QRectF) -> float:
        span = self._model["xmax"] - self._model["xmin"]
        return plot.left() + (mhz - self._model["xmin"]) / span * plot.width()

    @staticmethod
    def _y(dbm, plot: QRectF) -> float:
        clamped = max(DBM_BOTTOM, min(DBM_TOP, float(dbm)))
        ratio = (DBM_TOP - clamped) / (DBM_TOP - DBM_BOTTOM)
        return plot.top() + ratio * plot.height()

    # ------------------------------------------------------------ 绘制
    def _on_paint(self, _event):
        """整幅重画：坐标轴 → 包络 → 带宽带 → 刻度 → 峰值标签。"""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        palette = theme.current()
        model = self._model
        if not model or model.get("empty"):
            painter.setPen(QColor(palette.color("text_soft")))
            painter.drawText(self.rect(), Qt.AlignCenter, i18n.tr("该频段暂无扫描数据"))
            return
        plot = self._plot_rect()
        self._draw_axes(painter, plot, palette)
        self._draw_lobes(painter, plot, palette)
        self._draw_bars(painter, plot, palette)
        self._draw_ticks(painter, plot, palette)
        self._draw_peaks(painter, plot, palette)

    paintEvent = _on_paint

    def _draw_axes(self, painter: QPainter, plot: QRectF, palette):
        """水平 dBm 网格 + 左侧刻度。"""
        font = painter.font()
        font.setPointSize(8)
        painter.setFont(font)
        grid = QColor(palette.color("grid"))
        for dbm in (-30, -50, -70, -90):
            y = self._y(dbm, plot)
            painter.setPen(QPen(grid, 0.5))
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(QColor(palette.color("text_soft")))
            painter.drawText(QRectF(0, y - 8, MARGIN_LEFT - 6, 16),
                             Qt.AlignRight | Qt.AlignVCenter, str(dbm))
        painter.setPen(QColor(palette.color("text_soft")))
        painter.drawText(QRectF(4, plot.top() - 8, MARGIN_LEFT, 14),
                         Qt.AlignLeft | Qt.AlignVCenter, "dBm")

    def _draw_lobes(self, painter: QPainter, plot: QRectF, palette):
        """每个 AP 一条信号包络，弱的先画、强的压在上面。"""
        painter.save()
        painter.setClipRect(plot)
        for lobe in sorted(self._model["lobes"], key=lambda item: item["rssi"]):
            base = QColor(palette.color("accent") if lobe["connected"]
                          else palette.color("text_soft"))
            fill = QColor(base)
            fill.setAlpha(62 if lobe["connected"] else 38)
            stroke = QColor(base)
            stroke.setAlpha(230 if lobe["connected"] else 150)
            painter.setPen(QPen(stroke, 1.8))
            painter.setBrush(fill)
            painter.drawPath(self._lobe_path(lobe, plot))
        painter.restore()

    def _lobe_path(self, lobe, plot: QRectF) -> QPainterPath:
        """按高斯衰减采样出包络，边界落在噪声底上。"""
        floor = self._y(DBM_BOTTOM, plot)
        half = lobe["center"] - lobe["low"]
        path = QPainterPath()
        path.moveTo(self._x(lobe["low"], plot), floor)
        for step in range(SAMPLES + 1):
            offset = -1.0 + step / float(SAMPLES) * 2.0
            mhz = lobe["center"] + offset * half
            dbm = DBM_BOTTOM + (lobe["rssi"] - DBM_BOTTOM) * math.exp(-TAPER * offset * offset)
            path.lineTo(self._x(mhz, plot), self._y(dbm, plot))
        path.lineTo(self._x(lobe["high"], plot), floor)
        path.closeSubpath()
        return path

    def _draw_bars(self, painter: QPainter, plot: QRectF, palette):
        """坐标轴下面的灰条：标称带宽（20/40/80/160 MHz），越宽越容易被邻道感知。"""
        fill = QColor(palette.color("text_soft"))
        fill.setAlpha(110)
        painter.setPen(QPen(QColor(palette.color("border")), 0.5))
        painter.setBrush(fill)
        top = plot.bottom() + 4
        for lobe in self._model["lobes"]:
            half = lobe["width"] / 2.0
            left = self._x(lobe["center"] - half, plot)
            right = self._x(lobe["center"] + half, plot)
            painter.drawRoundedRect(QRectF(left, top, max(4.0, right - left), 7), 3, 3)

    def _draw_ticks(self, painter: QPainter, plot: QRectF, palette):
        """信道号刻度。"""
        painter.setPen(QColor(palette.color("text_soft")))
        for tick in self._model["ticks"]:
            x = self._x(tick["mhz"], plot)
            painter.drawText(QRectF(x - 16, plot.bottom() + 14, 32, 14),
                             Qt.AlignCenter, tick["label"])

    def _peak_labels(self):
        """只给最强的和本机连接的那条标数值，避免字挤成一片。"""
        lobes = self._model["lobes"]
        if not lobes:
            return []
        chosen = [max(lobes, key=lambda item: item["rssi"])]
        for lobe in lobes:
            if lobe["connected"] and lobe not in chosen:
                chosen.append(lobe)
        return sorted(chosen, key=lambda item: item["center"])

    def _draw_peaks(self, painter: QPainter, plot: QRectF, palette):
        """峰值标签：贴着曲线顶端，两个撞在一起时往下错一行。

        曲线填充是深灰，标签直接压上去会看不清，先垫一层半透明面板色。
        """
        placed = []
        for lobe in self._peak_labels():
            rect = self._label_rect(lobe, plot)
            if any(rect.intersects(other) for other in placed):
                rect = QRectF(rect.x(), rect.y() + 16, rect.width(), rect.height())
            placed.append(rect)
            name = lobe["ssid"][:14] or i18n.tr("（隐藏）")
            text = f"{name} {lobe['rssi']:.0f}"
            back = QColor(palette.color("surface"))
            back.setAlpha(215)
            painter.setPen(Qt.NoPen)
            painter.setBrush(back)
            painter.drawRoundedRect(rect, 4, 4)
            painter.setPen(QColor(palette.color("text")))
            painter.drawText(rect, Qt.AlignCenter, text)

    def _label_rect(self, lobe, plot: QRectF) -> QRectF:
        """把标签框压在曲线顶上方，并保证不越出绘图区。"""
        width = 150.0
        x = self._x(lobe["center"], plot) - width / 2.0
        x = max(plot.left(), min(plot.right() - width, x))
        y = max(plot.top() + 2.0, self._y(lobe["rssi"], plot) - 20.0)
        return QRectF(x, y, width, 15.0)

    # ------------------------------------------------------------ 悬停提示
    def _on_mouse_move(self, event):
        """鼠标停在某条包络附近时给出这条链路的明细。"""
        model = self._model
        if not model or model.get("empty"):
            return
        plot = self._plot_rect()
        x = event.position().x()
        near = [lobe for lobe in model["lobes"]
                if abs(self._x(lobe["center"], plot) - x) <= 10]
        if not near:
            QToolTip.hideText()
            self._hover = ""
            return
        lobe = min(near, key=lambda item: abs(self._x(item["center"], plot) - x))
        name = lobe["ssid"] or i18n.tr("（隐藏）")
        text = (f"{name}\n{lobe['bssid']}  CH {lobe['channel']}  "
                f"{int(lobe['width'])} MHz\n{lobe['rssi']:.0f} dBm")
        if text != self._hover:
            self._hover = text
            QToolTip.showText(event.globalPosition().toPoint(), text, self)

    mouseMoveEvent = _on_mouse_move
