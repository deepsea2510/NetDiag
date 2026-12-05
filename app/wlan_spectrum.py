"""信道占用图的纯数据层：频率映射、带宽解析、干扰评分、绘图几何。

这里不放任何 Qt 代码，也不 import `wlan_tool`（避免循环依赖）：
`wlan_tool` 只负责从 Win32 取出原始字节，换算与判断都放在这里，方便单测。
"""

import math
from typing import List, Optional, Sequence, Tuple

BAND_24 = "2.4"
BAND_5 = "5"
BAND_6 = "6"
BAND_UNKNOWN = ""

BAND_LABELS = {BAND_24: "2.4 GHz", BAND_5: "5 GHz", BAND_6: "6 GHz"}
BAND_ORDER = (BAND_24, BAND_5, BAND_6)

# 各频段的物理边界（MHz），用于给绘图区间兜底
PHYS_RANGE = {BAND_24: (2390.0, 2500.0), BAND_5: (4900.0, 5895.0), BAND_6: (5925.0, 7125.0)}

# 可以作为 20 MHz 主信道候选的编号：2.4G 只有 1/6/11 互不重叠
CANDIDATES = {
    BAND_24: (1, 6, 11),
    BAND_5: (36, 40, 44, 48, 149, 153, 157, 161, 165),
    BAND_6: tuple(range(1, 234, 16)),
}

NOISE_FLOOR_DBM = -95.0
# 评分用的刻度：-90 dBm 记 0 分、-60 dBm 记 100 分，中间线性
SCORE_FLOOR_DBM = -90.0
SCORE_SPAN_DB = 30.0


# ---------------------------------------------------------------- 频率映射
def channels_of(band: str) -> List[int]:
    """该频段的合法信道号列表（公开：绘图与测试都要枚举）。"""
    if band == BAND_24:
        return list(range(1, 15))
    if band == BAND_5:
        chans = list(range(36, 65, 4)) + list(range(100, 145, 4))
        chans += list(range(149, 166, 4)) + list(range(169, 178, 4))
        chans += list(range(182, 197, 4))
        return sorted(chans)
    if band == BAND_6:
        return list(range(1, 234))
    return []


def channel_to_frequency(channel: int, band: str = BAND_24) -> int:
    """信道号 → 中心频率（kHz）。是 `wlan_tool.frequency_to_channel` 的逆运算。

    信道号跨频段会撞车（2 既是 2.4G 的 2417 又是 6G 的 5935），必须带 band。
    """
    ch = int(channel)
    if band == BAND_6:
        # 6G 信道 2 是 5935 MHz，比信道 1 还低，是个破例
        return 5935000 if ch == 2 else (5950 + 5 * ch) * 1000
    if band == BAND_5:
        if 182 <= ch <= 196:
            return (4000 + 5 * ch) * 1000      # 4910–4980，低于 5000 MHz
        return (5000 + 5 * ch) * 1000
    if ch == 14:
        return 2484000
    if 1 <= ch <= 13:
        return (2407 + 5 * ch) * 1000
    return 0


def band_of_frequency(khz: int) -> str:
    """按频率判频段；信道号本身有跨频段重号，不能用来判断。"""
    mhz = float(khz) / 1000.0
    if 2390.0 <= mhz <= 2500.0:
        return BAND_24
    if 4900.0 <= mhz < 5925.0:
        return BAND_5
    if 5925.0 <= mhz <= 7125.0:
        return BAND_6
    return BAND_UNKNOWN


def channels_in_range(band: str, xmin: float, xmax: float) -> List[int]:
    """落在绘图区间内的信道号。"""
    out = []
    for ch in channels_of(band):
        mhz = channel_to_frequency(ch, band) / 1000.0
        if xmin <= mhz <= xmax:
            out.append(ch)
    return out


# ------------------------------------------------------------ IE 带宽解析
def parse_ies(blob: bytes) -> List[Tuple[int, bytes]]:
    """把关联元素原始字节切成 (id, body)；遇到截断就停。"""
    out = []
    idx = 0
    while idx + 2 <= len(blob):
        size = blob[idx + 1]
        if idx + 2 + size > len(blob):
            break
        out.append((blob[idx], blob[idx + 2:idx + 2 + size]))
        idx += 2 + size
    return out


def channel_width_from_ies(blob: bytes) -> Tuple[int, int]:
    """从 IE 推 (带宽 MHz, 中心频点信道)。

    HT Operation 给 20/40（STA Channel Width 是 HT Operation Info 的 bit2），
    VHT Operation 再把 80/160 覆盖上来，并给出中心频点段。
    解析不出来时退回 20 MHz / 0（中心频点未知）。
    """
    width, seg = 20, 0
    for eid, body in parse_ies(blob):
        if eid == 61 and len(body) >= 2:
            width = 40 if body[1] & 0x04 else 20
        elif eid == 192 and len(body) >= 3:
            wide = {0: width, 1: 80, 2: 160, 3: 80}.get(body[0])
            if wide:
                width = wide
            seg = int(body[1]) or seg
    return width, seg


# ---------------------------------------------------------------- 干扰评分
def _row_center_mhz(row: dict, band: str) -> float:
    """取该行的中心频率（MHz）：优先真实值，缺失时按信道反算。"""
    mhz = float(row.get("center_mhz") or 0)
    if mhz:
        return mhz
    ch = int(row.get("channel") or 0)
    return channel_to_frequency(ch, band) / 1000.0 if ch else 0.0


def _row_span(row: dict, band: str) -> Tuple[float, float]:
    """该 AP 实际占用的一段频率（MHz）。"""
    center = _row_center_mhz(row, band)
    if not center:
        return 0.0, 0.0
    width = float(row.get("width_mhz") or 20)
    return center - width / 2.0, center + width / 2.0


def channel_load_dbm(rows: Sequence[dict], channel: int, band: str) -> float:
    """某个 20 MHz 信道上的等效干扰电平（dBm）。

    按「功率相加、按重叠比例折算」算：两个 -80 dBm 的 AP 叠在一起是 -77 dBm，
    比简单数个数更接近真实感受；完全不重叠的 AP 不计入。
    """
    center = channel_to_frequency(channel, band) / 1000.0
    if not center:
        return NOISE_FLOOR_DBM
    low, high = center - 10.0, center + 10.0
    total = 0.0
    for row in rows:
        span_low, span_high = _row_span(row, band)
        if span_high <= span_low:
            continue
        overlap = min(high, span_high) - max(low, span_low)
        if overlap <= 0:
            continue
        total += 10 ** (float(row.get("rssi_dbm") or NOISE_FLOOR_DBM) / 10.0) * (overlap / 20.0)
    if total <= 0:
        return NOISE_FLOOR_DBM
    return 10.0 * math.log10(total)


def load_score(dbm: float) -> int:
    """把等效电平换成 0–100 的占用分，越高越挤。"""
    scale = (float(dbm) - SCORE_FLOOR_DBM) / SCORE_SPAN_DB * 100.0
    return int(max(0, min(100, round(scale))))


def score_label(score: int) -> str:
    """分数的定性描述，界面与导出共用。"""
    if score >= 80:
        return "很差"
    if score >= 60:
        return "拥挤"
    if score >= 30:
        return "一般"
    return "畅通"


def _count_neighbours(rows: Sequence[dict], focus: Optional[int], band: str) -> Tuple[int, int]:
    """落在焦点信道（同信道）与其相邻 20 MHz（邻道）上的 AP 数。"""
    if not focus:
        return 0, 0
    center = channel_to_frequency(focus, band) / 1000.0
    focus_low, focus_high = center - 10.0, center + 10.0
    co, adjacent = 0, 0
    for row in rows:
        my_ch = int(row.get("channel") or 0)
        span_low, span_high = _row_span(row, band)
        if not my_ch or span_high <= span_low:
            continue
        if my_ch == focus:
            co += 1
            continue
        # 邻道按“频谱真重叠”算，而不是按信道号差几格：2.4G 上 ch10 与 ch6
        # 号差 4 但两段 20 MHz 刚好不重叠，数成邻道会虚高。
        if min(focus_high, span_high) - max(focus_low, span_low) > 0:
            adjacent += 1
    return co, adjacent


def band_summary(rows: Sequence[dict], band: str) -> dict:
    """该频段的评分、最优信道与邻居统计。

    焦点信道取「本机连接的那个 AP」，拿不到就取该频段最强的 AP；
    同/邻道计数与评分都围绕它，跟用户看到的“我这条链路被挤成什么样”一致。
    """
    band_rows = [row for row in rows
                 if band_of_frequency(int(_row_center_mhz(row, band) * 1000)) == band]
    candidates = CANDIDATES.get(band, ())
    scores = {ch: load_score(channel_load_dbm(band_rows, ch, band)) for ch in candidates}
    if scores:
        best = min(scores, key=lambda ch: (scores[ch], ch))
    else:
        best = 0
    focus_row = _focus_row(band_rows)
    focus = int(focus_row.get("channel") or 0) if focus_row else 0
    # 焦点信道不一定在候选里（比如 2.4G 的第 3/10 信道），要单独按负载算分，
    # 直接用 scores.get(focus, 0) 会把非候选信道一律判成 0 分。
    focus_score = load_score(channel_load_dbm(band_rows, focus, band)) if focus else 0
    co, adjacent = _count_neighbours(band_rows, focus, band)
    return {
        "band": band,
        "count": len(band_rows),
        "scores": scores,
        "best": best,
        "best_score": scores.get(best, 0),
        "focus": focus,
        "focus_score": focus_score,
        "score": focus_score if focus else scores.get(best, 0),
        "co": max(0, co - 1) if focus else co,
        "adjacent": adjacent,
    }


def _focus_row(rows: Sequence[dict]) -> Optional[dict]:
    """本机连接的那条优先，否则取信号最强的。"""
    for row in rows:
        if row.get("connected"):
            return row
    if not rows:
        return None
    return max(rows, key=lambda row: float(row.get("rssi_dbm") or -999))


# ---------------------------------------------------------------- 绘图几何
def _lobe(row: dict, band: str, half_scale: float) -> Optional[dict]:
    """一个 AP 的信号包络：中心、上下边界、峰值与拖尾范围。"""
    center = _row_center_mhz(row, band)
    if not center:
        return None
    width = float(row.get("width_mhz") or 20)
    # 真实包络比标称带宽宽：主瓣之外还有拖尾，画出来才像分析仪
    half = max(width / 2.0, 10.0) * half_scale
    return {
        "ssid": row.get("ssid") or "",
        "bssid": row.get("bssid") or "",
        "rssi": float(row.get("rssi_dbm") or NOISE_FLOOR_DBM),
        "center": center,
        "low": center - half,
        "high": center + half,
        "width": width,
        "channel": int(row.get("channel") or 0),
        "connected": bool(row.get("connected")),
    }


def _plot_range(lows: Sequence[float], highs: Sequence[float],
                band: str) -> Tuple[float, float]:
    """绘图频率区间：包住所有包络（而不是只包住中心点），避免曲线被左边框裁掉。"""
    phys_low, phys_high = PHYS_RANGE.get(band, (2400.0, 2500.0))
    if not lows or not highs:
        return phys_low + 10.0, phys_high - 10.0
    low = max(phys_low, min(lows) - 8.0)
    high = min(phys_high, max(highs) + 8.0)
    if high - low < 60.0:
        mid = (high + low) / 2.0
        low, high = max(phys_low, mid - 30.0), min(phys_high, mid + 30.0)
    return low, high


def _ticks(band: str, xmin: float, xmax: float, wanted: int = 10) -> List[dict]:
    """坐标轴刻度：信道号太密就等间隔抽稀。"""
    chans = channels_in_range(band, xmin, xmax)
    if not chans:
        return []
    step = max(1, math.ceil(len(chans) / float(wanted)))
    return [{"mhz": channel_to_frequency(ch, band) / 1000.0, "label": str(ch)}
            for ch in chans[::step]]


def _stamp_connected(rows: Sequence[dict], connected_bssid: str) -> List[dict]:
    """给本机连接的那个接入点打标记，视图与评分都靠它区分配色和焦点。"""
    if not connected_bssid:
        return list(rows)
    return [dict(row, connected=True) if row.get("bssid") == connected_bssid else row
            for row in rows]


def spectrum_model(rows: Sequence[dict], band: str,
                   connected_bssid: str = "") -> dict:
    """把合并后的扫描行转成视图直接可画的数据。

    只保留该频段的 AP；本机连接的那条打上 connected 标记，用来区分配色。
    """
    marked = _stamp_connected(rows, connected_bssid)
    band_rows = []
    for row in marked:
        center = _row_center_mhz(row, band)
        if not center or band_of_frequency(int(center * 1000)) != band:
            continue
        band_rows.append(row)
    lobes = [lobe for lobe in (_lobe(row, band, 1.55) for row in band_rows) if lobe]
    xmin, xmax = _plot_range([lobe["low"] for lobe in lobes],
                             [lobe["high"] for lobe in lobes], band)
    return {
        "band": band,
        "xmin": xmin,
        "xmax": xmax,
        "ticks": _ticks(band, xmin, xmax),
        "lobes": lobes,
        "summary": band_summary(marked, band),
        "empty": not lobes,
    }


def bands_present(rows: Sequence[dict]) -> List[str]:
    """扫描结果里出现的频段，按 2.4/5/6 顺序返回。"""
    found = set()
    for row in rows:
        center = float(row.get("center_mhz") or 0)
        if not center:
            continue
        band = band_of_frequency(int(center * 1000))
        if band:
            found.add(band)
    return [band for band in BAND_ORDER if band in found]
