"""无线扫描结果整理：把两路扫描数据并成界面与报表共用的一张表。

`wlan_tool` 只负责 Win32 API 绑定与字段解析；这里只做纯数据换算，
单独成文件既方便单测，也不让 `wlan_tool` 继续膨胀。
"""

from typing import List

from app.wlan_tool import quality_to_dbm


def _scan_row(ap: dict, net: dict) -> dict:
    """合成表的一行。

    ap 是 BSS 条目（补行时用等价的 ssid / rssi_dbm / quality 字典），
    net 是同 SSID 的可用网络条目，用来补 BSS 里没有的加密与配置信息。
    """
    return {
        "ssid": (ap.get("ssid") or "") or "（隐藏）",
        "bssid": ap.get("bssid", ""),
        "rssi_dbm": int(ap.get("rssi_dbm") or 0),
        "quality": int(ap.get("quality") or 0),
        "channel": int(ap.get("channel") or 0),
        "phy": ap.get("phy", ""),
        "width_mhz": int(ap.get("width_mhz") or 20),
        "center_mhz": int(ap.get("center_mhz") or 0),
        "security": net.get("security", ""),
        "profile_hint": net.get("profile_hint", ""),
        "connectable": bool(net.get("connectable")),
    }


def merge_scan(networks: List[dict], bss_rows: List[dict]) -> List[dict]:
    """把「可用网络列表」与「BSS 列表」并成一张表，一行一个接入点。

    两者是同一轮扫描的两个视角：BSS 列表能给出每个 AP 的 BSSID 与真实 RSSI，
    可用网络列表带加密方式、是否已保存、是否可连接（BSS 里没有这些字段）。
    按 SSID 关联，界面就不用在两个页签之间来回对照。

    只出现在可用网络列表里的 SSID（系统缓存里有、本轮没扫到该 AP）补一行，
    BSSID 留空、信号由质量换算，避免信息丢掉。
    """
    meta = {}
    for item in networks:
        meta.setdefault(item.get("ssid") or "", item)
    # 可用网络里的空 SSID 已被 to_network_entry 换成「（隐藏）」，BSS 里仍是
    # 空串；不兼容这一步，隐藏网络就会丢掉加密方式与「已保存」标记。
    hidden_meta = meta.get("（隐藏）")

    rows = []
    seen = set()
    for ap in bss_rows:
        ssid = ap.get("ssid") or ""
        net = meta.get(ssid) or (hidden_meta if not ssid else None) or {}
        rows.append(_scan_row(ap, net))
        seen.add(ssid or "（隐藏）")

    for ssid, net in meta.items():
        # 空 SSID 与「（隐藏）」是同一个展示名，去重时统一按它比
        if (ssid or "（隐藏）") in seen:
            continue
        quality = int(net.get("quality") or 0)
        rows.append(_scan_row({
            "ssid": ssid, "rssi_dbm": quality_to_dbm(quality),
            "quality": quality, "phy": net.get("phy", ""),
        }, net))

    # 同一 SSID 的多个 AP 排在一起，组间按最强信号降序
    best = {}
    for row in rows:
        ssid = row.get("ssid", "")
        best[ssid] = max(best.get(ssid, -200), row.get("rssi_dbm", -200))
    rows.sort(key=lambda r: (-best.get(r.get("ssid", ""), -200),
                             -r.get("rssi_dbm", -200), r.get("bssid", "")))
    return rows
