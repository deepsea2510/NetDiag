"""信道占用图数据层的单元测试：频率映射、IE 带宽、干扰评分、绘图几何。"""

import unittest

from app import wlan_scan, wlan_spectrum as spec
from app import wlan_tool as wt


def _row(ssid, channel, rssi, width=20, center=None, band=None, bssid=""):
    """造一行扫描结果，center 缺省时按该频段信道反算。"""
    if center is None:
        center = spec.channel_to_frequency(channel, band or spec.BAND_24) // 1000
    return {"ssid": ssid, "bssid": bssid, "channel": channel, "rssi_dbm": rssi,
            "width_mhz": width, "center_mhz": center, "quality": 80,
            "phy": "802.11ax", "security": "WPA2-个人/CCMP",
            "profile_hint": "", "connectable": True}


class TestFrequencyMapping(unittest.TestCase):
    """正向映射必须和 frequency_to_channel 互为逆运算。"""

    def test_round_trip_all_bands(self):
        for band in spec.BAND_ORDER:
            for channel in spec._channels_of(band):          # noqa: SLF001
                khz = spec.channel_to_frequency(channel, band)
                self.assertTrue(khz > 0, (band, channel))
                self.assertEqual(wt.frequency_to_channel(khz), channel, (band, channel))

    def test_24g_known_values(self):
        self.assertEqual(spec.channel_to_frequency(1), 2412000)
        self.assertEqual(spec.channel_to_frequency(6), 2437000)
        self.assertEqual(spec.channel_to_frequency(14), 2484000)

    def test_5g_edge_channels(self):
        # 182–196 低于 5000 MHz，公式是 (4000+5*ch)，不是 (5000+5*ch)
        self.assertEqual(spec.channel_to_frequency(182, spec.BAND_5), 4910000)
        self.assertEqual(spec.channel_to_frequency(196, spec.BAND_5), 4980000)
        self.assertEqual(spec.channel_to_frequency(36, spec.BAND_5), 5180000)
        self.assertEqual(spec.channel_to_frequency(165, spec.BAND_5), 5825000)

    def test_6g_channel_two_is_below_one(self):
        self.assertEqual(spec.channel_to_frequency(1, spec.BAND_6), 5955000)
        self.assertEqual(spec.channel_to_frequency(2, spec.BAND_6), 5935000)
        self.assertEqual(spec.channel_to_frequency(233, spec.BAND_6), 7115000)

    def test_same_channel_number_depends_on_band(self):
        self.assertEqual(spec.channel_to_frequency(2, spec.BAND_24), 2417000)
        self.assertEqual(spec.channel_to_frequency(2, spec.BAND_6), 5935000)

    def test_unknown_channel(self):
        self.assertEqual(spec.channel_to_frequency(0), 0)
        self.assertEqual(spec.channel_to_frequency(-3), 0)
        self.assertEqual(spec.channel_to_frequency(200, spec.BAND_24), 0)

    def test_band_of_frequency(self):
        self.assertEqual(spec.band_of_frequency(2412000), spec.BAND_24)
        self.assertEqual(spec.band_of_frequency(2484000), spec.BAND_24)
        self.assertEqual(spec.band_of_frequency(4910000), spec.BAND_5)
        self.assertEqual(spec.band_of_frequency(5920000), spec.BAND_5)
        self.assertEqual(spec.band_of_frequency(5935000), spec.BAND_6)
        self.assertEqual(spec.band_of_frequency(7115000), spec.BAND_6)
        self.assertEqual(spec.band_of_frequency(1000000), spec.BAND_UNKNOWN)


class TestIeWidth(unittest.TestCase):
    """带宽只能靠 IE 推，必须能扛住截断与缺元素。"""

    @staticmethod
    def _ie(eid, body):
        return bytes([eid, len(body)]) + body

    def test_empty_blob_defaults_to_20(self):
        self.assertEqual(spec.channel_width_from_ies(b""), (20, 0))

    def test_ht20(self):
        blob = self._ie(61, bytes([6, 0x00] + [0] * 12))
        self.assertEqual(spec.channel_width_from_ies(blob)[0], 20)

    def test_ht40(self):
        # STA Channel Width 是 HT Operation Info 的 bit2，用 0x03 判断会算错
        blob = self._ie(61, bytes([6, 0x04] + [0] * 12))
        self.assertEqual(spec.channel_width_from_ies(blob)[0], 40)

    def test_vht80_with_center_segment(self):
        blob = self._ie(61, bytes([36, 0x04] + [0] * 12))
        blob += self._ie(192, bytes([1, 42, 50, 0xfa, 0xff]))
        self.assertEqual(spec.channel_width_from_ies(blob), (80, 42))

    def test_vht160(self):
        blob = self._ie(192, bytes([2, 50, 0, 0xfa, 0xff]))
        self.assertEqual(spec.channel_width_from_ies(blob)[0], 160)

    def test_vht_20_keeps_ht_verdict(self):
        # VHT 的 chw=0 表示 20/40，具体由 HT 决定，不能被覆盖成 20
        blob = self._ie(61, bytes([6, 0x04] + [0] * 12))
        blob += self._ie(192, bytes([0, 0, 0, 0xfa, 0xff]))
        self.assertEqual(spec.channel_width_from_ies(blob)[0], 40)

    def test_truncated_ie_is_ignored(self):
        blob = bytes([192, 9, 1, 42])        # 声明 9 字节但只剩 2 字节
        self.assertEqual(spec.channel_width_from_ies(blob), (20, 0))


class TestLoadScore(unittest.TestCase):
    """评分要单调、可解释：强 AP 占满、远处 AP 不干扰。"""

    def test_empty_channel(self):
        self.assertEqual(spec.channel_load_dbm([], 6, spec.BAND_24), spec.NOISE_FLOOR_DBM)
        self.assertEqual(spec.load_score(spec.NOISE_FLOOR_DBM), 0)

    def test_strong_ap_saturates(self):
        rows = [_row("A", 6, -45)]
        self.assertEqual(spec.load_score(spec.channel_load_dbm(rows, 6, spec.BAND_24)), 100)

    def test_far_channel_is_clean(self):
        rows = [_row("A", 6, -45)]
        self.assertEqual(spec.load_score(spec.channel_load_dbm(rows, 1, spec.BAND_24)), 0)

    def test_two_weak_aps_add_up(self):
        rows = [_row("A", 6, -80), _row("B", 6, -80)]
        dbm = spec.channel_load_dbm(rows, 6, spec.BAND_24)
        self.assertAlmostEqual(dbm, -77.0, places=1)
        self.assertEqual(spec.load_score(dbm), 43)

    def test_wider_ap_leaks_into_neighbour(self):
        rows = [_row("A", 6, -50, width=80, band=spec.BAND_24)]
        self.assertGreater(spec.channel_load_dbm(rows, 10, spec.BAND_24),
                           spec.NOISE_FLOOR_DBM)

    def test_score_labels(self):
        self.assertEqual(spec.score_label(0), "畅通")
        self.assertEqual(spec.score_label(45), "一般")
        self.assertEqual(spec.score_label(70), "拥挤")
        self.assertEqual(spec.score_label(95), "很差")


class TestBandSummary(unittest.TestCase):
    """推荐信道要避开被占满的那个。"""

    def test_prefers_clean_channel(self):
        rows = [_row("A", 6, -45), _row("B", 6, -70)]
        out = spec.band_summary(rows, spec.BAND_24)
        self.assertEqual(out["best"], 1)
        self.assertEqual(out["best_score"], 0)
        self.assertEqual(out["focus"], 6)
        self.assertEqual(out["score"], 100)
        self.assertEqual(out["co"], 1)          # 除自己以外还有一个同信道

    def test_neighbour_count_uses_spectral_overlap(self):
        rows = [_row("A", 6, -60), _row("B", 8, -70), _row("C", 11, -80)]
        out = spec.band_summary(rows, spec.BAND_24)
        self.assertEqual(out["focus"], 6)       # 最强的在 6
        self.assertEqual(out["co"], 0)          # 除自己以外没有同信道 AP
        # ch8(2447) 与 ch6 的 20 MHz 段刚好在边界相接，重叠为 0，不算邻道；
        # ch11(2452) 与 ch6 重叠 5 MHz，算邻道
        self.assertEqual(out["adjacent"], 1)

    def test_other_band_is_excluded(self):
        rows = [_row("5G", 36, -50, band=spec.BAND_5)]
        out = spec.band_summary(rows, spec.BAND_24)
        self.assertEqual(out["count"], 0)
        self.assertEqual(out["score"], 0)


class TestSpectrumModel(unittest.TestCase):
    """画图几何：只放本频段的 AP，区间与刻度可用。"""

    def test_filters_other_band(self):
        rows = [_row("A", 6, -45), _row("B", 36, -50, band=spec.BAND_5)]
        model = spec.spectrum_model(rows, spec.BAND_24)
        self.assertEqual(len(model["lobes"]), 1)
        self.assertEqual(model["lobes"][0]["ssid"], "A")
        self.assertFalse(model["empty"])

    def test_empty_band(self):
        model = spec.spectrum_model([], spec.BAND_24)
        self.assertTrue(model["empty"])
        self.assertEqual(model["lobes"], [])
        self.assertTrue(model["ticks"])
        self.assertLess(model["xmin"], model["xmax"])

    def test_connected_flag_and_focus(self):
        rows = [_row("A", 1, -50, bssid="AA"), _row("B", 11, -40, bssid="BB")]
        model = spec.spectrum_model(rows, spec.BAND_24, connected_bssid="AA")
        flags = {lobe["bssid"]: lobe["connected"] for lobe in model["lobes"]}
        self.assertTrue(flags["AA"])
        self.assertFalse(flags["BB"])
        self.assertEqual(model["summary"]["focus"], 1)

    def test_lobe_span_covers_width(self):
        rows = [_row("A", 36, -50, width=160, band=spec.BAND_5, center=5250)]
        lobe = spec.spectrum_model(rows, spec.BAND_5)["lobes"][0]
        self.assertAlmostEqual(lobe["center"] - lobe["low"], 124.0, places=1)

    def test_bands_present(self):
        rows = [_row("A", 6, -45), _row("B", 36, -50, band=spec.BAND_5),
                _row("C", 37, -60, band=spec.BAND_6, center=5975)]
        self.assertEqual(spec.bands_present(rows), [spec.BAND_24, spec.BAND_5, spec.BAND_6])


class TestMergeCarriesWidth(unittest.TestCase):
    """合并后的行必须带上带宽与中心频率，否则图里画不出 80 MHz。"""

    def test_width_and_center_survive_merge(self):
        bss = [{"ssid": "A", "bssid": "11:22:33:44:55:66", "rssi_dbm": -50,
                "quality": 90, "channel": 36, "phy": "802.11ax",
                "width_mhz": 80, "center_mhz": 5210}]
        rows = wlan_scan.merge_scan([], bss)
        self.assertEqual(rows[0]["width_mhz"], 80)
        self.assertEqual(rows[0]["center_mhz"], 5210)

    def test_missing_fields_default(self):
        """旧数据没有这两个字段时退回 20 MHz / 未知中心频率。"""
        bss = [{"ssid": "A", "bssid": "11", "rssi_dbm": -50, "quality": 90,
                "channel": 6, "phy": "802.11n"}]
        rows = wlan_scan.merge_scan([], bss)
        self.assertEqual(rows[0]["width_mhz"], 20)
        self.assertEqual(rows[0]["center_mhz"], 0)


if __name__ == "__main__":
    unittest.main()
