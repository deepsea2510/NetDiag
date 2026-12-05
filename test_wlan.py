# -*- coding: utf-8 -*-
"""wlan_tool 纯函数与解析逻辑的单元测试。

不依赖无线网卡与定位权限，可在任意环境运行。
"""

import ctypes
import unittest

from app import wlan_scan, wlan_tool as wt


class TestChannel(unittest.TestCase):
    """中心频率到信道号的换算。"""

    def test_channel_14(self):
        self.assertEqual(wt.frequency_to_channel(2484000), 14)

    def test_channel_24g(self):
        self.assertEqual(wt.frequency_to_channel(2412000), 1)
        self.assertEqual(wt.frequency_to_channel(2437000), 6)
        self.assertEqual(wt.frequency_to_channel(2472000), 13)

    def test_channel_5g(self):
        self.assertEqual(wt.frequency_to_channel(5180000), 36)
        self.assertEqual(wt.frequency_to_channel(5745000), 149)
        self.assertEqual(wt.frequency_to_channel(5320000), 64)

    def test_channel_6g(self):
        self.assertEqual(wt.frequency_to_channel(5955000), 1)
        self.assertEqual(wt.frequency_to_channel(6135000), 37)

    def test_channel_edges(self):
        """5G 低端 182–196 不能算出负数信道；6G 信道 2 是 5935 的破例值。"""
        self.assertEqual(wt.frequency_to_channel(4910000), 182)
        self.assertEqual(wt.frequency_to_channel(4980000), 196)
        self.assertEqual(wt.frequency_to_channel(5925000), 185)
        self.assertEqual(wt.frequency_to_channel(5935000), 2)

    def test_channel_unknown(self):
        self.assertEqual(wt.frequency_to_channel(0), 0)
        self.assertEqual(wt.frequency_to_channel(900000), 0)


class TestSignal(unittest.TestCase):
    """信号质量与 dBm 的互换关系。"""

    def test_high_quality(self):
        self.assertEqual(wt.quality_to_dbm(100), -50)
        self.assertEqual(wt.quality_to_dbm(80), -60)
        self.assertEqual(wt.quality_to_dbm(50), -75)

    def test_low_quality(self):
        self.assertEqual(wt.quality_to_dbm(45), -78)
        self.assertEqual(wt.quality_to_dbm(30), -85)
        self.assertEqual(wt.quality_to_dbm(0), -100)

    def test_continuous(self):
        """相邻质量值不能跳变：早先按 50% 分段的写法会在 49/50 之间差 24 dB。"""
        for quality in range(1, 100):
            gap = abs(wt.quality_to_dbm(quality) - wt.quality_to_dbm(quality + 1))
            self.assertLessEqual(gap, 1)

    def test_out_of_range(self):
        self.assertEqual(wt.quality_to_dbm(-10), -100)
        self.assertEqual(wt.quality_to_dbm(150), -50)


class TestSsid(unittest.TestCase):
    """SSID 字节串解码，中文不能乱码。"""

    def test_utf8(self):
        self.assertEqual(wt.decode_ssid("测试WiFi".encode("utf-8"), 10), "测试WiFi")

    def test_gbk(self):
        raw = "中文网络".encode("gbk")
        self.assertEqual(wt.decode_ssid(raw, len(raw)), "中文网络")

    def test_trailing_nul(self):
        self.assertEqual(wt.decode_ssid(b"abc\x00\x00", 5), "abc")

    def test_empty(self):
        self.assertEqual(wt.decode_ssid(b"", 0), "")

    def test_length_clamped(self):
        self.assertEqual(wt.decode_ssid(b"abcdef", 99), "abcdef")

    def test_mac(self):
        raw = bytes([0x14, 0xF6, 0xD8, 0x66, 0xF4, 0x40])
        self.assertEqual(wt.format_mac(raw), "14:F6:D8:66:F4:40")
        self.assertEqual(wt.format_mac(b"\x01"), "")


class TestStructLayout(unittest.TestCase):
    """ctypes 结构体必须与 wlanapi.h 逐字段对齐，错位读到的就是别处的内存。"""

    def test_available_network_layout(self):
        """首个字段是 strProfileName[256]：漏写会让整个结构体错位 512 字节。"""
        self.assertEqual(ctypes.sizeof(wt.WlanAvailableNetwork), 628)
        self.assertEqual(wt.WlanAvailableNetwork.ssid.offset, 512)
        self.assertEqual(wt.WlanAvailableNetwork.flags.offset, 620)

    def test_other_struct_sizes(self):
        """BSS / 连接属性 / 能力 / 配置概要的尺寸，按 64 位自然对齐核对。"""
        self.assertEqual(ctypes.sizeof(wt.WlanBssEntry), 360)
        self.assertEqual(ctypes.sizeof(wt.WlanConnectionAttributes), 604)
        self.assertEqual(ctypes.sizeof(wt.WlanInterfaceCapability), 276)
        self.assertEqual(ctypes.sizeof(wt.WlanProfileInfo), 516)

    def test_network_entry_mapping(self):
        """按字段赋值后取值要走对字段；顺序错了这条会立刻失败。"""
        item = wt.WlanAvailableNetwork()
        item.profile_name = "Office"
        item.ssid.length = 6
        for idx, byte in enumerate(b"Office"):
            item.ssid.ssid[idx] = byte
        item.phy_count = 1
        item.phys[0] = 10
        item.quality = 80
        item.security_enabled = True
        item.auth = 7
        item.cipher = 4
        entry = wt.to_network_entry(item)
        self.assertEqual(entry.ssid, "Office")
        self.assertEqual(entry.phy, "802.11ax")
        self.assertEqual(entry.security, "WPA2-个人/CCMP")
        self.assertEqual(entry.quality, 80)
        self.assertEqual(entry.profile_hint, "已保存")

    def test_hidden_network(self):
        """零长度 SSID 显示为「（隐藏）」，没配置名也没标志位时不算已保存。"""
        entry = wt.to_network_entry(wt.WlanAvailableNetwork())
        self.assertEqual(entry.ssid, "（隐藏）")
        self.assertEqual(entry.profile_hint, "")


class TestProfileXml(unittest.TestCase):
    """配置 XML 解析与安全审计。"""

    XML_WEP = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Office</name>
  <SSIDConfig><SSID><name>Office</name></SSID></SSIDConfig>
  <connectionMode>auto</connectionMode>
  <MSM><security><authEncryption>
    <authentication>WEP</authentication><encryption>WEP</encryption>
  </authEncryption></security></MSM>
</WLANProfile>"""

    XML_OPEN = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Free</name>
  <SSIDConfig><SSID><name>Free</name></SSID></SSIDConfig>
  <connectionMode>manual</connectionMode>
  <MSM><security><authEncryption>
    <authentication>open</authentication><encryption>none</encryption>
  </authEncryption></security></MSM>
</WLANProfile>"""

    XML_HEX = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Hex</name>
  <SSIDConfig><SSID><hex>E6B58BE8AF95</hex></SSID></SSIDConfig>
  <connectionMode>auto</connectionMode>
  <MSM><security><authEncryption>
    <authentication>WPA2PSK</authentication><encryption>AES</encryption>
  </authEncryption></security></MSM>
</WLANProfile>"""

    def test_ssid_from_name_node(self):
        detail = wt.parse_profile_xml("Office", self.XML_WEP)
        self.assertEqual(detail.ssid, "Office")
        self.assertEqual(detail.authentication, "WEP")

    def test_ssid_from_hex(self):
        detail = wt.parse_profile_xml("Hex", self.XML_HEX)
        self.assertEqual(detail.ssid, "测试")

    def test_auto_connect(self):
        self.assertTrue(wt.parse_profile_xml("Office", self.XML_WEP).auto_connect)
        self.assertFalse(wt.parse_profile_xml("Free", self.XML_OPEN).auto_connect)

    def test_wep_flagged(self):
        reasons = wt.parse_profile_xml("Office", self.XML_WEP).risky_reasons()
        self.assertEqual(len(reasons), 1)
        self.assertIn("WEP", reasons[0])

    def test_open_flagged(self):
        reasons = wt.parse_profile_xml("Free", self.XML_OPEN).risky_reasons()
        self.assertEqual(len(reasons), 2)

    def test_modern_profile_clean(self):
        reasons = wt.parse_profile_xml("Hex", self.XML_HEX).risky_reasons()
        self.assertEqual(reasons, [])

    def test_malformed_xml(self):
        detail = wt.parse_profile_xml("Bad", "<WLANProfile>")
        self.assertEqual(detail.authentication, "解析失败")
        self.assertEqual(detail.risky_reasons(), ["配置 XML 无法解析"])

    def test_doctype_rejected(self):
        """带 DTD/实体声明的配置直接判失败，不给实体膨胀留口子。"""
        xml = ('<?xml version="1.0"?><!DOCTYPE WLANProfile [<!ENTITY a "x">]>'
               "<WLANProfile/>")
        self.assertEqual(wt.parse_profile_xml("Bad", xml).authentication, "解析失败")

    def test_oversized_rejected(self):
        """超过 64 KB 的配置文本一律判失败。"""
        xml = "<WLANProfile>" + "a" * wt.MAX_PROFILE_XML_BYTES + "</WLANProfile>"
        self.assertEqual(wt.parse_profile_xml("Big", xml).authentication, "解析失败")


class TestCapability(unittest.TestCase):
    """网卡能力与摘要。"""

    def test_supports_5g(self):
        cap = wt.WlanCapability([7, 8, 10], ["802.11n", "802.11ac", "802.11ax"], False)
        self.assertTrue(wt.adapter_supports_5g(cap))
        self.assertTrue(cap.supports("802.11ax"))

    def test_legacy_only(self):
        cap = wt.WlanCapability([2, 4], ["DSSS", "OFDM"], False)
        self.assertFalse(wt.adapter_supports_5g(cap))

    def test_summary_empty(self):
        self.assertEqual(wt.summarize([]), "未检测到无线网卡")

    def test_summary_one(self):
        adapter = wt.WlanAdapter("{X}", "AX200", 4, "已断开")
        self.assertIn("AX200", wt.summarize([adapter]))

    def test_radio_off(self):
        self.assertTrue(wt.RadioState("开", "关").is_off())
        self.assertFalse(wt.RadioState("开", "开").is_off())


class TestErrors(unittest.TestCase):
    """错误码与异常分类。"""

    def test_explain(self):
        self.assertIn("位置权限", wt.explain(wt.ERROR_ACCESS_DENIED))
        self.assertEqual(wt.explain(wt.ERROR_SERVICE_NOT_ACTIVE), "无线服务未运行")
        self.assertIn("9999", wt.explain(9999))

    def test_permission_error_type(self):
        err = wt.WlanPermissionError(5, "触发扫描")
        self.assertTrue(wt.is_permission_error(err))
        self.assertFalse(wt.is_permission_error(RuntimeError("x")))
        self.assertEqual(err.code, 5)


class TestListItems(unittest.TestCase):
    """柔性数组展开：结构体里 items 只声明 1 项，实际是 count 项。

    这条曾经是线上卡死的根因：扫描到 2 个以上网络时 items[1] 直接抛
    IndexError，异常逃出线程不变成信号，界面永远停在「正在初始化」。
    """

    def _fake_list(self, count):
        cls = wt.WlanProfileInfo
        size = ctypes.sizeof(wt.WlanProfileInfoList) + ctypes.sizeof(cls) * (count - 1)
        buf = ctypes.create_string_buffer(size)
        head = wt.WlanProfileInfoList.from_buffer(buf)
        head.count = count
        items = (cls * count).from_address(ctypes.addressof(head.items))
        return ctypes.pointer(head), items, buf

    def test_declared_array_only_has_one_item(self):
        """声明为 * 1 的 items 只能索引第 0 项，这就是线上卡死的触发点。"""
        head, _items, _buf = self._fake_list(3)
        self.assertEqual(head.contents.count, 3)
        with self.assertRaises(IndexError):
            _ = head.contents.items[1]

    def test_expand_by_address(self):
        """按 count 与地址重映射后，第 2、3 项能读到自己写的值。"""
        head, items, _buf = self._fake_list(3)
        for idx, name in enumerate(("First", "Second", "Third")):
            items[idx].name = name
        rows = wt.list_items(head, wt.WlanProfileInfo, head.contents.count)
        self.assertEqual([rows[i].name for i in range(3)],
                         ["First", "Second", "Third"])

    def test_empty_list(self):
        """count 为 0 或负数时返回空，不构造零长数组。"""
        self.assertEqual(wt.list_items(None, wt.WlanProfileInfo, 0), ())
        self.assertEqual(wt.list_items(None, wt.WlanProfileInfo, -3), ())


class TestMergeScan(unittest.TestCase):
    """把可用网络列表与 BSS 列表合成一张表：一行一个 AP，元数据按 SSID 关联。"""

    def test_join_by_ssid(self):
        """同一 SSID 的多个 AP 各占一行，加密/已保存/可连接来自可用网络列表。"""
        nets = [
            {"ssid": "Home", "quality": 80, "security": "WPA2-个人/CCMP",
             "profile_hint": "已保存", "connectable": True, "phy": "802.11ax"},
            {"ssid": "Guest", "quality": 40, "security": "开放", "profile_hint": "",
             "connectable": True, "phy": "802.11n"},
        ]
        bss = [
            {"ssid": "Home", "bssid": "AA:AA:AA:AA:AA:01", "rssi_dbm": -55,
             "quality": 82, "channel": 6, "phy": "802.11ax"},
            {"ssid": "Home", "bssid": "AA:AA:AA:AA:AA:02", "rssi_dbm": -70,
             "quality": 60, "channel": 11, "phy": "802.11ax"},
            {"ssid": "Guest", "bssid": "BB:BB:BB:BB:BB:01", "rssi_dbm": -80,
             "quality": 40, "channel": 1, "phy": "802.11n"},
        ]
        rows = wlan_scan.merge_scan(nets, bss)
        self.assertEqual(len(rows), 3)
        self.assertEqual([r["ssid"] for r in rows], ["Home", "Home", "Guest"])
        home = rows[0]
        self.assertEqual(home["bssid"], "AA:AA:AA:AA:AA:01")
        self.assertEqual(home["security"], "WPA2-个人/CCMP")
        self.assertEqual(home["profile_hint"], "已保存")
        self.assertTrue(home["connectable"])

    def test_network_without_bss_kept(self):
        """系统缓存里有、本轮没扫到的 SSID 补一行，信号由质量换算。"""
        nets = [{"ssid": "Ghost", "quality": 60, "security": "WPA2-个人/CCMP",
                 "profile_hint": "", "connectable": False, "phy": "802.11ac"}]
        rows = wlan_scan.merge_scan(nets, [])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["bssid"], "")
        self.assertEqual(rows[0]["rssi_dbm"], wt.quality_to_dbm(60))
        self.assertEqual(rows[0]["channel"], 0)

    def test_hidden_ssid_not_collapsed(self):
        """空 SSID 显示为（隐藏）；多个隐藏 AP 各占一行，不能压成一条。"""
        bss = [
            {"ssid": "", "bssid": "CC:CC:CC:CC:CC:01", "rssi_dbm": -60,
             "quality": 70, "channel": 3, "phy": "802.11n"},
            {"ssid": "", "bssid": "CC:CC:CC:CC:CC:02", "rssi_dbm": -75,
             "quality": 50, "channel": 9, "phy": "802.11n"},
        ]
        rows = wlan_scan.merge_scan([], bss)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["ssid"] == "（隐藏）" for r in rows))

    def test_hidden_ssid_gets_metadata(self):
        """隐藏 AP 的 SSID 在 BSS 里是空串、在可用网络里是（隐藏），仍要关联上。"""
        nets = [{"ssid": "（隐藏）", "quality": 70, "security": "WPA2-个人/CCMP",
                 "profile_hint": "已保存", "connectable": True, "phy": "802.11n"}]
        bss = [{"ssid": "", "bssid": "CC:CC:CC:CC:CC:09", "rssi_dbm": -62,
                "quality": 68, "channel": 6, "phy": "802.11n"}]
        rows = wlan_scan.merge_scan(nets, bss)
        # 只有一行：隐藏 AP 有了对应元数据后不再补第二行
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ssid"], "（隐藏）")
        self.assertEqual(rows[0]["security"], "WPA2-个人/CCMP")
        self.assertEqual(rows[0]["profile_hint"], "已保存")

    def test_group_order_by_strongest(self):
        """组间按最强信号降序，保证强网络排在上面。"""
        bss = [
            {"ssid": "Weak", "bssid": "01", "rssi_dbm": -90, "quality": 20,
             "channel": 1, "phy": "802.11n"},
            {"ssid": "Strong", "bssid": "02", "rssi_dbm": -40, "quality": 100,
             "channel": 6, "phy": "802.11ax"},
        ]
        rows = wlan_scan.merge_scan([], bss)
        self.assertEqual([r["ssid"] for r in rows], ["Strong", "Weak"])


if __name__ == "__main__":
    unittest.main()
