# -*- coding: utf-8 -*-
"""Windows 无线（WLAN）只读查询封装。

基于 wlanapi.dll 的 ctypes 绑定，不引入任何第三方依赖，也不修改系统配置。

Windows 11 24H2 起，WlanScan、可用网络列表、BSS 列表与“当前连接”查询
需要“精确位置”权限，未授权时统一返回 ERROR_ACCESS_DENIED(5)；
网卡能力、无线电状态、已保存配置不受影响。本模块把这类错误映射为
WlanPermissionError，由界面层决定如何提示，底层不做任何猜测。
"""

from __future__ import annotations

import ctypes
import xml.etree.ElementTree as ET
from ctypes import wintypes
from dataclasses import dataclass
from typing import Dict, List

from app import wlan_spectrum as spectrum

ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5
ERROR_NOT_SUPPORTED = 50
ERROR_INVALID_PARAMETER = 87
ERROR_SERVICE_NOT_ACTIVE = 1062
ERROR_NOT_FOUND = 1168
ERROR_INVALID_STATE = 5023

SSID_MAX_BYTES = 32
MAC_BYTES = 6
PHY_SLOTS = 64
PROFILE_NAME_CHARS = 256
MAX_PHY_TYPES = 8
RATE_SLOTS = 126
MAX_PROFILE_XML_BYTES = 64 * 1024     # 真实配置 2–6 KB，超限一律视为异常

FLAG_ALL_MANUAL_PROFILES = 0x00000002
BSS_TYPE_ANY = 3
OPCODE_RADIO_STATE = 4
OPCODE_CURRENT_CONNECTION = 7

PHY_NAMES: Dict[int, str] = {
    0: "未知",
    1: "FHSS",
    2: "DSSS",
    3: "红外",
    4: "OFDM",
    5: "HR-DSSS",
    6: "ERP",
    7: "802.11n",
    8: "802.11ac",
    9: "802.11ad",
    10: "802.11ax",
    11: "802.11be",
    12: "厂商自定义",
}

INTERFACE_STATES: Dict[int, str] = {
    0: "未就绪",
    1: "已连接",
    2: "未连接",
    3: "正在断开",
    4: "已断开",
    5: "正在连接",
    6: "正在认证",
    7: "正在关联",
}

RADIO_STATES: Dict[int, str] = {0: "未知", 1: "开", 2: "关"}

AUTH_NAMES: Dict[int, str] = {
    1: "开放",
    2: "共享密钥",
    3: "WPA-企业",
    4: "WPA-个人",
    5: "WPA-None",
    6: "WPA2-企业",
    7: "WPA2-个人",
    8: "WPA3-企业",
    9: "WPA3-个人",
    10: "OWE",
}

CIPHER_NAMES: Dict[int, str] = {
    0: "无",
    1: "无",
    2: "WEP-40",
    3: "TKIP",
    4: "CCMP",
    5: "WEP-104",
    6: "BIP",
    8: "GCMP",
}

MODERN_PHYS = ("802.11n", "802.11ac", "802.11ax", "802.11be")
PLAIN_AUTH = ("open", "shared")
WEAK_CIPHERS = ("wep", "tkip")
NO_CIPHER = ("none", "")

# 信道换算用到的频段：(下限 MHz, 上限 MHz, 基准 MHz)，公式 (f - 基准) / 5
CHANNEL_BANDS = (
    (2412, 2472, 2407),            # 2.4G，信道 1–13
    (5000, 5925, 5000),            # 5G，信道 32–185
    (5955, 7115, 5950),            # 6G，信道 1–233
)


class WlanError(RuntimeError):
    """wlanapi 调用失败的通用异常。"""

    def __init__(self, code: int, action: str):
        self.code = code
        self.action = action
        super().__init__(f"{action} 失败，返回码 {code}")


class WlanPermissionError(WlanError):
    """因缺少“精确位置”权限被拒绝（Windows 11 24H2 及以上）。"""


def _struct(name: str, fields: list) -> type:
    """按 ctypes 规范构造结构体类。

    用工厂而不是逐个写 class，是为了避免每个结构体只承载字段、
    却被静态检查判为“公有方法过少”，也省掉二十段样板代码。
    """
    return type(name, (ctypes.Structure,), {"_fields_": fields})


Guid = _struct(
    "Guid",
    [
        ("data1", wintypes.DWORD),
        ("data2", wintypes.WORD),
        ("data3", wintypes.WORD),
        ("data4", ctypes.c_ubyte * 8),
    ],
)

Dot11Ssid = _struct(
    "Dot11Ssid",
    [
        ("length", wintypes.ULONG),
        ("ssid", ctypes.c_ubyte * SSID_MAX_BYTES),
    ],
)

WlanInterfaceInfo = _struct(
    "WlanInterfaceInfo",
    [
        ("guid", Guid),
        ("description", wintypes.WCHAR * 256),
        ("state", wintypes.DWORD),
    ],
)

WlanInterfaceInfoList = _struct(
    "WlanInterfaceInfoList",
    [
        ("count", wintypes.DWORD),
        ("index", wintypes.DWORD),
        ("items", WlanInterfaceInfo * 1),
    ],
)

WlanInterfaceCapability = _struct(
    "WlanInterfaceCapability",
    [
        ("interface_type", wintypes.DWORD),
        ("dot11d", wintypes.BOOL),
        ("max_ssid_list", wintypes.DWORD),
        ("max_bssid_list", wintypes.DWORD),
        ("phy_count", wintypes.DWORD),
        ("phys", wintypes.DWORD * PHY_SLOTS),
    ],
)

WlanPhyRadioState = _struct(
    "WlanPhyRadioState",
    [
        ("phy_index", wintypes.DWORD),
        ("software", wintypes.DWORD),
        ("hardware", wintypes.DWORD),
    ],
)

WlanRadioState = _struct(
    "WlanRadioState",
    [
        ("phy_count", wintypes.DWORD),
        ("phys", WlanPhyRadioState * PHY_SLOTS),
    ],
)

WlanAvailableNetwork = _struct(
    "WlanAvailableNetwork",
    [
        # 这个字段最容易被漏掉：wlanapi.h 里 strProfileName 排在 dot11Ssid 之前，
        # 少了它整个结构体会错位 512 字节，SSID/信号/加密全是别的字段的内容。
        # test_wlan 用 sizeof 与字段偏移锁住这条约定。
        ("profile_name", wintypes.WCHAR * PROFILE_NAME_CHARS),
        ("ssid", Dot11Ssid),
        ("bss_type", wintypes.DWORD),
        ("bssid_count", wintypes.DWORD),
        ("connectable", wintypes.BOOL),
        ("not_connectable", wintypes.DWORD),
        ("phy_count", wintypes.DWORD),
        ("phys", wintypes.DWORD * MAX_PHY_TYPES),
        ("more_phys", wintypes.BOOL),
        ("quality", wintypes.DWORD),
        ("security_enabled", wintypes.BOOL),
        ("auth", wintypes.DWORD),
        ("cipher", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("reserved", wintypes.DWORD),
    ],
)

WlanAvailableNetworkList = _struct(
    "WlanAvailableNetworkList",
    [
        ("count", wintypes.DWORD),
        ("index", wintypes.DWORD),
        ("items", WlanAvailableNetwork * 1),
    ],
)

WlanRateSet = _struct(
    "WlanRateSet",
    [
        ("rate_length", wintypes.ULONG),
        ("rates", wintypes.USHORT * RATE_SLOTS),
    ],
)

WlanBssEntry = _struct(
    "WlanBssEntry",
    [
        ("ssid", Dot11Ssid),
        ("phy_id", wintypes.ULONG),
        ("bssid", ctypes.c_ubyte * MAC_BYTES),
        ("bss_type", wintypes.DWORD),
        ("bss_phy", wintypes.DWORD),
        ("rssi", ctypes.c_long),
        ("link_quality", wintypes.ULONG),
        ("in_reg_domain", ctypes.c_ubyte),
        ("beacon_period", wintypes.USHORT),
        ("timestamp", ctypes.c_ulonglong),
        ("host_timestamp", ctypes.c_ulonglong),
        ("capability", wintypes.USHORT),
        ("center_freq", wintypes.ULONG),
        ("rate_set", WlanRateSet),
        ("ie_offset", wintypes.ULONG),
        ("ie_size", wintypes.ULONG),
    ],
)

WlanBssList = _struct(
    "WlanBssList",
    [
        ("total_size", wintypes.ULONG),
        ("count", wintypes.ULONG),
        ("items", WlanBssEntry * 1),
    ],
)

WlanAssociationAttributes = _struct(
    "WlanAssociationAttributes",
    [
        ("ssid", Dot11Ssid),
        ("bss_type", wintypes.DWORD),
        ("bssid", ctypes.c_ubyte * MAC_BYTES),
        ("phy", wintypes.DWORD),
        ("phy_index", wintypes.ULONG),
        ("quality", wintypes.ULONG),
        ("rx_rate", wintypes.ULONG),
        ("tx_rate", wintypes.ULONG),
    ],
)

WlanSecurityAttributes = _struct(
    "WlanSecurityAttributes",
    [
        ("security_enabled", wintypes.BOOL),
        ("onex_enabled", wintypes.BOOL),
        ("auth", wintypes.DWORD),
        ("cipher", wintypes.DWORD),
    ],
)

WlanConnectionAttributes = _struct(
    "WlanConnectionAttributes",
    [
        ("state", wintypes.DWORD),
        ("mode", wintypes.DWORD),
        ("profile_name", wintypes.WCHAR * PROFILE_NAME_CHARS),
        ("assoc", WlanAssociationAttributes),
        ("security", WlanSecurityAttributes),
    ],
)

WlanProfileInfo = _struct(
    "WlanProfileInfo",
    [
        ("name", wintypes.WCHAR * PROFILE_NAME_CHARS),
        ("flags", wintypes.DWORD),
    ],
)

WlanProfileInfoList = _struct(
    "WlanProfileInfoList",
    [
        ("count", wintypes.DWORD),
        ("index", wintypes.DWORD),
        ("items", WlanProfileInfo * 1),
    ],
)


@dataclass
class WlanAdapter:
    """一块无线网卡的静态信息与当前状态。"""

    guid: str
    description: str
    state_code: int
    state_text: str


@dataclass
class WlanCapability:
    """网卡能力：支持哪些物理层，决定能否上 5G / Wi-Fi 6 / 6E。"""

    phy_codes: List[int]
    phy_names: List[str]
    dot11d: bool

    def supports(self, name: str) -> bool:
        """判断是否支持某个物理层，例如 802.11ax。"""
        return name in self.phy_names


@dataclass
class RadioState:
    """无线电开关状态，硬件与软件分开看。"""

    hardware: str
    software: str

    def is_off(self) -> bool:
        """任一开关关闭即视为无线电不可用。"""
        return "关" in (self.hardware, self.software)


@dataclass
class NetworkEntry:
    """扫描到的可用网络（含已保存但未连接的手动配置）。"""

    ssid: str
    quality: int
    phy: str
    security: str
    connectable: bool
    profile_hint: str


@dataclass
class BssEntry:  # pylint: disable=too-many-instance-attributes
    """同一个 SSID 下的单个接入点。

    width_mhz / center_mhz 由关联元素（IE）推出：20/40/80/160 MHz 与真实
    中心频点，画信道占用图要用；解析失败时退回 20 MHz 与主信道频率。
    """

    ssid: str
    bssid: str
    rssi_dbm: int
    quality: int
    channel: int
    phy: str
    width_mhz: int = 20
    center_mhz: int = 0


@dataclass
class CurrentConnection:
    """当前连接详情，未连接时各字段为空。"""

    state: str
    ssid: str
    bssid: str
    phy: str
    quality: int
    rx_mbps: float
    tx_mbps: float


@dataclass
class ProfileInfo:
    """已保存配置的概要。"""

    name: str
    group_policy: bool


@dataclass
class ProfileDetail:
    """已保存配置的解析结果，用于安全审计。"""

    name: str
    ssid: str
    authentication: str
    encryption: str
    connection_mode: str
    auto_connect: bool
    mac_randomization: str

    def risky_reasons(self) -> List[str]:
        """按认证与加密方式给出风险项，供界面高亮。"""
        if self.authentication == "解析失败":
            return ["配置 XML 无法解析"]
        return audit_profile(self.authentication, self.encryption)


def adapter_supports_5g(cap: WlanCapability) -> bool:
    """按物理层推断是否具备 5G 能力。"""
    return any(name in cap.phy_names for name in MODERN_PHYS)


def summarize(adapters: List[WlanAdapter]) -> str:
    """给出一句话结论，供界面标题栏使用。"""
    if not adapters:
        return "未检测到无线网卡"
    return "；".join(f"{a.description}（{a.state_text}）" for a in adapters)


def explain(code: int) -> str:
    """返回码的中文说明，用于界面提示与日志。"""
    table = {
        ERROR_SUCCESS: "成功",
        ERROR_ACCESS_DENIED: "缺少精确位置权限",
        ERROR_NOT_SUPPORTED: "网卡或驱动不支持该操作",
        ERROR_INVALID_PARAMETER: "参数无效",
        ERROR_SERVICE_NOT_ACTIVE: "无线服务未运行",
        ERROR_NOT_FOUND: "未找到指定对象",
        ERROR_INVALID_STATE: "接口未连接（无当前连接）",
    }
    return table.get(code, f"未知错误 {code}")


def is_permission_error(exc: BaseException) -> bool:
    """判断异常是否由定位权限引起，供界面层决定提示方式。"""
    return isinstance(exc, WlanPermissionError)


def decode_ssid(raw: bytes, length: int) -> str:
    """SSID 是字节串而非宽字符，按 UTF-8 → GBK → latin-1 依次尝试。"""
    size = min(max(int(length), 0), len(raw), SSID_MAX_BYTES)
    data = raw[:size].split(b"\x00", 1)[0]
    if not data:
        return ""
    for encoding in ("utf-8", "gbk", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "replace")


def format_mac(raw: bytes) -> str:
    """把 6 字节地址格式化为 00:11:22:33:44:55。"""
    if len(raw) < MAC_BYTES:
        return ""
    return ":".join(f"{b:02X}" for b in raw[:MAC_BYTES])


def frequency_to_channel(khz: int) -> int:
    """中心频率（kHz）换算成信道号，覆盖 2.4G / 5G / 6G。"""
    mhz = int(khz) // 1000
    if mhz == 2484:
        return 14
    if mhz == 5935:
        return 2                       # 6G 信道 2 是 5935 MHz，破例低于信道 1
    if 4910 <= mhz <= 4995:
        # 5G 边缘的 182–196 信道低于 5000 MHz，要用 (f-4000)/5，
        # 否则会算出负数信道号。
        return (mhz - 4000) // 5
    for low, high, base in CHANNEL_BANDS:
        if low <= mhz <= high:
            return (mhz - base) // 5
    return 0


def quality_to_dbm(quality: int) -> int:
    """Windows 信号质量（0-100）换算成 dBm 近似值。

    按微软文档的线性对应：100% ≈ -50 dBm，0% ≈ -100 dBm。
    早先实现以 50% 为界分两段，会在 49/50 之间跳变 24 dB，属于错误映射。
    """
    q = max(0, min(100, int(quality)))
    return q // 2 - 100


def audit_profile(authentication: str, encryption: str) -> List[str]:
    """按认证与加密方式给出风险项。"""
    reasons = []
    auth_key = authentication.lower()
    cipher_key = encryption.lower()
    if auth_key in PLAIN_AUTH:
        reasons.append("认证方式不安全，流量可被旁路监听")
    if cipher_key in WEAK_CIPHERS:
        reasons.append(f"加密算法已过时：{encryption}")
    if auth_key == "open" and cipher_key in NO_CIPHER:
        reasons.append("完全开放网络，无任何加密")
    return reasons


def _extract_ssid(root: ET.Element, ns: Dict[str, str]) -> str:
    """从配置 XML 取 SSID：优先 name 子节点，其次 hex 属性或 hex 子节点。"""
    node = root.find(".//w:SSIDConfig/w:SSID", ns)
    if node is None:
        return ""
    name_node = node.find("w:name", ns)
    if name_node is not None and (name_node.text or "").strip():
        return (name_node.text or "").strip()
    hex_node = node.find("w:hex", ns)
    hex_text = node.get("hex") or (hex_node.text if hex_node is not None else "")
    if not hex_text:
        return ""
    try:
        raw = bytes.fromhex(hex_text.strip())
    except ValueError:
        return ""
    return decode_ssid(raw, len(raw))


def _text_of(root: ET.Element, path: str, ns: Dict[str, str]) -> str:
    """按命名空间取节点文本，取不到时返回空串。"""
    node = root.find(path, ns)
    if node is None:
        return ""
    return (node.text or "").strip()


def parse_profile_xml(name: str, xml_text: str) -> ProfileDetail:
    """解析配置 XML，得到认证方式与连接行为。

    自动连接看 connectionMode（auto/manual），不是 autoSwitch：
    后者只决定同一 SSID 下多个 AP 之间是否自动漫游。

    XML 虽由系统按配置生成，仍按不可信输入处理：带 DTD/ENTITY 一律拒解析，
    免得实体膨胀把进程内存吃光；超长文本同样直接判失败。
    """
    bad = ProfileDetail(name, "", "解析失败", "解析失败", "", False, "")
    text = xml_text or ""
    if not text or len(text) > MAX_PROFILE_XML_BYTES:
        return bad
    upper = text.upper()          # 只认声明里的 DTD，不做实体展开
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return bad
    ns = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return bad
    mode = _text_of(root, ".//w:connectionMode", ns)
    return ProfileDetail(
        name=name,
        ssid=_extract_ssid(root, ns),
        authentication=_text_of(root, ".//w:authentication", ns),
        encryption=_text_of(root, ".//w:encryption", ns),
        connection_mode=mode,
        auto_connect=mode.lower() == "auto",
        mac_randomization=_text_of(
            root, ".//w:MACRandomization/w:enableRandomization", ns
        ),
    )


def _guid_to_text(guid) -> str:
    """把 GUID 结构转成注册表风格字符串。"""
    tail = bytes(guid.data4)
    return (
        f"{{{guid.data1:08X}-{guid.data2:04X}-{guid.data3:04X}-"
        f"{tail[:2].hex().upper()}-{tail[2:].hex().upper()}}}"
    )


def _text_to_guid(text: str):
    """把字符串形式的 GUID 还原成结构体。"""
    parts = text.strip("{}").split("-")
    if len(parts) != 5:
        raise WlanError(ERROR_INVALID_PARAMETER, "解析网卡 GUID")
    guid = Guid()
    guid.data1 = int(parts[0], 16)
    guid.data2 = int(parts[1], 16)
    guid.data3 = int(parts[2], 16)
    for idx, value in enumerate(bytes.fromhex(parts[3] + parts[4])):
        guid.data4[idx] = value
    return guid


def _api():
    """延迟加载 wlanapi.dll，非 Windows 环境直接报错。"""
    loader = getattr(ctypes, "WinDLL", None)
    if loader is None:
        raise WlanError(-1, "加载 wlanapi")
    return loader("wlanapi", use_last_error=True)


def _raise_for(code: int, action: str) -> None:
    """把返回码翻译成异常，权限类单独区分。"""
    if code == ERROR_SUCCESS:
        return
    if code == ERROR_ACCESS_DENIED:
        raise WlanPermissionError(code, action)
    raise WlanError(code, action)


_PROTOTYPES: Dict[str, bool] = {}


def _ensure_prototypes() -> None:
    """统一登记函数原型，避免 64 位下指针被截断。"""
    if _PROTOTYPES.get("ready"):
        return
    api = _api()
    api.WlanOpenHandle.argtypes = [
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.HANDLE),
    ]
    api.WlanOpenHandle.restype = wintypes.DWORD
    api.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    api.WlanCloseHandle.restype = wintypes.DWORD
    api.WlanFreeMemory.argtypes = [ctypes.c_void_p]
    api.WlanFreeMemory.restype = None
    api.WlanEnumInterfaces.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(WlanInterfaceInfoList)),
    ]
    api.WlanEnumInterfaces.restype = wintypes.DWORD
    api.WlanGetInterfaceCapability.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(Guid),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(WlanInterfaceCapability)),
    ]
    api.WlanGetInterfaceCapability.restype = wintypes.DWORD
    api.WlanQueryInterface.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(Guid),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    api.WlanQueryInterface.restype = wintypes.DWORD
    api.WlanScan.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(Guid),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    api.WlanScan.restype = wintypes.DWORD
    api.WlanGetAvailableNetworkList.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(Guid),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(WlanAvailableNetworkList)),
    ]
    api.WlanGetAvailableNetworkList.restype = wintypes.DWORD
    api.WlanGetNetworkBssList.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(Guid),
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.BOOL,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(WlanBssList)),
    ]
    api.WlanGetNetworkBssList.restype = wintypes.DWORD
    api.WlanGetProfileList.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(Guid),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(WlanProfileInfoList)),
    ]
    api.WlanGetProfileList.restype = wintypes.DWORD
    api.WlanGetProfile.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(Guid),
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    api.WlanGetProfile.restype = wintypes.DWORD
    _PROTOTYPES["ready"] = True


def _query_interface(api, handle, key, opcode: int, action: str):
    """调用 WlanQueryInterface 并返回缓冲区指针与大小。"""
    size = wintypes.DWORD()
    buf = ctypes.c_void_p()
    kind = wintypes.DWORD()
    code = api.WlanQueryInterface(
        handle,
        ctypes.byref(key),
        opcode,
        None,
        ctypes.byref(size),
        ctypes.byref(buf),
        ctypes.byref(kind),
    )
    _raise_for(code, action)
    return buf, size.value


def list_items(ptr, item_cls, count: int):
    """把结构体末尾的「柔性数组」按 count 展开成真实数组。

    Windows 这几类列表结构体的 items 长度随返回结果变化，声明时只能写
    ``* 1``；用它直接索引第 2 项会抛 ``IndexError: invalid index``（不是
    越界读，而是 ctypes 的长度检查）。必须按地址与 count 重新映射。
    """
    total = max(int(count), 0)
    if not total:
        return ()
    return (item_cls * total).from_address(ctypes.addressof(ptr.contents.items))


def ie_bytes(entry, base: int, limit: int = 4096) -> bytes:
    """取出该 BSS 条目关联的 IE 原始字节。

    ulIeOffset 是相对「本条目结构体起始地址」的偏移，所以必须传条目基址。
    """
    offset = int(entry.ie_offset)
    size = int(entry.ie_size)
    if offset <= 0 or size <= 0 or size > limit:
        return b""
    return ctypes.string_at(base + offset, size)


def _bss_entry(entry, base: int) -> BssEntry:
    """把一条 BSS 结构体转成数据类；base 是这条结构体的起始地址。"""
    khz = int(entry.center_freq)
    band = spectrum.band_of_frequency(khz)
    width, seg = spectrum.channel_width_from_ies(ie_bytes(entry, base))
    center_khz = spectrum.channel_to_frequency(seg, band) if seg else khz
    return BssEntry(
        ssid=decode_ssid(bytes(entry.ssid.ssid), int(entry.ssid.length)),
        bssid=format_mac(bytes(entry.bssid)),
        rssi_dbm=int(entry.rssi),
        quality=int(entry.link_quality),
        channel=frequency_to_channel(khz),
        phy=PHY_NAMES.get(int(entry.bss_phy), f"未知({int(entry.bss_phy)})"),
        width_mhz=width,
        center_mhz=(center_khz or khz) // 1000,
    )


def to_network_entry(item) -> NetworkEntry:
    """把可用网络结构体转成可读条目。"""
    ssid = decode_ssid(bytes(item.ssid.ssid), int(item.ssid.length))
    phy = "未知"
    if item.phy_count:
        phy = PHY_NAMES.get(int(item.phys[0]), "未知")
    auth = AUTH_NAMES.get(int(item.auth), "未知")
    cipher = CIPHER_NAMES.get(int(item.cipher), "未知")
    security = "开放" if not item.security_enabled else f"{auth}/{cipher}"
    # WLAN_AVAILABLE_NETWORK_HAS_PROFILE = 0x1；配置名非空同样说明本机存过。
    has_profile = bool(int(item.flags) & 0x1) or bool((item.profile_name or "").strip())
    return NetworkEntry(
        ssid=ssid if ssid else "（隐藏）",
        quality=int(item.quality),
        phy=phy,
        security=security,
        connectable=bool(item.connectable),
        profile_hint="已保存" if has_profile else "",
    )


class WlanSession:
    """一次查询会话，负责句柄生命周期与资源释放。"""

    def __init__(self) -> None:
        _ensure_prototypes()
        self._api = _api()
        self._handle = wintypes.HANDLE()
        negotiated = wintypes.DWORD()
        code = self._api.WlanOpenHandle(
            2, None, ctypes.byref(negotiated), ctypes.byref(self._handle)
        )
        _raise_for(code, "打开无线句柄")
        self.negotiated = negotiated.value

    def close(self) -> None:
        """关闭句柄，重复调用安全。"""
        if self._handle and self._handle.value:
            self._api.WlanCloseHandle(self._handle, None)
            self._handle = wintypes.HANDLE()

    def __enter__(self) -> "WlanSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def adapters(self) -> List[WlanAdapter]:
        """枚举无线网卡及其连接状态。"""
        buf = ctypes.POINTER(WlanInterfaceInfoList)()
        code = self._api.WlanEnumInterfaces(self._handle, None, ctypes.byref(buf))
        _raise_for(code, "枚举无线网卡")
        result = []
        try:
            for item in list_items(buf, WlanInterfaceInfo, buf.contents.count):
                result.append(
                    WlanAdapter(
                        guid=_guid_to_text(item.guid),
                        description=item.description,
                        state_code=int(item.state),
                        state_text=INTERFACE_STATES.get(
                            int(item.state), f"未知({int(item.state)})"
                        ),
                    )
                )
        finally:
            self._api.WlanFreeMemory(buf)
        return result

    def capability(self, guid_text: str) -> WlanCapability:
        """读取网卡支持的物理层列表。"""
        cap = ctypes.POINTER(WlanInterfaceCapability)()
        key = _text_to_guid(guid_text)
        code = self._api.WlanGetInterfaceCapability(
            self._handle, ctypes.byref(key), None, ctypes.byref(cap)
        )
        _raise_for(code, "读取网卡能力")
        try:
            total = min(int(cap.contents.phy_count), PHY_SLOTS)
            codes = [int(cap.contents.phys[i]) for i in range(total)]
            names = [PHY_NAMES.get(c, f"未知({c})") for c in codes]
            dot11d = bool(cap.contents.dot11d)
        finally:
            self._api.WlanFreeMemory(cap)
        return WlanCapability(phy_codes=codes, phy_names=names, dot11d=dot11d)

    def radio(self, guid_text: str) -> RadioState:
        """读取硬件与软件无线电开关。"""
        key = _text_to_guid(guid_text)
        buf, _ = _query_interface(
            self._api, self._handle, key, OPCODE_RADIO_STATE, "读取无线电状态"
        )
        try:
            state = ctypes.cast(buf, ctypes.POINTER(WlanRadioState)).contents
            hardware = "未知"
            software = "未知"
            if state.phy_count > 0:
                phy = state.phys[0]
                hardware = RADIO_STATES.get(int(phy.hardware), "未知")
                software = RADIO_STATES.get(int(phy.software), "未知")
        finally:
            self._api.WlanFreeMemory(buf)
        return RadioState(hardware=hardware, software=software)

    def current(self, guid_text: str) -> CurrentConnection:
        """读取当前连接详情，未连接时返回空 SSID。"""
        key = _text_to_guid(guid_text)
        buf, _ = _query_interface(
            self._api, self._handle, key, OPCODE_CURRENT_CONNECTION, "读取当前连接"
        )
        try:
            attr = ctypes.cast(
                buf, ctypes.POINTER(WlanConnectionAttributes)
            ).contents
            assoc = attr.assoc
            ssid = decode_ssid(bytes(assoc.ssid.ssid), int(assoc.ssid.length))
            bssid = format_mac(bytes(assoc.bssid))
            phy = PHY_NAMES.get(int(assoc.phy), "未知")
            quality = int(assoc.quality)
            rx = int(assoc.rx_rate) / 1000.0
            tx = int(assoc.tx_rate) / 1000.0
            state = INTERFACE_STATES.get(int(attr.state), "未知")
        finally:
            self._api.WlanFreeMemory(buf)
        return CurrentConnection(state, ssid, bssid, phy, quality, rx, tx)

    def scan(self, guid_text: str) -> None:
        """触发一次扫描。返回不代表结果就绪，需稍后读取列表。"""
        key = _text_to_guid(guid_text)
        code = self._api.WlanScan(self._handle, ctypes.byref(key), None, None, None)
        _raise_for(code, "触发无线扫描")

    def networks(self, guid_text: str) -> List[NetworkEntry]:
        """读取可用网络列表。"""
        key = _text_to_guid(guid_text)
        buf = ctypes.POINTER(WlanAvailableNetworkList)()
        code = self._api.WlanGetAvailableNetworkList(
            self._handle,
            ctypes.byref(key),
            FLAG_ALL_MANUAL_PROFILES,
            None,
            ctypes.byref(buf),
        )
        _raise_for(code, "读取可用网络")
        result = []
        try:
            for item in list_items(buf, WlanAvailableNetwork, buf.contents.count):
                result.append(to_network_entry(item))
        finally:
            self._api.WlanFreeMemory(buf)
        return result

    def bss_list(self, guid_text: str) -> List[BssEntry]:
        """读取 BSS 列表，同一 SSID 的多个 AP 各占一条。"""
        key = _text_to_guid(guid_text)
        buf = ctypes.POINTER(WlanBssList)()
        code = self._api.WlanGetNetworkBssList(
            self._handle,
            ctypes.byref(key),
            None,
            BSS_TYPE_ANY,
            False,
            None,
            ctypes.byref(buf),
        )
        _raise_for(code, "读取 BSS 列表")
        result = []
        try:
            count = int(buf.contents.count)
            entries = list_items(buf, WlanBssEntry, count)
            base = ctypes.addressof(entries)
            step = ctypes.sizeof(WlanBssEntry)
            for idx in range(count):
                result.append(_bss_entry(entries[idx], base + idx * step))
        finally:
            self._api.WlanFreeMemory(buf)
        return result

    def profiles(self, guid_text: str) -> List[ProfileInfo]:
        """列出已保存配置，组策略下发的标记为只读。"""
        key = _text_to_guid(guid_text)
        buf = ctypes.POINTER(WlanProfileInfoList)()
        code = self._api.WlanGetProfileList(
            self._handle, ctypes.byref(key), None, ctypes.byref(buf)
        )
        _raise_for(code, "读取已保存配置")
        result = []
        try:
            for item in list_items(buf, WlanProfileInfo, buf.contents.count):
                result.append(
                    ProfileInfo(
                        name=item.name,
                        group_policy=(int(item.flags) & 0x1) != 0,
                    )
                )
        finally:
            self._api.WlanFreeMemory(buf)
        return result

    def profile_detail(self, guid_text: str, name: str) -> ProfileDetail:
        """读取单个配置的 XML 并解析。"""
        key = _text_to_guid(guid_text)
        xml_ptr = wintypes.LPWSTR()
        flags = wintypes.DWORD()
        granted = wintypes.DWORD()
        code = self._api.WlanGetProfile(
            self._handle,
            ctypes.byref(key),
            name,
            None,
            ctypes.byref(xml_ptr),
            ctypes.byref(flags),
            ctypes.byref(granted),
        )
        _raise_for(code, "读取配置详情")
        try:
            xml_text = xml_ptr.value or ""
        finally:
            self._api.WlanFreeMemory(xml_ptr)
        return parse_profile_xml(name, xml_text)
