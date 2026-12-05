# 更新日志

本文件记录 NetDiag 各版本的重要变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本按时间倒序排列。

## [v10.17.3] - 2026-12-06

### 修复（Gitee CodeCheck 3 条告警归零）
CodeCheck 不解析 `# pylint: disable=` / `# noqa`（v10.15.3 已确认），只能改代码本身：

- **受保护成员访问**（`test_spectrum.py`）：测试里直接调 `spec._channels_of()`，把该函数提为公开的 `channels_of()`（绘图侧 `channels_in_range()` 同步改调用），删掉那条无效的 `# noqa: SLF001`。
- **断言选型不当**（`test_spectrum.py`）：`assertTrue(khz > 0, ...)` 改为 `assertGreater(khz, 0, ...)`，失败时能直接给出实际频点而不是只报 False。
- **字典直接下标**（`app/wlan_scan.py`）：排序键 `best[r["ssid"]]` 在 SSID 缺失时会抛 `KeyError`，改为 `best.get(..., -200)`；同行字段读取一并改 `.get()`，缺字段不再中断整表排序。

### 验证
- 回归 263 例全过；改动前后 `merge_scan` 的输出顺序与内容一致。
- 本地 `pylint` 对 `wlan_spectrum` / `wlan_scan` / `test_spectrum` 无 W0212 与断言类告警；`pycodestyle` 0 条。

[v10.17.3]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.17.3

## [v10.17.2] - 2026-12-05

### 修复（不点检测就无法选网卡）
- **上一版把网卡下拉锁死了**：v10.17.1 为「不自动检测」，把网卡列表的填充也一起推到检测之后，于是进页面下拉为空且禁用，只能先点「立即检测」跑完 3 秒扫描才能选网卡——顺序反了。
- **改为进页面先枚举网卡**：新增 `WlanAdaptersWorker`，只调一次 `WlanEnumInterfaces`（实测 0.08 秒，不需要位置权限，不触发 `WlanScan`），拿到列表即填充下拉并启用，体检仍由「立即检测」触发；换网卡依旧只提示、不自动重测。
- **失败也有结论**：枚举出错（无线服务未启动等）或无网卡时，顶部横幅直接给出原因，不再留一个空下拉让人猜。

### 验证
- 离屏实测：切到该页 0.08 秒后下拉 1 项且可用（`Intel(R) Wi-Fi 6 AX200 160MHz #3（已断开）`），横幅仍为「尚未检测」、`_wlan_scanned=False`、`wlan_worker is None`；随后点「立即检测」3.5 秒出 20 行，链路正常。
- 回归 263 例全过；`pylint` 无新增告警。

[v10.17.2]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.17.2

## [v10.17.1] - 2026-12-05

### 变更（无线页不再自动检测、结果表固定高度）
- **切到无线页不自动跑检测**：原先首次进入「📶 无线诊断」就直接发起一轮体检，屋里没连 Wi-Fi 也要等 3 秒扫描、还会顺带申请一次位置权限；现在页面只显示「尚未检测：点『立即检测』读取本机 Wi-Fi 状态（只读）」，检测完全由按钮触发。
- **网卡下拉未检测前不可选**：网卡列表要跑一次无线查询才拿得到，空白下拉容易让人以为「没网卡」。改为先禁用并提示「点『立即检测』后列出本机无线网卡」，检测完成后再放出列表、提示改为「选择要体检的无线网卡」。
- **换网卡不再自动重测**：只能通过「立即检测」重新体检，横幅提示「已切换网卡：点『立即检测』按新网卡重新体检」，避免旧结果被静默替换。
- **结果表固定 320px（约 9 行）**：原来纵向策略是 `Ignored` + 最小 130px，布局把表格压到最小，1080p 上只能看到 2 行半，行一多就在表内反复滚。改为固定高度后表内稳定可见 9 行；窗口不够高时由外层 `QScrollArea` 整页滚动，收起频谱图后 1080p 下正好一屏放下。

### 验证
- 离屏实测（1920×1040）：进入页面 `wlan_worker is None`、`_wlan_scanned=False`，横幅为未检测提示，网卡下拉禁用且 0 项；点「立即检测」后 3.4 秒上报，扫描表 20 行、网卡下拉 1 项已启用、频谱结论正常。
- 版面实测：表格 320px → 可见行 9（行高 30）；整页展开 970px（1080p 滚动 84px）、收起频谱图 886px（滚动 0）；1440×900 展开滚动 224px。
- 回归 263 例全过（含 `test_theme_gui` 换肤联动）；`pylint` 无新增告警。

[v10.17.1]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.17.1

## [v10.17.0] - 2026-12-05

### 新增（无线信道占用图 + 干扰评分）
- **一张图看拥挤程度**：无线诊断页新增「信道占用图」。横轴按频段铺开信道（2.4G 1–14、5G 36–196、6G 1–233），纵轴信号强度（-100 ~ -20 dBm），每个接入点按真实带宽画成一座「山」，山越高信号越强、越宽占的信道越多。2.4G / 5G / 6G 用下拉切换（只列本轮扫到的频段），逐个查看。
- **按真实带宽画，不按「一只 AP 占一个信道」**：从 IE 里读 HT Operation(61) 的 STA Channel Width 与 VHT Operation(192) 的 chw/seg0，得到 20 / 40 / 80 / 160 MHz 与 80+80 的中心频点；读不到就退化为 20MHz。`HE Operation(255)` 的 6 GHz Operation 暂未解析，6E 接入点带宽按 20 MHz 计（留待后续版本）。
- **干扰评分 0–100**：同信道与邻道的功率按频谱**真实重叠**折算后相加（不是简单按 `|Δ信道| ≤ 4` 计数），-90 dBm 记 0 分、-60 dBm 记 100 分，再按拥挤度分「畅通 / 一般 / 拥挤 / 很差」四档。每个频段给出同信道数、邻道数与**建议信道**（取评分最低的那个）。
- **正向映射单独成表**：新增 `channel_to_frequency(ch, band)`，反查频率时不再靠猜频段——2.4G 的 ch14=2484、5G 的 182–196 走 `4000 + 5×ch`、6G 从 5955 起每信道 5MHz。旧实现里 5G 4910–4995 会算出负数信道、6G ch2 落不到任何频点，这次一并修掉。
- **可导出图片**：工具条「导出 PNG」把当前图按屏幕像素 1:1 抓下来，默认文件名按频段命名（如 `wlan_spectrum_24g.png`）；不引入 QtCharts，QPainter 自绘，包体零增长。
- **可收起**：勾选框关闭后图区高度归零，不占版面；整页套上滚动区，窗口再矮也不会把按钮挤出可视范围。
- 新增 `app/wlan_spectrum.py`（纯数据：映射 / 带宽 / 负载 / 评分 / 绘图区间）与 `app/spectrum_view.py`（自绘控件），互不依赖界面，便于单测。

### 验证
- 新增 `test_spectrum.py` 30 例：三个频段的信道↔频率往返、非法信道回退、HT/VHT 带宽解析、重叠折算与评分上下界、建议信道选择、绘图区间裁剪、模型空数据不抛。
- 实机（AX200，定位已开）：一次扫描 17–31 个 AP，2.4G 侧显示「干扰 100/100（很差）· 同信道 4 · 邻道 2 · 建议信道 1」，5G 侧建议 165；导出的 PNG 与界面所见一致。
- 回归 242 例全过；`pylint` 10.00/10（除 PySide6 导入的既有基线）；`pycodestyle --max-line-length=100` 0 条。

[v10.17.0]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.17.0

## [v10.16.2] - 2026-12-05

### 变更（无线扫描结果合并成一张表）
- **两张表并成一张**：原先「周边网络」与「接入点(BSS)」分在两个子页签里，一个只有 SSID 级信息、一个只有 BSSID 级信息，看同一台路由要来回切。现在合成「扫描结果」一张表，一行一个接入点：SSID / BSSID / 信号(dBm) / 质量(%) / 信道 / 物理层 / 加密 / 已保存 / 可连接。加密、是否已保存、是否可连接按 SSID 从可用网络列表关联过来，BSSID 与真实 RSSI 取自 BSS 列表。新增 `app/wlan_scan.py`（`merge_scan()`，纯数据函数，便于单测）。
- **不丢信息**：系统缓存里有、本轮没扫到的 SSID 补一行（BSSID 留空、信号由质量换算）；隐藏网络在可用网络列表里的 SSID 是「（隐藏）」、在 BSS 里是空串，合并时做兼容，否则加密方式与「已保存」标记会丢。
- **默认按信号排序**：数值列（信号 / 质量 / 信道）按 int 存，点表头排序不会出现 "100%" 排在 "9%" 前面的错乱；每次检测后默认按信号降序，最强的在最上面。同 SSID 的多个 AP 相邻。
- **离开内层页签少一个**：「检测结果」只剩「扫描结果 / 已保存配置」两页；导出随页签切换，文件名前缀改为 `wlan_scan`。
- **英文界面收口**：`（隐藏）`、`是 / 否`、安全类型（`WPA2-个人/CCMP` → `WPA2-Personal/CCMP`）、物理层（`红外` → `Infrared`）都进字典；安全类型是「认证/加密」组合串，按 `/` 拆开逐段翻译。

### 验证
- `test_wlan` 新增 `TestMergeScan` 5 例：按 SSID 关联（同 SSID 多 AP 各一行）、只有可用网络时补行、隐藏 AP 拿到元数据且不重复补行、多个隐藏 AP 不被压成一条、组间按最强信号排序；`test_wlan` 合计 44 例。
- 实机（AX200，定位已开）：一次扫描 19–26 行落表，首行 -15~-32 dBm 的隐藏热点、其后按信号递减；中文/英文两套界面表头与单元格均无残留中文（除安全类型已译完）；导出按钮启用。
- 回归 79 例全过；`pylint app/wlan_tool.py app/wlan_scan.py` **10.00/10**；`pycodestyle --max-line-length=100` 0 条。

[v10.16.2]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.16.2

## [v10.16.1] - 2026-12-05

### 修复（严重 · 无线诊断页卡在「正在初始化」）
- **症状**：切到「📶 无线诊断」后横幅恒为「正在初始化无线诊断…」，网卡下拉为空、「立即检测」一直灰着，只能重启程序。源码运行时 stderr 只有一行 `IndexError: invalid index`，打包版没有控制台，于是表现为彻底卡死。
- **根因**：`WLAN_INTERFACE_INFO_LIST` / `WLAN_AVAILABLE_NETWORK_LIST` / `WLAN_BSS_LIST` / `WLAN_PROFILE_INFO_LIST` 的 `items` 在结构体里只能声明 `* 1`（真实长度随返回结果变化），代码却按 `range(count)` 逐项索引。扫到第 2 个网络或第 2 个接入点时 `items[1]` 抛 `IndexError`——这是 ctypes 的长度检查，不是越界读。该异常既不是 `WlanError` 也不在 `except (OSError, ValueError)` 里，直接逃出 `WlanWorker.run()`；线程结束却从未 `emit`，界面便永远停在初始化态。
- **触发条件**：周边网络或 BSS 少于 2 条时不会发生，所以首次审查与无定位权限的机器上都测不出来；一旦定位授权、扫描真的返回多条就必崩。
- **修法**：新增 `wlan_tool.list_items()`，按 `count` 与地址把柔性数组重新映射成真实数组（`(cls * count).from_address(addressof(items))`），四处列表遍历统一改用它。
- **兜底**：`WlanWorker.run()` 与 `_guard()` 的异常范围补上 `IndexError / AttributeError / TypeError / KeyError`，单项解析失败只作废该项；`WlanWorker.finished` 接 `_on_wlan_finished()`，线程没送结果时把横幅切成「无线检测未返回结果，请点立即检测重试」并恢复按钮，不再无限等待。

### 验证
- 新增 `TestListItems` 3 例：声明 `* 1` 时第 2 项必然 `IndexError`、按地址展开后 3 项依次可读、`count <= 0` 返回空。
- 实机（AX200，定位已开）：一次扫描读到 17 个周边网络 / 18 条 BSS，界面上表 19 / 21 行，横幅「检测完成，用时 3.5 秒」，导出按钮启用。
- 回归 74 例全过；`pylint app/wlan_tool.py` **10.00/10**；`pycodestyle --max-line-length=100` 0 条。

[v10.16.1]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.16.1

## [v10.16.0] - 2026-12-05

### 新增（无线诊断）
- **「📶 无线诊断」页**：`app/wlan_tool.py` 以 ctypes 绑定 `wlanapi.dll`，零新增第三方依赖、零外部进程，只读采集网卡能力（PHY → 5G / Wi-Fi 6 / 6E）、硬软无线电开关、当前连接（SSID / BSSID / PHY / 信号 / 收发速率）、周边网络（质量→dBm、信道、认证/加密、是否已保存、可连接）、BSS 明细（同一 SSID 的多 AP、RSSI、信道）与已保存配置的安全审计（WEP / TKIP / 开放网络 / 自动连接 / MAC 随机化）。
- **线程与懒加载**：`WlanWorker` 在线程内开关句柄（不跨线程持有），`WlanScan` 只负责触发，按 200 ms 分段等待约 3.2 秒刷新，点关窗可立即取消；首次切到该页签才执行，不进启动路径。
- **权限降级**：Windows 11 24H2+ 未授予「精确位置」时，`WlanScan` / 可用网络 / BSS / 当前连接统一 `ERROR_ACCESS_DENIED(5)`。异常分项规定为 `WlanPermissionError`，界面顶部横幅逐项列出被拦内容并给「打开位置设置」按钮，其余项目照常出结果；取消勾选「同时扫描周边网络」即退化为免权限体检。
- **双语**：面板静态文案（页签、分组、按钮、表头、提示）26 条进入 `_EN` 字典，动态结论按原文生成。

### 审查与修复（发布前代码 + 安全审查）
- **严重 · 结构体错位**：`WLAN_AVAILABLE_NETWORK` 漏写首个字段 `strProfileName[256]`，ctypes 算得 116 字节而实际 628 字节，周边网络表会把别的内存当 SSID / 信号 / 加密来读。补齐字段，并用 `sizeof` 与字段偏移断言（ssid@512、flags@620）锁死约定。
- **中 · 信道换算**：5G 低端 4910–4995 MHz 按 `(f-5000)/5` 会算出负数信道（182–196 应为 `(f-4000)/5`）；6G 信道 2（5935 MHz）此前落空返回 0。改为频段表 + 两个特例，补边界用例。
- **中 · XML 防护**：配置 XML 虽由系统生成，仍按不可信输入处理——64 KB 上限，含 `<!DOCTYPE` / `<!ENTITY` 直接拒解析，避免实体膨胀。
- **低 · 交互**：导出按钮在「只有周边网络、没有 BSS」时不可点（启用条件漏了 `networks`）；横幅会拼异常文本，改为 `Qt.PlainText` 渲染，避免 `<` 被当富文本标签。
- **低 · 规范**：`_wlan_show_banner` 的 `.format` 改 f-string（C0209）；`WlanWorker.run` 补 docstring（C0116）。
- **安全结论**：无 `WlanSet*` / `WlanConnect` / `WlanDeleteProfile` 调用，不写注册表、不建子进程、无 socket / HTTP 外联；`WlanFreeMemory` 全部在 `finally`，句柄走上下文管理器；SSID 属外部可控数据，表格用纯文本项、富文本统计行经 `html.escape`、CSV 导出经 `report.clean_cell` 前缀单引号防公式注入；不读取也不显示配置里的密钥材料。

### 验证
- 单元测试 **57 例**通过：`test_wlan` 36（含 4 例结构体对齐、2 例 XML 防护、信道边界）、`test_i18n` 21。
- 回归：`test_weakpass` + `test_task_window` 合计 50 例全过；`pylint app/wlan_tool.py` **10.00/10**；`pycodestyle --max-line-length=100`（`wlan_tool` / `test_wlan` / 新增区段）0 条。
- 实机离屏：本机 AX200（无定位权限）→ 横幅列出「当前连接、扫描周边网络」被拦、能力与无线电正常、位置按钮可见；关扫描 → 仅「当前连接」被拦；切英文 → 页签/按钮/表头全英文、无中文残留；无网卡分支红字提示。

[v10.16.0]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.16.0

## [v10.15.3] - 2026-12-04

### 变更（CodeCheck 清零）
按 Gitee CodeCheck 报告（2026-12-03 23:38，49 条）逐条处理，复扫为 **0 条**。关键结论：CodeCheck **不解析** `# pylint: disable=` 注释——多个 Python 文件顶部早已按规则做了文件级抑制，报告仍原样报出；面板也只有「参数设置 / 重新检查」，没有单条忽略入口。因此全部靠改代码消除。

- **命名规范化**：`app/i18n.py` 的 `T` / `F` / `PT` / `SEP` 改为 `tr` / `trf` / `trs` / `sep`，同步 124 处 `i18n.T(` 等调用点与 3 处 `from app.i18n import T as _t`；安装器 `win_lang.T` 改为 `tr`（`from win_lang import T as L` 同步）。`_MIB_IPNETROW` / `_IP_OPTION_INFORMATION` / `_ICMP_ECHO_REPLY` 改为 `MibIpNetRow` / `IpOptionInformation` / `IcmpEchoReply`。
- **`snmp_tool.walk()` 由 12 参收敛为 9 参**：`with_system` / `progress` / `cancel` / `v3` 收进新增的 `WalkOptions` dataclass，唯一调用方 `main_qt.SnmpWorker` 同步改造。对外行为不变。
- **缺陷修复**：`app/device_id.py` 的 `except (socket.timeout, OSError)` 合并为 `except OSError`（前者是后者的子类，属父子异常同捕，严重级）；`nbtstat` 改走 `%SystemRoot%\System32\nbtstat.exe` 绝对路径；`mdns_map[ip]` 改为 `mdns_map.get(ip, "")`。
- **条件拆分**：`main_qt` / `syslog_storage` / `weakpass` 的 4–5 元布尔 `if` 提取为中间变量；`uninstall` / `main_qt` / `device_id` 的跨行推导与条件改为单行。
- **Qt 事件方法**：`dragEnterEvent` / `dragMoveEvent` / `dropEvent` / `closeEvent` / `showEvent` / `eventFilter` 改为 snake_case 定义 + 驼峰别名挂载。PySide6 按类属性注册虚函数覆写，已用 `QApplication.sendEvent` + `setAcceptDrops(True)` 实测两条路径分发一致。
- **安装器**：`win32ui` 的 `set_progress` / `pump` / `run` 不读实例，改为 `@staticmethod`（调用方仍走实例，Python 允许）；`BROWSEINFOW` / `WNDCLASSEXW` / `NONCLIENTMETRICSW` 字段改 snake_case，`BIF_*` 局部常量改小写。
- **前端**：协议字段 `resolve_host` 改为 `resolveHost`，`app/api.py` 同时接受两种键名。

### 验证
- Gitee CodeCheck：**49 → 0**（2026-12-04 00:18 扫描，有效代码行 20,784，圈复杂度 4.02、重复率 0.64% 未变）。
- 单元测试 120 例通过：`i18n` 21 / `weakpass` 42 / `syslog` 42 / `security_regression` 14 / `task_window` 4 + `theme` 34 等。
- `main_qt` 导入后确认 `_DictListWidget` / `SyslogHistoryDialog` / `TitleBarTint` 的驼峰别名均已挂载；`win32ui` 三个方法签名已无 `self`。

[v10.15.3]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.15.3

## [v10.15.2] - 2026-12-03

### 变更（代码质量）
- 按 Gitee CodeCheck 复扫结果清理告警，共 **32 个文件、+198 / −128**。上一轮仅对齐 pylint 子集，复扫证实 CodeCheck 还执行 pycodestyle 与一批自定义规则，本轮按三类逐条处理：
  - **pylint**：清理未使用变量与导入（`main.py` 的 `window`、`app/snmp_tool.py` 的 TLV 游标 `tag`/`ue`/`se`/`cs`、`test_weakpass.py` 的 `body`、`app/weakpass.py` 的 `body`、`tools/sync_remotes.py` 的返回码）；删除 `app/i18n.py` 重复的「反向解析（PTR）得到的主机名」词条；`too-many-branches` / `broad-exception-caught` 按文件精确抑制；`app/traceroute.py` 的 `Popen` 补 `consider-using-with` 抑制。
  - **pycodestyle**：`app/i18n.py` 13 行超长译文改为相邻字符串字面量均衡折行（拆前/拆后经 AST 逐键比对 747 条翻译表，零缺失零差异才落盘）；`app/theme.py` 117 行 QSS 按 `;` 折行（续行缩进 4 空格、`}` 跟随上一条声明，忽略空白后内容完全一致）；补齐 `E302`/`E305`/`E303` 空行与 `E127`/`E128` 续行缩进（`app/device_id.py`、`app/protocol_detect.py`、`app/syslog_engine.py`、`app/wmi_tool.py`、`app/weakpass.py`、`main_qt.py`、`installer/uninstall.py`、`installer/setup.py`、`tools/archive_version.py`）。
  - **自定义规则**：`installer/win32ui.py` 的 `pump()` 由 `raise SystemExit(0)` 改为返回布尔（`WM_QUIT` → `False`），调用方据此退出；`app/weakpass.py` 的 `net use` 改用 `%SystemRoot%\System32\net.exe` 全路径；`test_e2e.py` 的 URL 拼接改为 f-string；`app/syslog_storage.py` 五处「单条件多子句」的多行 `any(... in low for k in (...))` 提取为模块级 `_has_any()` 常量；`app/weakpass.py` 的 `(socket.timeout, TimeoutError)` 收敛为 `TimeoutError`（`socket.timeout` 是 `TimeoutError` 的别名）。
- **前端**（`static/index.html`）：删除死变量 `isPing` 与 `forEach` 未用下标；3 处嵌套三元运算符改为运算符前置换行；`"'"` 改 `'\''`；`onProgress` 中无效的 `if` 分支并入主流程。

### 验证
- **静态检查 0 条**：pylint（CodeCheck 规则子集）、flake8（E1xx/E2xx/E3xx/E501）、ESLint（`brace-style`/`space-infix-ops`/`one-var`/`quotes`/`prefer-template`/`no-nested-ternary`/`no-unused-vars` 等 18 条）、`node --check` 全部通过。
- **回归 235 例全过**：`security_regression` 14 / `weakpass` 42 / `i18n` 21 / `syslog` 42 / `wmi` 48 / `theme` 34 / `theme_gui` 18 / `installer_retry` 3 / `v104` 9 / `task_window` 4；`test_e2e` 的 REST + WebSocket 端到端全通过。
- 打包产物实机启动确认标题为 `NetDiag v10.15.2`，Ping 表 10 列与内网探测开关在位。

### 已知未改项
- `app/syslog_engine.py` / `test_syslog.py` 的 `with socket...` 被规则误判「socket 未关闭」2 处（实际已由上下文管理器关闭）。
- `app/snmp_tool.py` 的 `walk()` 为 12 参数（阈值 10），重构需同步改动调用方，收益低于风险，暂留。

[v10.15.2]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.15.2

## [v10.15.1] - 2026-12-03

### 安全
- **本地服务补 Host / Origin 校验**（`app/api.py`）：服务虽只监听 `127.0.0.1`，但浏览器中的任意网页都能直接连 `ws://127.0.0.1:<port>/ws`（WebSocket 不受同源策略约束），借用户本机发起内网端口扫描 / 弱口令探测；DNS rebinding 也能让外部域名解析到回环地址从而绕过 Host 判断。现在 HTTP 中间件要求 Host（以及存在时的 Origin）必须是本机主机名，否则返回 403；WebSocket 在 `accept()` 之前做同样校验，非本机来源以 1008 关闭。CLI / 测试客户端不带 Origin，行为不变。

### 测试
- 新增 `TestLocalAccessGuard`（3 例）：Host/Origin 解析（含带端口、IPv6 方括号、userinfo）、本机来源放行、外部域与伪装域（`127.0.0.1.evil.com`）拒绝。安全回归从 11 例增至 14 例。

### 修复
- **安装器三个方法被错误加上 `@staticmethod`**（`installer/win32ui.py` 的 `set_progress` / `pump` / `run`）：装饰器加上去了但签名仍保留 `self`，导致 `f.run()` 抛 `TypeError`（安装窗口直接退出）、`f.set_progress(hwnd, …)` 参数整体错位、`f.pump(0)` 消息泵空转（安装过程界面卡死）。已移除装饰器，保留实例方法语义。
- `app/theme.py` 顶层函数前空行不足；`tools/make_icon.py` 单字母变量 `W`/`H` 改名；`app/snmp_tool.py` 循环变量 `o` 改名 `oid`。

### 变更（代码质量基建）
- **移除全部 25 个文件的 `# pylint: disable=all`**，改为按 Gitee CodeCheck 实际规则集逐文件精确抑制（每个文件 1–8 条规则，如 `invalid-name`、`too-many-branches`、`protected-access`）。`tools/make_icon.py` 已无范围内问题，恢复完整检查。
- 范围外规则（`missing-function-docstring`、`wrong-import-position` 等 CodeCheck 并不检查的项）不予抑制，保留静态检查对真实缺陷的检出能力。
- 20 处 `try/except X: pass` 改写为 `with contextlib.suppress(X):`，另 3 处带兜底分支的合并为单 `except` + 条件判断，消除 `pass` 分支。
- 验证：pylint 在 CodeCheck 规则集内告警 **0 条**；`py_compile` 全量通过。

### 验证与发布
- 10 个测试脚本共 **235 例全通过**：`security_regression` 14 / `weakpass` 42 / `i18n` 21 / `syslog` 42 / `wmi` 48 / `theme` 34 / `theme_gui` 18 / `installer_retry` 3 / `v104` 9 / `task_window` 4；`test_e2e` 的 REST + WebSocket 端到端全通过。
- 真实功能冒烟 **25 项通过**：ping（本机 / 域名 / 公网 / 不可达超时）、主机名三通道（PTR 9 ms 命中 `one.one.one.one`、mDNS 组播 2.5 s、回环回填本机名）、TCP/UDP 端口扫描与中途取消、路由追踪、DNS、SNMP 编码与 AES 往返、弱口令字典与端口映射、CSV/JSON 导出与公式注入防护、syslog 5424/3164 解析。
- GUI 渲染校验：标题 `NetDiag v10.15.1`、Ping 表 10 列含「主机名」、「内网探测主机名」开关在位。
- 两端（Gitee / GitHub）同步发布 v10.15.1 源码、安装包与便携版。

[v10.15.1]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.15.1

## [v10.15.0] - 2026-12-03

### 新增
- **Ping 结果新增「主机名」列**，三条通道逐级补齐，未命中如实留空：
  - **DNS PTR 反查**（默认随「识别厂商 / 系统」一起执行）：先查本机 hosts 文件，再走系统解析器，最后 dnspython 兜底；只查本机 DNS，不向目标发包。
  - **mDNS 服务浏览**（需勾选「内网探测主机名」）：向 `224.0.0.251` 组播一次，按「服务类型 → 实例 → A 记录」建立整段 IP → 主机名映射，NAS / 打印机 / 苹果设备命中率高；结果缓存 60 秒。
  - **NetBIOS 组名**（同上开关）：对同网段在线主机查 `<00>` 组名，作为最后兜底。
- 优先级 PTR → mDNS → NetBIOS；宿主名悬停提示标注来源（PTR / mDNS / 内网探测）。
- Qt 与 Web 两端表头、过滤框（支持按主机名过滤）、列宽自适应同步更新。

### 修复
- **PTR 反查 5 秒阻塞**：Windows 系统解析器对无 PTR 记录的地址会重试到约 5 秒，批量扫描时识别阶段可能被拖到分钟级。改为硬超时（默认 1.2s，守护线程 + join）并优先命中 hosts 文件，反查并发提升到 32。
- **mDNS 应答解析**：应答携带 cache-flush 位（class=0x8001），dnspython 会当作未知类型解析成裸字节；改为按 IN 类重新解析。SRV 内嵌域名使用报文压缩指针、脱离原报文不可解析，改用应答中的 A 记录直接配对。

### 性能
- mDNS 浏览与 PTR 反查并行执行，识别阶段总耗时由约 3.5s 降至 2.3s（5 目标实测）。

### 验证与发布
- 回归：`security_regression` 11/11、`weakpass` 42/42 通过；py_compile 与前端 JS 语法校验通过。
- 真实环境验证：`dns.google` / `one.one.one.one`（PTR）、`DS920.local`（mDNS）、本机名均正确回填，无记录主机留空。
- Gitee 与 GitHub 同步发布 v10.15.0 源码与安装包。

[v10.15.0]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.15.0

## [v10.14.1] - 2026-12-03

### 修复
- **路由追踪状态判定**：删除未使用的 `timed_out` 死代码；保留「有响应即 ok，丢包由 loss 表达」的正确语义，避免把含 timeout 字样的有响应跳误判为超时。
- **Telnet 弱口令重置原因回显**：连接被重置时，将具体原因写入结果详情——全组重置显示 `已试 N 组（连接被重置：<原因>）`，部分重置追加 `（X 组被拒，Y 组连接重置：<原因>）`，便于定位防火墙 / fail2ban。

### 验证与发布
- 10 项回归测试全通过（weakpass / task_window / i18n / v104 / security_regression / installer_retry / syslog / wmi / theme / theme_gui）。
- Gitee 与 GitHub 同步发布 v10.14.1 源码与安装包。

[v10.14.1]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.14.1

## [v10.14.0] - 2026-11-30

### 稳定性与性能
- **端口扫描内存缺陷**：原实现为 254×65535 全量创建 Future，实测约 25 GB 内存占用并导致界面卡死。改为惰性任务 + 滑动窗口（在飞任务上限 = 并发数×4），取消操作逐任务响应；超过 10 万项时增加确认提示。
- **任务互斥提示**：5 处共用 worker 在互斥时静默返回，改为明确提示，避免被误认为程序无响应。
- **进度信号风暴**：关闭端口不再发送进度信号，消除约 25 万次信号导致的界面卡顿。

### 代码质量
- **Gitee CodeCheck 全量清零**：问题数从 426 降至 0（致命/严重/一般/提示均为 0）。剩余 2 条经评估后仍做了真实修复——`main.py` 日志句柄改用 `logging.FileHandler` 管理生命周期，`static/index.html` 取值改为对象解构。
- md5/sha1 增加 `usedforsecurity=False` 以兼容 FIPS 环境；时间戳改为显式时区；WMI 异常补充 `from exc`；清理 i18n 重复键与长行、命名等规范问题。

### 安装与卸载
- 默认安装目录改为 `C:\Program Files\NetDiag`，按需 UAC 提权，HKLM 优先、失败回落 HKCU。
- 修复安装界面底部文字乱码（UTF-16 宽字符传参）。
- 卸载器移除 `cmd ping 127.0.0.1` 延迟，改用 %TEMP% 交接删除；移除静默卸载。

### 功能
- 弱口令支持外挂字典与内置字典联合引用，端口扫描默认不勾选弱口令；内置字典扩充。
- 应用图标重新设计，覆盖 16～256 共 9 档尺寸，修复 Windows 大图标缓存不更新的问题。
- Ping 结果新增厂商/系统识别，内置 IEEE 全量厂商库（59,368 条）。

### 验证与发布
- 11 项回归测试全通过（含 REST/WebSocket 端到端测试）。
- Gitee 与 GitHub 两端 main 同步至 `7e20505`。
- 两端 v10.14.0 Release 已上传新安装包（67.4 MB）与便携版（53.3 MB）。

[v10.14.0]: https://github.com/deepsea2510/NetDiag/releases/tag/v10.14.0
