# 更新日志

本文件记录 NetDiag 各版本的重要变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本按时间倒序排列。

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
