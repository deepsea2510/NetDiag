# 更新日志

本文件记录 NetDiag 各版本的重要变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本按时间倒序排列。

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
