"""滑动窗口任务提交的回归测试。

运行：python test_task_window.py
验证大批量扫描 / 批量 ping 时：
  - 同时在飞的任务数受 workers*4 限制（不会一次性构造全部 Future）；
  - 每个任务都恰好回调一次进度，done 从 1 递增到 total；
  - cancel() 能立即中止且不会挂死。
"""
# pylint: disable=broad-exception-caught
from __future__ import annotations

import threading
import logging
logging.basicConfig(level=logging.INFO, format="%(message)s")
LOG = logging.getLogger(__name__)
import time
from unittest import mock

from app import ping_engine, port_scanner


def _tracked(work):
    """包一层并发计数，返回 (函数, 取峰值)。"""
    state = {"active": 0, "peak": 0}
    lock = threading.Lock()

    def wrapped(*args, **kwargs):
        with lock:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
        try:
            time.sleep(0.002)
            return work(*args, **kwargs)
        finally:
            with lock:
                state["active"] -= 1

    return wrapped, lambda: state["peak"]


def test_scan_window_bounded():
    hosts = [f"10.0.0.{i}" for i in range(1, 6)]
    ports = list(range(1, 13))                     # 60 个任务
    workers = 3                                    # 窗口上限 12
    done_seen = []

    fake, peak = _tracked(
        lambda h, p, timeout, detect: port_scanner.PortResult(h, p, "tcp", "open"))
    with mock.patch.object(port_scanner, "scan_tcp_port", side_effect=fake):
        found = port_scanner.scan(hosts, ports, workers=workers,
                                  progress=lambda _r, done, _total: done_seen.append(done))

    assert len(found) == len(hosts) * len(ports)
    assert done_seen == list(range(1, len(hosts) * len(ports) + 1))
    assert 0 < peak() <= workers * 4, f"在飞任务数 {peak()} 超过窗口上限"


def test_scan_cancel():
    hosts = [f"10.0.1.{i}" for i in range(1, 6)]
    ports = list(range(1, 9))
    stop = threading.Event()
    count = [0]

    def progress(_res, _done, _total):
        count[0] += 1
        stop.set()

    with mock.patch.object(port_scanner, "scan_tcp_port",
                           side_effect=lambda h, p, t, d:
                           port_scanner.PortResult(h, p, "tcp", "open")):
        found = port_scanner.scan(hosts, ports, workers=2,
                                  cancel=stop.is_set, progress=progress)

    assert count[0] == 1, f"取消后仍回调了 {count[0]} 次"
    assert len(found) <= 8


def test_ping_window_bounded():
    hosts = [f"192.168.5.{i}" for i in range(1, 61)]   # 60 个目标
    workers = 4                                        # 窗口上限 16
    done_seen = []

    fake, peak = _tracked(
        lambda h, _count, _timeout: ping_engine.PingResult(host=h, ok=True, alive=True))
    with mock.patch.object(ping_engine, "ping_once", side_effect=fake):
        results = ping_engine.ping_batch(
            hosts, workers=workers, engine="system",
            progress=lambda _r, done, _total: done_seen.append(done))

    assert [r.host for r in results] == hosts          # 按输入顺序返回
    assert done_seen == list(range(1, len(hosts) + 1))
    assert 0 < peak() <= workers * 4, f"在飞任务数 {peak()} 超过窗口上限"


def test_empty_input():
    assert port_scanner.scan([], [80]) == []
    assert port_scanner.scan(["127.0.0.1"], []) == []
    assert ping_engine.ping_batch([], engine="system") == []


def main() -> int:
    tests = [test_scan_window_bounded, test_scan_cancel,
             test_ping_window_bounded, test_empty_input]
    failed = 0
    for test in tests:
        try:
            test()
            LOG.info(f"[PASS] {test.__name__}")
        except Exception as exc:                       # noqa: BLE001
            failed += 1
            LOG.info(f"[FAIL] {test.__name__}: {exc}")
    LOG.info(f"通过 {len(tests) - failed}/{len(tests)}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
