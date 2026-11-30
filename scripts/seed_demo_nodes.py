#!/usr/bin/env python3
"""造一份本地演示库：多节点 + 1 小时采样 + 三网延迟，用来预览真实卡片布局。

线上只有 1 台节点时，卡片铭牌、筛选栏、多列栅格都看不出问题。

用法：
    python3 scripts/seed_demo_nodes.py                 # 默认写到 ~/.cache/fwprobe-demo
    python3 scripts/seed_demo_nodes.py --db /tmp/x.db --hours 2
然后：
    FWPORBE... 见打印出来的提示（会直接给一条 serve 命令）
"""
import argparse
import json
import os
import pathlib
import random
import sqlite3
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import probe as P  # noqa: E402

# 别名 / 地区 / 分组 / 自定义铭牌标签 / 系统 / 配额
NODES = [
    ("洛杉矶MegaBox-Pro-BWH", "US", ["BHW"], [{"t": "$45.68/yr", "c": "#f87171"}], "debian", "Debian 12"),
    ("东京JP-WeeK-02", "JP", ["KR"], [{"t": "¥168/年", "c": "#38bdf8"}], "ubuntu", "Ubuntu 22.04"),
    ("香港HK-CN2-GIA", "HK", ["香港", "生产"], [{"t": "$12/m", "c": "#a78bfa"}], "debian", "Debian 13"),
    ("新加坡SG-Oracle-ARM", "SG", ["白嫖"], [{"t": "免费", "c": "#1e3a8a"}], "ubuntu", "Ubuntu 24.04"),
    ("伦敦LDN-Cera", "UK", ["KR", "测试"], [{"t": "£6/m", "c": "#fbbf24"}], "debian", "Debian 13"),
    ("春川KR-Oracle-CC1", "KR", ["KR"], [], "debian", "Debian 13"),
    ("硅谷SJC-BWH", "US", ["BHW"], [{"t": "$30/yr", "c": "#34d399"}], "almalinux", "AlmaLinux 9"),
    ("法兰克福DE-Hetzner", "DE", ["生产"], [{"t": "€4.5/m", "c": "#cbd5e1"}], "debian", "Debian 12"),
]

TARGETS = [("t-ct", "电信", "上海", "sh-ct-v4.ip.zstaticcdn.com"),
           ("t-cu", "联通", "上海", "sh-cu-v4.ip.zstaticcdn.com"),
           ("t-cm", "移动", "上海", "sh-cm-v4.ip.zstaticcdn.com")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=os.path.expanduser("~/.cache/fwprobe-demo/lab.db"))
    ap.add_argument("--hours", type=float, default=1.0)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=17910)
    ap.add_argument("--count", type=int, default=len(NODES))
    a = ap.parse_args()

    db = pathlib.Path(a.db)
    db.parent.mkdir(parents=True, exist_ok=True)
    for f in (db, db.with_suffix(".db-wal"), db.with_suffix(".db-shm")):
        if f.exists():
            f.unlink()

    cfg = db.parent / "config.json"
    cfg.write_text(json.dumps({"bind": a.bind, "port": a.port, "db": str(db),
                               "base_url": f"http://127.0.0.1:{a.port}",
                               "admin_token": "labtoken123"}, indent=2))
    os.environ["FWPROBE_CONFIG"] = str(cfg)

    store = P.Store(str(db))
    now = int(time.time())
    rnd = random.Random(20261130)
    ids = []
    for i, (alias, cc, groups, tags, os_id, os_name) in enumerate(NODES[:a.count]):
        nid = f"demo{i + 1:02d}"
        ids.append(nid)
        store.conn.execute(
            "INSERT OR REPLACE INTO nodes(id,alias,grp,token_hash,groups,tags,country,country_src,"
            "os_id,os_name,kernel,hostname,quota_bytes,quota_mode,quota_start,expires_at,renew_mode,"
            "renew_start,sort_order,created,last_seen,agent_ver,cyc_rx,cyc_tx)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (nid, alias, groups[0] if groups else "", "x" * 32, json.dumps(groups, ensure_ascii=False),
             json.dumps(tags, ensure_ascii=False), cc, "manual", os_id, os_name, "6.1.0-demo",
             alias.split("-")[0], rnd.choice([0, 500 * 1024 ** 3, 1024 ** 4]), "month",
             f"2026-11-{rnd.randint(1, 9):02d}", f"2027-{rnd.randint(1, 12):02d}-15", "month",
             f"2026-12-15", i * 10, now - 86400 * 30,
             now - (0 if i < 6 else rnd.randint(200, 900)),
             "0.5.14", rnd.randint(20, 400) * 1024 ** 3, rnd.randint(5, 90) * 1024 ** 3))
    for tid, op, region, host in TARGETS:
        store.conn.execute("INSERT OR REPLACE INTO targets(id,op,region,name,host,port,proto,family,"
                           "enabled,sort_order) VALUES(?,?,?,?,?,?,?,?,1,?)",
                           (tid, op, region, f"{op}·{region}", host, 80, "tcp", "auto",
                            TARGETS.index((tid, op, region, host)) * 10))

    step = 30
    rows = []
    for nid in ids:
        cores = rnd.choice([1, 2, 2, 4])
        mem_total = rnd.choice([1024, 2048, 4096, 8192]) * 1024 ** 2
        disk_total = rnd.choice([20, 40, 80]) * 1024 ** 3
        mem_pct = rnd.uniform(.18, .72)
        disk_pct = rnd.uniform(.12, .68)
        base_rx, base_tx = rnd.randint(30, 900), rnd.randint(20, 400)
        for k in range(int(a.hours * 3600 // step)):
            ts = now - k * step
            rows.append((nid, ts, round(rnd.uniform(0.4, 38), 2), cores,
                         int(mem_total * mem_pct * rnd.uniform(.98, 1.02)), mem_total,
                         0, 0, int(disk_total * disk_pct), disk_total,
                         round(rnd.uniform(.02, 1.1), 2), 0, 0, "eth0",
                         base_rx * 1024 + rnd.randint(-8000, 20000),
                         base_tx * 1024 + rnd.randint(-8000, 12000),
                         rnd.randint(9, 900) * 1024 ** 3, rnd.randint(4, 300) * 1024 ** 3,
                         rnd.randint(20, 400), rnd.randint(3, 90), rnd.randint(0, 30),
                         rnd.randint(90, 220), 86400 * rnd.randint(3, 400)))
    store.conn.executemany(
        "INSERT OR REPLACE INTO samples(node_id,ts,cpu,cpu_cores,mem_used,mem_total,swap_used,"
        "swap_total,disk_used,disk_total,load1,load5,load15,iface,rx_bps,tx_bps,rx_total,tx_total,"
        "tcp,tcp_estab,udp,procs,uptime) VALUES(" + ",".join("?" * 23) + ")", rows)

    checks = []
    for nid in ids:
        base = {name: rnd.choice([28, 42, 65, 150]) for name in ("电信·上海", "联通·上海", "移动·上海")}
        for k in range(0, int(a.hours * 3600), 60):
            ts = now - k
            for i, (_, op, region, _h) in enumerate(TARGETS):
                name = f"{op}·{region}"
                bad = rnd.random() < 0.06
                lat = None if bad else round(base[name] * rnd.uniform(.85, 1.3), 1)
                checks.append((nid, ts, name, "tcp", "demo", 80, "4", 0 if bad else 1,
                               100.0 if bad else 0.0, lat, lat, lat))
    store.conn.executemany(
        "INSERT OR REPLACE INTO checks(node_id,ts,name,proto,host,port,family,ok,loss,rmin,ravg,rmax)"
        " VALUES(" + ",".join("?" * 12) + ")", checks)
    store.conn.commit()

    print(f"库: {db}  节点 {len(ids)}  采样 {len(rows)}  探测 {len(checks)}")
    print(f"配置: {cfg}（admin_token=labtoken123）")
    print(f"\n起服务：\n  FWPROBE_CONFIG={cfg} python3 probe.py serve")
    print(f"看页面：http://127.0.0.1:{a.port}/   （对外预览把 --bind 换成 0.0.0.0）")


if __name__ == "__main__":
    main()
