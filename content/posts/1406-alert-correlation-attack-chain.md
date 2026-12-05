---
id: 1406
title: 告警降噪二：告警聚合与攻击链合并的可落地实现
date: 2026-12-05
tags: [检测运营, 告警降噪, SOC, 2026]
status: published
author: K4
cover: null
---

上一篇讲了告警指纹化与去重：同一条规则、同一实体、同一时间窗内的重复事件压成一条。但安全运营真正的痛点往往是另一面——一次攻击会触发几十条**不同规则**的告警，分散在不同分析员手里，谁都看不出它们属于同一条攻击链。本文给出一套可照着做的聚合方案：标准化字段 → 实体+时间窗聚合 → ATT&CK 战术排序 → 生成可结案的案件卡片 → 用历史告警回测。示例脚本只用 Python 标准库，在你自己的告警导出数据上即可运行。相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：去重解决"太吵"，聚合解决"太碎"

去重的目标是减少重复；聚合的目标是把**语义相关**的告警放到同一个上下文里。两者混在一起做，最典型的翻车是：把不同资产的同类告警合并，导致真实攻击被淹没；或把一次横向移动拆成五张工单，每张都"信息不足"。

判断聚合是否有效的指标不是"告警数量下降多少"，而是：

- MTTA（平均确认时间）是否下降；
- 同一事件产生的工单数是否下降；
- 高危告警是否因聚合被误降为低危（这个必须为 0）。

## 0x01 原理/背景：三层抽象与合并依据

| 层级 | 含义 | 合并键 |
|------|------|--------|
| Event | 原始日志/检测命中 | 规则 ID + 原始事件 ID |
| Alert | 带上下文的可处置告警 | 指纹 = 规则 + 源 + 目的 + 账号 + 时间窗 |
| Case / Incident | 一条攻击链 | 实体（资产/账号）+ 时间窗 + 战术序列 |

攻击链合并的三个常用依据：

1. **实体相同**：同一源 IP、目标主机、用户账号或进程链；
2. **时间相邻**：默认 15 分钟窗口，横向移动类可放宽到 2 小时；
3. **战术递进**：按 ATT&CK 战术顺序（Initial Access → Credential Access → Execution → Lateral Movement → Collection → Exfiltration）排列，而不是按规则名字。

注意：共享 NAT、跳板机、堡垒机会让"同一源 IP"失去区分力，此时必须叠加账号或目标资产维度。

## 0x02 环境或前置条件

- Python 3.9+（示例只用标准库）与 `jq`；
- SIEM 导出的告警 JSONL，每条至少含：`id`、`ts`（ISO8601）、`rule`、`src_ip`、`dst_host`、`user`、`severity`；
- 一张"规则 → ATT&CK 战术"映射表（可从 Sigma 规则的 `tags.attack.tactic` 导出）；
- 在隔离工作目录操作，导出数据按内部数据分级保管。

```bash
mkdir -p ~/sec-lab/alert-correlation && cd ~/sec-lab/alert-correlation
# 示例数据：用你自己 SIEM 的导出替换 alerts.jsonl
head -3 alerts.jsonl | jq -c '{id,ts,rule,src_ip,dst_host,user,severity}'
```

## 0x03 分步实操

### 步骤 1：标准化字段与指纹

```python
# correlate.py —— 告警聚合与攻击链合并（标准库实现，输入 alerts.jsonl）
import json, hashlib, datetime as dt, collections, sys

TACTIC = {
    "R001": "Initial-Access", "R002": "Credential-Access",
    "R003": "Execution", "R004": "Lateral-Movement",
    "R005": "Collection", "R006": "Exfiltration",
}
ORDER = list(TACTIC.values())
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
WINDOW = dt.timedelta(minutes=15)

def load(path):
    out = []
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        a = json.loads(line)
        a["ts"] = dt.datetime.fromisoformat(a["ts"].replace("Z", "+00:00"))
        a["tactic"] = TACTIC.get(a["rule"], "Unknown")
        a["entity"] = a.get("user") or a.get("dst_host") or a.get("src_ip") or "unknown"
        key = "|".join(str(a.get(k, "")) for k in ("rule", "src_ip", "dst_host", "user"))
        a["fp"] = hashlib.sha256(key.encode()).hexdigest()[:16]
        out.append(a)
    return sorted(out, key=lambda x: x["ts"])

def bucket(alerts):
    groups = {}
    for a in alerts:
        slot = a["ts"].replace(second=0, microsecond=0)
        slot = slot.replace(minute=(slot.minute // 15) * 15)
        k = (a["entity"], slot.isoformat())
        groups.setdefault(k, []).append(a)
    return groups
```

### 步骤 2：在桶内去重并计算最高危等级

```python
def dedupe(group):
    seen, uniq = set(), []
    for a in group:
        if a["fp"] in seen:
            continue
        seen.add(a["fp"])
        uniq.append(a)
    top = max(uniq, key=lambda x: SEV_RANK.get(x["severity"].lower(), 0))
    return {
        "entity": uniq[0]["entity"],
        "start": uniq[0]["ts"].isoformat(),
        "end": uniq[-1]["ts"].isoformat(),
        "count": len(group),
        "rules": sorted({a["rule"] for a in uniq}),
        "tactics": sorted({a["tactic"] for a in uniq}, key=ORDER.index),
        "max_severity": top["severity"],
        "alert_ids": [a["id"] for a in uniq],
    }
```

### 步骤 3：按实体把相邻桶串成攻击链

```python
def chain(cases, gap=WINDOW):
    by_entity = collections.defaultdict(list)
    for c in cases:
        by_entity[c["entity"]].append(c)
    chains = []
    for entity, items in by_entity.items():
        items.sort(key=lambda x: x["start"])
        cur = [items[0]]
        for nxt in items[1:]:
            last = dt.datetime.fromisoformat(cur[-1]["end"])
            if dt.datetime.fromisoformat(nxt["start"]) - last <= gap:
                cur.append(nxt)
            else:
                chains.append(cur); cur = [nxt]
        chains.append(cur)
    return chains

def render(chains, path="cases.md"):
    with open(path, "w", encoding="utf-8") as f:
        f.write("# 聚合后的案件卡片\n\n")
        for i, ch in enumerate(chains, 1):
            rules = sorted({r for c in ch for r in c["rules"]})
            tactics = sorted({t for c in ch for t in c["tactics"]}, key=ORDER.index)
            alerts = [a for c in ch for a in c["alert_ids"]]
            f.write(f"## CASE-{i:04d}  实体={ch[0]['entity']}  告警数={len(alerts)}\n\n")
            f.write(f"- 时间窗：{ch[0]['start']} → {ch[-1]['end']}\n")
            f.write(f"- 战术链：{' → '.join(tactics)}\n")
            f.write(f"- 规则：{', '.join(rules)}\n")
            f.write(f"- 最高等级：{max((c['max_severity'] for c in ch), key=lambda s: SEV_RANK.get(s.lower(),0))}\n")
            f.write(f"- 关联告警 ID：{', '.join(alerts)}\n\n")

if __name__ == "__main__":
    alerts = load(sys.argv[1] if len(sys.argv) > 1 else "alerts.jsonl")
    cases = [dedupe(g) for g in bucket(alerts).values()]
    chains = chain(cases)
    render(chains)
    print(f"alerts={len(alerts)} cases={len(cases)} chains={len(chains)}")
```

```bash
python3 correlate.py alerts.jsonl
sed -n '1,40p' cases.md
```

期望输出中每条 CASE 都带有时间窗、战术链和关联告警 ID；分析员拿到的是一张卡片，而不是十几条孤立告警。

### 步骤 4：把聚合结果写回 SIEM（可选）

```bash
# 生成 JSONL 供回灌/留档（字段按你的 SIEM 调整）
python3 - <<'PY' >> aggregated.jsonl
import correlate, json
alerts = correlate.load('alerts.jsonl')
for c in [correlate.dedupe(g) for g in correlate.bucket(alerts).values()]:
    print(json.dumps(c, ensure_ascii=False))
PY
```

### 步骤 5：用历史告警回测

```bash
# 1) 统计聚合前后告警量（仅看数量，不作为唯一指标）
wc -l alerts.jsonl aggregated.jsonl

# 2) 检查高危是否被"聚合降权"
jq -r 'select(.max_severity=="critical" or .max_severity=="high") | [.entity,.start,.rules|length] | @tsv' aggregated.jsonl | head -30

# 3) 抽查战术链是否递进（出现 Exfiltration 的案件数）
grep -c 'Exfiltration' cases.md
```

回测口径：取最近 30 天已结案事件，确认聚合后每个真实事件仍能被找到、且高危案件没有被合并进低危卡片。发现漏报就把窗口或合并键调紧，而不是盲目加大聚合力度。

## 0x04 检测或防御

1. **高危隔离**：`critical`/在野利用命中的告警不参与自动聚合降权，必须单独成案；聚合只减少重复展示，不改变原始严重度。
2. **白名单与抑制**：把已知扫描器、备份任务、漏洞扫描窗口作为抑制规则，但必须写明责任人、到期时间与复核人，避免"临时白名单"永久生效。
3. **审计链**：每个案件保留原始告警 ID 列表与合并算法版本，任何人都能反查"为什么这几条被合并"。
4. **监控聚合本身**：案件数量突降、单案件告警数突增、某实体长期占满案件，都可能是聚合规则失效或攻击活动的信号。

```bash
# 案件告警数异常膨胀（>100）时提示检查合并键
jq -r 'select(.count > 100) | [.entity,.count,.start] | @tsv' aggregated.jsonl
```

## 0x05 常见坑

1. **合并键过宽**：只用源 IP 会把 NAT 后面所有用户串成一条链；至少叠加账号或目标资产。
2. **时间窗一刀切**：爆破类 15 分钟足够，横向移动和数据外带往往跨小时，需要按战术设不同窗口。
3. **时区混乱**：导出数据混用 UTC 与本地时间会导致排序错乱，标准化时统一带时区。
4. **规则映射缺失**：新规则没进 `TACTIC` 表就被标为 Unknown，战术链断裂；需要把映射维护纳入上线流程。
5. **只看降噪率**：把告警从 1000 压到 50 很容易，但压掉的是不是真事件才是关键；必须有回测与抽样复核。
6. **聚合结果不落库**：只生成一次报告没有审计价值，案件卡片必须可回溯到原始告警。

## 0x06 参考

- MITRE ATT&CK 战术列表：https://attack.mitre.org/tactics/enterprise/
- MITRE ATT&CK Navigator（战术映射可视化）：https://mitre-attack.github.io/attack-navigator/
- Sigma 规则规范（含 attack 标签）：https://sigmahq.io/docs/basics/rules.html
- NIST SP 800-61 Rev.2 事件响应指南：https://csrc.nist.gov/pubs/sp/800/61/r2/final
- jq 手册：https://jqlang.github.io/jq/manual/

## 0x07 授权声明

本文所有脚本、查询与配置，仅用于你自己拥有或已获得明确书面授权的告警数据与 SIEM 环境。请勿将示例方法用于访问或处理他人系统数据；导出日志应按内部数据分级存放，脱敏后再分享。相关技术细节仅用于授权环境下的防御验证，不构成可直接武器化的利用代码或一键 EXP。
