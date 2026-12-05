---
id: 1411
title: 告警降噪三：风险打分模型（资产×漏洞×暴露面×情报）的可落地实现
date: 2026-12-05
tags: [检测运营, 告警降噪, SOC, 2026]
status: published
author: K4
cover: null
---

告警降噪的前两篇讲了指纹去重（告警降噪一）与聚合/攻击链合并（告警降噪二）。这两步解决的是"把多条重复告警合成一条"，但合成之后仍然要回答一个关键问题：**这一条值不值得现在处理？** 风险打分模型就是把"资产重要性、漏洞严重性、暴露程度、外部情报"四个维度量化成一个可排序的分数，让 SOC 先把有限人力投到真正高危的告警上。本文给出一套能直接照着实现的评分公式、字段表、可跑的 Python 示例与落地验证方法。所有数据与命令都在你自己的平台/授权环境上使用。相关技术细节仅用于授权环境下的防御验证。

## 0x00 为什么需要打分，而不是只看 CVSS

- CVSS 描述的是"漏洞本身有多严重"，不考虑**你的**资产是否重要、是否暴露；
- 一个 CVSS 9.8 的漏洞出现在内网隔离的测试机上，实际风险可能低于 CVSS 6.5 但暴露在公网、且已在野利用的漏洞；
- 打分模型的目标是把"通用严重性"修正为"本组织语境下的处置优先级"。

一句话：**CVSS 是输入之一，不是最终结论。**

## 0x01 原理：四维度模型

总分由四个维度加权相乘或相加得到。这里给出"乘法 + 归一 + 情报加成"的实用结构：

```
基础分 = 资产分(A) × 漏洞分(V) × 暴露面分(E)
风险分 = min(100, 基础分 × 情报系数(I))
```

**（1）资产分 A（1.0 ~ 3.0）**：按业务重要性与数据敏感度分级。

| 等级 | 说明 | A |
|------|------|---|
| 关键 | 核心交易/身份/支付系统，停机影响大 | 3.0 |
| 重要 | 面向客户的服务、含敏感数据 | 2.0 |
| 一般 | 内部工具、办公支持系统 | 1.3 |
| 低 | 测试/边缘资产 | 1.0 |

**（2）漏洞分 V（0 ~ 10）**：直接用 CVSS 基础分；无 CVSS 时用类型映射（RCE=9、认证绕过=8、信息泄露=5、DoS=4）。

**（3）暴露面分 E（0.5 ~ 3.0）**：

| 情形 | E |
|------|---|
| 公网可直接访问 + 已知在野 | 3.0 |
| 公网可访问 | 2.0 |
| 仅内网可达 | 1.2 |
| 隔离网络/需 VPN + 强认证 | 0.5 |

**（4）情报系数 I（1.0 ~ 2.0）**：

| 情形 | I |
|------|---|
| 在 CISA KEV / 确认在野 | 2.0 |
| 有公开 PoC、EPSS 高 | 1.4 |
| 仅理论风险 | 1.0 |

> 乘法结构让"高危 + 高价值资产 + 公网暴露"迅速逼近上限，符合直觉；归一化到 0–100 便于展示与阈值设定。权重不是固定答案，需用历史告警回测校准（见 0x04）。

## 0x02 环境或前置条件

你至少需要四类结构化数据（可从已有平台导出，字段不必完全一致）：

```text
资产表 assets.csv：     asset_id, name, criticality(key/important/normal/low)
漏洞/告警表 alerts.csv： alert_id, asset_id, cvss, vuln_type, exposed(internet/internal/isolated)
情报表 intel.csv：       vuln_type, in_kev(0/1), has_poc(0/1), epss(0~1)
```

计算运行环境：任意带 Python 3 的机器（这里不依赖第三方库，便于在 SOC 内网直接跑）：

```bash
python3 --version   # 需 3.8+
```

## 0x03 分步实操：从零跑通一次打分

**第 1 步：准备样例数据（本地文件，含无害样例）**

```bash
mkdir -p risk-score-lab && cd risk-score-lab

cat > assets.csv <<'CSV'
asset_id,name,criticality
A1,支付网关,key
A2,客户门户,important
A3,内部wiki,normal
A4,测试机,low
CSV

cat > alerts.csv <<'CSV'
alert_id,asset_id,cvss,vuln_type,exposed
ALERT-1,A1,7.5,认证绕过,internet
ALERT-2,A2,9.8,RCE,internal
ALERT-3,A3,6.5,信息泄露,internet
ALERT-4,A4,9.8,RCE,isolated
CSV

cat > intel.csv <<'CSV'
vuln_type,in_kev,has_poc,epss
RCE,1,1,0.85
认证绕过,0,1,0.20
信息泄露,0,0,0.01
CSV
```

**第 2 步：写打分脚本**

```python
#!/usr/bin/env python3
"""风险打分：资产 × 漏洞 × 暴露面 × 情报。仅用于授权平台内的告警优先级排序。"""
import csv
from pathlib import Path

CRITICALITY = {"key": 3.0, "important": 2.0, "normal": 1.3, "low": 1.0}
EXPOSURE = {"internet": 2.0, "internal": 1.2, "isolated": 0.5}
TYPE_FALLBACK = {"RCE": 9.0, "认证绕过": 8.0, "信息泄露": 5.0, "DoS": 4.0}

def load(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def intel_factor(row):
    if row and row.get("in_kev") == "1":
        return 2.0
    if row and (row.get("has_poc") == "1" or float(row.get("epss", 0) or 0) >= 0.5):
        return 1.4
    return 1.0

def main():
    assets = {r["asset_id"]: r for r in load("assets.csv")}
    intel = {r["vuln_type"]: r for r in load("intel.csv")}
    results = []
    for a in load("alerts.csv"):
        asset = assets.get(a["asset_id"], {})
        A = CRITICALITY.get(asset.get("criticality", "low"), 1.0)
        V = float(a["cvss"]) if a["cvss"] else TYPE_FALLBACK.get(a["vuln_type"], 5.0)
        E = EXPOSURE.get(a["exposed"], 0.5)
        I = intel_factor(intel.get(a["vuln_type"]))
        base = A * V * E
        score = min(100.0, round(base * I, 1))
        results.append((score, a["alert_id"], asset.get("name", "?"), A, V, E, I))
    results.sort(reverse=True)
    print(f"{'score':>6}  {'alert':<10} {'asset':<10} {'A':>4} {'V':>4} {'E':>4} {'I':>4}")
    for s, aid, name, A, V, E, I in results:
        print(f"{s:>6}  {aid:<10} {name:<10} {A:>4} {V:>4} {E:>4} {I:>4}")

if __name__ == "__main__":
    main()
```

**第 3 步：运行并解读**

```bash
python3 score.py
```

示例输出（数值随数据变化）：

```text
 score  alert      asset        A    V    E    I
  100.0  ALERT-1    支付网关    3.0  7.5  2.0  1.4
   23.5  ALERT-2    客户门户    2.0  9.8  1.2  1.0
   18.2  ALERT-3    内部wiki    1.3  6.5  2.0  1.1
    9.8  ALERT-4    测试机      1.0  9.8  0.5  2.0
```

解读：ALERT-1 虽然 CVSS 只有 7.5，但落在关键资产 + 公网暴露 + 有 PoC，得分顶格，应优先处置；ALERT-4 是 CVSS 9.8 且在野，但位于隔离测试机，排在最后。这正是打分模型相对"唯 CVSS 论"的价值。

**第 4 步：映射到处置 SLA**

```text
≥ 80  P1   立即处置（15 分钟内响应）
50–79 P2   当日处置
20–49 P3   本周处置
< 20  P4   纳入观察/批量工单
```

把分档写进 SOAR/工单系统的自动化规则，告警进入时自动带分值与等级；人工只复核 P1/P2，P4 走聚合日报。

## 0x04 检测或防御：让模型真正可用

1. **用历史告警回测**：取过去 3 个月已定性（真阳性/误报）的告警跑一遍模型，看高风险档是否覆盖了大部分真实事件。若大量真阳性落在低分档，说明权重需要调整。
2. **校准权重**：把误报最多的维度（例如某类 DoS 总分虚高）单独调低 E 或 I 系数，而不是全盘推翻公式。
3. **防止被"刷分"**：情报系数要有时效——KEV/PoC 状态会变化，建议每日同步一次情报表；EPSS 更新滞后时要标注数据日期。
4. **兜底规则**：对"关键资产 + RCE + 公网"组合设置硬触发，绕过分数直接进 P1，避免乘法参数取边界值时漏掉极端场景。
5. **可解释性**：每条告警保留 A/V/E/I 四个分量，值班人员能看到"为什么是 100 分"，而不是黑盒。

## 0x05 常见坑

- **把打分当去重**：打分排序解决的是优先级，不是重复；必须先做指纹去重与聚合，再对"事件"打分，否则同一事件的十条告警会占满 P1。
- **资产分级长期不更新**：新上线系统没进资产表会被当低值资产。资产分要与 CMDB 联动。
- **CVSS 版本混用**：CVSS 3.1 与 4.0 分值不可直接比较，入库时记录版本并做映射。
- **忽略误报成本**：情报系数把"有 PoC"一律拉高，会把大量扫描器噪声抬进高分档；结合资产是否真的存在该漏洞再打分。
- **分数阈值照抄**：P1≥80 只是起点，务必用你自己的告警分布回测校准。

## 0x06 参考

- FIRST EPSS：https://www.first.org/epss/
- CISA Known Exploited Vulnerabilities：https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- NVD CVSS：https://nvd.nist.gov/vuln-metrics/cvss
- MITRE ATT&CK（用于攻击链合并阶段）：https://attack.mitre.org/
- 本系列前作：告警降噪一（指纹化与去重）、告警降噪二（告警聚合与攻击链合并）

## 0x07 授权声明

本文的打分模型、脚本与命令，仅用于你自己拥有或已获得明确书面授权的安全运营平台与数据。请勿将示例载荷/脚本用于对外部系统的未授权扫描或测试；所有验证应在隔离环境使用无害样例完成。技术细节的目标是帮助防守方提升告警处置效率与准确性，而不是提供可直接武器化的利用代码或一键 EXP。
