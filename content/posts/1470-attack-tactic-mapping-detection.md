---
id: 1470
title: ATT&CK 战术映射：把告警翻译成攻击链
date: 2026-12-15
tags: [检测运营, ATT&CK, 威胁狩猎, 2026]
status: published
author: K4
cover: null
---

SOC 里最常见的困境是：告警一条条来了，每条都有名字，却看不出「这是一次入侵」。ATT&CK 战术映射就是把单条告警翻译成「攻击者在第几步、用的什么手法」，再按资产与时间拼回攻击链。本文给出一套只用 Python 标准库即可跑通的最小实现：下载 MITRE 官方 STIX 数据 → 建立规则到技术 ID 的映射 → 按「资产+账号+时间窗」聚合 → 输出战术链覆盖。所有操作仅用于**授权环境下的防御验证**与自有告警数据分析。

## 0x00 引言：从「告警名称」到「攻击进度」

一条「PowerShell 执行异常命令」告警本身信息量有限；把它标成 `T1059 命令和脚本解释器 / Execution`，再和同主机的 `T1087 账户发现`、`T1021 远程服务横向移动` 按时间排起来，就能看到「执行 → 发现 → 横向」的进度判断。这就是映射的价值：**统一语言、暴露缺口、支撑优先级**。

## 0x01 原理/背景

ATT&CK 三层结构必须分清：

- **战术（Tactic）**：攻击者的目标，如 Execution、Credential Access、Lateral Movement；
- **技术（Technique）**：达成战术的手法，编号如 T1059、T1003；
- **子技术（Sub-technique）**：更细的实现，如 T1059.001 PowerShell。

检测工程中的映射对象通常是**检测规则**（Sigma/Suricata/EDR 规则），而不是单次告警。Sigma 规则头部本身就支持 `tags: attack.execution`、`attack.credential-access` 等标签，可直接作为映射输入。映射完成后有两个核心产物：

1. **攻击链视图**：同一资产/账号在一段时间窗内覆盖了哪些战术，顺序是否符合常见入侵路径；
2. **覆盖热力图**：哪些战术有检测、哪些是盲区，用来排检测工程的工单。

企业版 ATT&CK 战术顺序（ENTERPRISE）可作为阅读顺序参考：Reconnaissance → Initial Access → Execution → Persistence → Privilege Escalation → Defense Evasion → Credential Access → Discovery → Lateral Movement → Collection → Exfiltration → Impact。**注意这只是阅读顺序，真实攻击并非线性**。

## 0x02 环境与前置条件

- Python 3.8+（仅用标准库：csv / json / urllib / collections）；
- 能访问 MITRE 官方 STIX 数据源：`mitre-attack/attack-stix-data` 仓库的 `enterprise-attack.json`（离线环境可提前下载到本地）；
- 一份自有告警导出 CSV，至少包含 `time,host,user,rule,alert` 五列；
- 数据仅来自你拥有或已授权的资产。

```bash
mkdir -p ~/attack-lab && cd ~/attack-lab
python3 --version
# 离线环境：预先下载 STIX 数据（约数十 MB，遵守网络策略）
curl -fsSL -o enterprise-attack.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
ls -lh enterprise-attack.json
```

## 0x03 分步实操

### 步骤一：准备告警样本

```csv
time,host,user,rule,alert
2026-12-15T09:12:03,web-01,root,attack.execution,异常 shell 子进程
2026-12-15T09:14:31,web-01,root,attack.discovery,枚举本地账号
2026-12-15T09:20:10,web-01,root,attack.credential-access,读取敏感凭据文件
2026-12-15T09:35:42,db-01,svc, attack.lateral-movement,异常远程登录
```

> 注意第 4 行 `svc` 前的空格会被脚本的 `.strip()` 清理；真实导出数据务必先做字段清洗。示例数据不含任何真实攻击载荷。

### 步骤二：写映射脚本（只读分析）

```python
#!/usr/bin/env python3
# alert2attack.py —— 把自有告警 CSV 映射为 ATT&CK 战术链（只读分析，不含利用内容）
import csv, json, sys
from collections import defaultdict
from urllib.request import urlopen

STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
            "master/enterprise-attack/enterprise-attack.json")
LOCAL_STIX = "enterprise-attack.json"

TACTIC_ORDER = [
    "reconnaissance", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "exfiltration", "impact",
]

# 规则标签 -> 技术 ID。按自有 Sigma 规则逐步扩充，建议从高频规则开始。
RULE_MAP = {
    "attack.execution": "T1059",
    "attack.persistence": "T1547",
    "attack.privilege-escalation": "T1068",
    "attack.defense-evasion": "T1562",
    "attack.credential-access": "T1003",
    "attack.discovery": "T1087",
    "attack.lateral-movement": "T1021",
    "attack.collection": "T1005",
    "attack.exfiltration": "T1041",
    "attack.impact": "T1486",
}

def load_stix():
    try:
        with open(LOCAL_STIX, encoding="utf-8") as f:
            bundle = json.load(f)
    except FileNotFoundError:
        with urlopen(STIX_URL, timeout=20) as resp:
            bundle = json.load(resp)
    tech = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked"):
            continue
        tid = ""
        for ref in obj.get("external_references", []):
            if (ref.get("source_name") == "mitre-attack"
                    and str(ref.get("external_id", "")).startswith("T")):
                tid = ref["external_id"]
                break
        if not tid:
            continue
        phases = [p.get("phase_name", "") for p in obj.get("kill_chain_phases", [])
                  if p.get("kill_chain_name") == "mitre-attack"]
        tech[tid] = (obj.get("name", ""), phases)
    return tech

def main(path):
    tech = load_stix()
    chains = defaultdict(list)
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            tid = RULE_MAP.get((row.get("rule") or "").strip())
            if not tid:
                continue
            host = (row.get("host") or "").strip()
            user = (row.get("user") or "").strip()
            when = (row.get("time") or "").strip()
            name = (row.get("alert") or "").strip()
            chains[(host, user)].append((when, tid, name))
    for key, alerts in sorted(chains.items()):
        alerts.sort(key=lambda x: x[0])
        phases = set()
        print("=" * 64)
        print("资产: %s | 账号: %s | 命中告警: %d" % (key[0], key[1], len(alerts)))
        for when, tid, name in alerts:
            meta = tech.get(tid, ("(名称未找到)", []))
            phases.update(meta[1])
            print("  %s  %-8s %-32s %s" % (when, tid, meta[0][:32], name))
        ordered = [p for p in TACTIC_ORDER if p in phases]
        print("覆盖战术链: " + (" -> ".join(ordered) if ordered else "未识别"))

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("用法: python3 alert2attack.py alerts.csv")
        sys.exit(1)
    main(sys.argv[1])
```

```bash
python3 -m py_compile alert2attack.py && echo "语法校验通过"
python3 alert2attack.py alerts.csv
```

输出会按资产/账号分组，按时间排序，并在末尾给出覆盖的战术顺序。把 `RULE_MAP` 扩充到你的全部 Sigma 规则后，这份输出就是最朴素的「攻击链视图」。

### 步骤三：生成覆盖热力图（给 Navigator 用）

ATT&CK Navigator 支持导入 layer JSON。把已有检测对应的技术标色，缺口一眼可见：

```json
{
  "name": "SecLog 检测覆盖示例",
  "versions": {"attack": "17", "navigator": "5.1.0", "layer": "4.5"},
  "domain": "enterprise-attack",
  "techniques": [
    {"techniqueID": "T1059", "color": "#ff6666", "comment": "已有 Sigma 检测"},
    {"techniqueID": "T1003", "color": "#ff6666", "comment": "已有 EDR 检测"}
  ],
  "gradient": {"colors": ["#ffffff", "#ff6666"], "minValue": 0, "maxValue": 1},
  "legendItems": []
}
```

```bash
# 校验 JSON 合法性
python3 -c "import json;json.load(open('coverage-layer.json'));print('JSON OK')"
```

把该文件导入 <https://mitre-attack.github.io/attack-navigator/> 即可看到覆盖热力图。空白处就是下一步该补的检测需求。

## 0x04 检测或防御：把映射结果用起来

1. **缺口驱动检测建设**：优先补「攻击链早期战术」的检测（Initial Access、Execution）。早期检出可阻断后续链条，比在 Impact 阶段告警有价值得多。
2. **链级告警而非单条告警**：在 SIEM 中按 `host + user + 30 分钟窗口` 聚合，同一链条覆盖 ≥3 个战术才升级为事件，可显著降低噪音。
3. **区分覆盖与有效性**：有规则 ≠ 规则有效。定期用原子测试（如自有靶场中的良性模拟）验证规则是否真的触发，把「已验证」与「已编写」分开统计。
4. **保留版本信息**：ATT&CK 每半年更新，layer JSON 中的 `versions.attack` 要与实际数据版本一致，否则技术 ID 迁移会导致覆盖统计失真。

## 0x05 常见坑

- **一条告警映射多个技术**：为了「看起来覆盖广」而滥标，会让热力图失真。原则是一条规则只映射到其主要检测目标，必要时用子技术细化。
- **把战术顺序当时间线**：攻击者可能先横向再发现，也可能跳过某些战术。链视图用于辅助判断，不能作为自动化定性的唯一依据。
- **忽略子技术与版本迁移**：如 T1059 → T1059.001 的细化，旧规则映射需随 ATT&CK 版本复核。
- **只做映射不做验证**：导出 CSV 的字段缺失（时间格式不统一、主机名别名）会让聚合结果碎片化；先清洗数据再谈分析。
- **把公开靶场数据当真实入侵**：本文示例数据均为手写占位，不含任何真实攻击载荷；分析结论只对自有授权数据成立。

## 0x06 参考

- MITRE ATT&CK Enterprise：<https://attack.mitre.org/>
- ATT&CK STIX 数据（GitHub）：<https://github.com/mitre-attack/attack-stix-data>
- ATT&CK Navigator：<https://mitre-attack.github.io/attack-navigator/>
- SigmaHQ 规则库（含 `attack.*` 标签）：<https://github.com/SigmaHQ/sigma>
- ATT&CK 战术说明：<https://attack.mitre.org/tactics/enterprise/>

## 0x07 授权声明

本文所有脚本、命令与配置示例，仅用于**你自己拥有或已获得明确书面授权的资产与告警数据**上的防御分析与检测工程建设。请勿将文中方法用于对他人系统开展未授权的监控、追踪或攻击链还原；文中内容为防守方提升可见性之用途，不构成攻击指引。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
