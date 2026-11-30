---
id: 1371
title: Sigma 规则编写入门：从一条检测需求到可用规则
date: 2026-12-01
tags: [检测运营, 检测工程, Sigma, 2026]
status: published
author: K4
cover: null
---

SIEM 里最值钱的不是工具有多贵，而是“把一条检测想法变成稳定告警”的能力。Sigma 是跨平台检测规则的通用格式：同一份规则，能转换成 Splunk、Elasticsearch、Sentinel、Suricata 等多种查询。本文走一条完整路径——**提出检测需求 → 确认日志源与字段 → 写 detection → 设 condition 与时间窗 → 本地校验 → 转换落地 → 调优降噪**。所有操作都在自己的授权环境里做。相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：Sigma 解决什么问题

不同 SIEM 的查询语法各不相同，规则难以复用和共享。Sigma 用一套声明式 YAML 描述“我要在什么日志里找什么模式”，再由转换器翻译成各平台查询。好处有三：**可共享**（社区有大量现成规则）、**可移植**（一次编写多处运行）、**可版本化**（规则当代码管，走评审与测试）。

## 0x01 原理/背景：一条 Sigma 规则的骨架

```yaml
title: 规则标题（人读）
id: 稳定 UUID
status: experimental | test | stable
logsource:            # 去哪类日志里找
  product: linux      # 产品
  service: sshd       # 服务（可选）
  category: process_creation  # 类别（可选，与 product/service 二选一或组合）
detection:            # 找什么
  selection:          # 具名选择块
    field: value      # 键值匹配，支持通配符 * 与列表
  filter:             # 可选：排除条件
    field: benign_value
  condition: selection and not filter   # 如何组合选择块
falsepositives:       # 已知误报场景
  - 合法的运维批量操作
level: medium         # 严重度：informational/low/medium/high/critical
tags:                 # ATT&CK 等标注
  - attack.credential-access
```

关键点只有两个：**`logsource` 决定数据从哪来，`detection` 决定匹配什么**。写规则的大部分时间，其实花在搞清楚“我的日志里到底有哪些字段、值长什么样”。

## 0x02 环境或前置条件

**安装工具**（Python 环境）：

```bash
python3 -m venv ~/.venvs/sigma && source ~/.venvs/sigma/bin/activate
pip install sigmatools pyyaml

# 校验单条规则语法
sigma check rule.yml

# 查看支持的转换后端
sigma list targets 2>/dev/null | head -30
```

**准备字段清单**：先用一条真实日志确认字段名，别凭记忆写。

```bash
# 以 sshd 日志为例，先看清原始字段
journalctl -u sshd -o json --no-pager -n 1 | python3 -m json.tool | head -40
```

**合规前提**：规则用于自己的授权 SIEM/日志；测试用数据应脱敏，避免把生产凭据写进规则或示例。

## 0x03 分步实操

### 步骤 1：把检测需求写成一句话

需求越具体，规则越稳。反面例子：“检测可疑行为”。正面例子：**“5 分钟内，同一来源 IP 的 SSH 密码失败达 20 次以上，告警。”** 这句话已经给出了日志源（sshd）、条件（失败事件、按 IP 聚合）、阈值（20）与时间窗（5 分钟）。

### 步骤 2：确认日志源与字段

在 Sigma 里，sshd 通常映射为 `product: linux` / `service: sshd`。字段方面，不同后端映射不同，先选语义清晰的字段名，例如 `message`。

### 步骤 3：写 detection 与 condition

```yaml
title: SSH Password Brute Force
id: 8a5f1c2e-9b3d-4f21-8c77-6a1e2d3f4b56
status: experimental
logsource:
  product: linux
  service: sshd
detection:
  selection:
    message|contains: 'Failed password'
  condition: selection | count() by src_ip > 20
  timeframe: 5m
falsepositives:
  - 内部合规扫描
  - 新上线设备的批量配置
level: medium
tags:
  - attack.credential-access
  - attack.t1110
```

说明：`message|contains` 是最宽松的匹配，`|count() by src_ip > 20` 表示“按 src_ip 聚合计数超过 20”，`timeframe: 5m` 限定窗口。

### 步骤 4：加过滤，压误报

真实环境里，办公出口与监控探针会制造大量失败。用 `filter` 排除：

```yaml
detection:
  selection:
    message|contains: 'Failed password'
  filter:
    src_ip:
      - 10.0.0.5        # 办公出口
      - 192.168.1.100   # 监控探针
  condition: selection and not filter | count() by src_ip > 20
  timeframe: 5m
```

### 步骤 5：本地校验

```bash
# 语法与结构校验
sigma check sshd-bruteforce.yml

# 用测试数据验证是否命中（示意：转换成查询后到 SIEM 里回测）
sigma convert -t splunk sshd-bruteforce.yml | head -20
```

写完先回测最近 7 天日志，看命中量与误报比例。命中为零未必是规则错——也可能是字段映射不对，或日志根本没进 SIEM。

### 步骤 6：转换为目标平台并上线

```bash
# Elasticsearch / Splunk / Sentinel 等后端
sigma convert -t es-qs sshd-bruteforce.yml > rule-es.txt
sigma convert -t splunk sshd-bruteforce.yml > rule-spl.txt

# 在 SIEM 中先以“仅告警、不阻断”模式运行一周
```

上线流程建议：回测 → 灰度（只告警）→ 观察误报并调阈值 → 正式启用 → 定期复核。规则要像代码一样进 Git，改动走评审。

## 0x04 检测或防御

**写好规则只是开始，配套要做的是：**

- **字段映射表**：维护一份“Sigma 字段名 ↔ 自家 SIEM 字段”的映射（如 `src_ip` 对应 `client.ip`），放到转换器配置里统一管理。
- **规则分层**：基础规则（单事件命中）给低等级告警，聚合规则（计数/关联）给高等级，避免一上来就堆复杂关联。
- **误报治理**：每条规则必须写 `falsepositives`；对确认的误报要么加 `filter`，要么下调 level，不要直接删规则。
- **覆盖评估**：用 ATT&CK Navigator 看规则覆盖了哪些战术，优先补盲区（如持久化、横向移动）。

## 0x05 常见坑

1. **字段想当然**：`src_ip` 在你的 SIEM 里可能叫 `SourceIp` 或 `client.ip`。字段不对，规则永不命中。一定先查真实日志字段名。
2. **condition 写得太复杂**：一开始就想做多步关联，结果难调试、难维护。从单条件开始，逐步加。
3. **没有 timeframe**：聚合规则忘了写时间窗，语义会变得不确定，不同后端解释不一致。
4. **通配符滥用**：`|contains` 太宽会误报，太窄会漏报。能用精确值就别用模糊匹配。
5. **不做回测直接上线**：结果要么告警风暴，要么静默失效。回测是必经步骤。
6. **规则不版本化**：改了不改文档、不加注释，几个月后没人记得为什么这么写。用 Git 管理并写清变更理由。

## 0x06 参考

- Sigma 官方规范：https://sigmahq.io/docs/basics/rules.html
- Sigma GitHub（规则库与工具）：https://github.com/SigmaHQ/sigma
- pySigma 转换器：https://github.com/SigmaHQ/pySigma
- MITRE ATT&CK：https://attack.mitre.org/
- SigmaHQ 规则库实践：https://sigmahq.io/docs/basics/general.html

> 授权声明：本文所有技术细节、命令与检测思路仅用于授权环境下的防御验证、资产自查与检测规则编写。请勿对未授权系统使用。
