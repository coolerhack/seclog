---
id: 1486
title: Splunk SPL 安全分析常用语句速查：从原始日志到可上线的告警
date: 2026-12-19
tags: [检测运营, SPL, Splunk, 2026]
status: published
author: K4
cover: null
---

很多 SOC 的分析工作最终都会落到一行 SPL 上：从海量日志里找出「少数异常」。但 SPL 的灵活性也带来常见问题——搜索跑得慢、字段没对齐、告警误报成灾、同一条规则在不同环境结果完全不同。本文按「检索 → 提取 → 聚合 → 关联 → 富化 → 告警 → 提速」的顺序，给出一组可直接照抄修改的 SPL 例句，以及把查询变成可上线告警的配置示例。所有示例都应在**你自己的 Splunk 环境与授权数据**上运行。相关验证仅用于**授权环境下的防御验证**。

## 0x00 原理/背景

SPL 本质上是一条数据流水线：`search`（筛选）→ `eval/rex`（加工字段）→ `stats/timechart`（聚合）→ `where/sort`（筛选排序）→ `table`（展示）。理解三件事就能避开大部分坑：

1. **管道顺序决定结果**。`rename` 之后原字段名就不存在了；`stats` 之后原始事件字段只剩下 `by` 里的字段与聚合结果。
2. **搜索时字段抽取 vs 索引时字段抽取**。`rex` 在搜索时抽取灵活但慢；`props.conf` 的 `EXTRACT` 在索引时抽取快但要重启/重建索引。
3. **`_time` 与 `_indextime` 不同**。前者是事件发生时间，后者是进入 Splunk 的时间。日志延迟、时区错配时，两者差异会直接导致告警漏掉。

建议先统一 CIM（Common Information Model）：把 `src_ip`、`user`、`dest_port` 等字段映射成标准名，规则就能跨数据源复用。

## 0x01 环境或前置条件

- Splunk Enterprise 或 Splunk Cloud，且有可查询的测试索引（示例用 `index=linux`、`index=security`）。
- 至少一类真实日志源：Linux `/var/log/secure`、Windows Security 事件、防火墙或代理日志。
- 已安装 Splunk Add-on for Unix and Linux / Windows（或等价的字段映射），确认 `sourcetype` 名称。
- 在 Settings → Access controls 中确认账号对目标索引有读权限；告警需要 `schedule` 权限。
- 时区一致：检查 `props.conf` 中 sourcetype 的 `TZ` 设置，以及 Web 界面的用户时区。

先做一次连通性验证：

```text
| tstats count WHERE index=linux earliest=-24h latest=now by sourcetype
| sort - count
```

## 0x02 分步实操

### 步骤 1：基础检索与统计（SSH 爆破溯源）

```text
index=linux sourcetype=linux:secure earliest=-24h "Failed password"
| rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count AS failures dc(user) AS users values(user) AS user_list by src_ip
| where failures >= 10
| sort - failures
| table src_ip failures users user_list
```

要点：`dc(user)` 统计不同用户名数量，`values(user)` 保留样本值。`where` 放在 `stats` 之后，才能基于聚合结果过滤。

### 步骤 2：成功登录的上下文（爆破是否奏效）

```text
index=linux sourcetype=linux:secure earliest=-24h ("Accepted password" OR "Accepted publickey")
| rex field=_raw "for (?<user>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| eval status="success"
| table _time host user src_ip status
```

把步骤 1 的失败 IP 与步骤 2 的成功 IP 交叉比对，是判断「爆破是否成功」的最快方法。

### 步骤 3：时间分桶与突发检测

```text
index=security sourcetype=firewall earliest=-7d action=blocked
| bin _time span=5m
| stats count AS events dc(src_ip) AS sources by _time
| eventstats avg(events) AS baseline stdev(events) AS sigma
| eval z=(events-baseline)/sigma
| where z > 3 AND events > 20
| table _time events sources baseline z
```

`eventstats` 把基线作为新字段附加到每一行，不改变行数；`stats` 则会压缩行。需要「逐行与总体均值比较」时用 `eventstats`。

### 步骤 4：会话关联（同一来源短时间内的多种事件）

```text
index=security earliest=-1h (sourcetype=ids OR sourcetype=waf)
| transaction src_ip maxspan=10m
| where eventcount >= 3
| table _time src_ip eventcount host signature
```

`transaction` 开销较大，生产上更推荐用 `stats` + `range(_time)` 实现等价逻辑：

```text
index=security earliest=-1h (sourcetype=ids OR sourcetype=waf)
| stats count AS events min(_time) AS first max(_time) AS last dc(signature) AS sigs by src_ip
| eval span_sec=last-first
| where events >= 3 AND span_sec <= 600
| table src_ip events sigs span_sec
```

### 步骤 5：富化（IP 归属与内网/公网判定）

```text
index=security earliest=-24h
| iplocation src_ip
| eval scope=if(cidrmatch("10.0.0.0/8",src_ip) OR cidrmatch("192.168.0.0/16",src_ip),"internal","external")
| where scope="external"
| stats count by Country, City, src_ip
| sort - count
```

`iplocation` 依赖 Splunk 自带的地理库；对内网地址应先用 `cidrmatch` 排除，避免生成无意义的地理位置告警。

### 步骤 6：JSON 字段与非结构化日志

```text
index=cloud sourcetype=aws:cloudtrail eventName=ConsoleLogin
| spath path=userIdentity.arn output=actor
| spath path=responseElements.ConsoleLogin output=login_result
| where login_result="Failure"
| stats count AS failures by actor
| sort - failures
```

### 步骤 7：保存为告警（savedsearches.conf 片段）

在 `$SPLUNK_HOME/etc/apps/<your_app>/local/savedsearches.conf` 中新增（示例）：

```text
[SSH Brute Force - Threshold]
search = index=linux sourcetype=linux:secure earliest=-15m@m "Failed password" \
| rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})" \
| stats count AS failures dc(user) AS users by src_ip \
| where failures >= 10
dispatch.earliest_time = -15m@m
dispatch.latest_time = now
cron_schedule = */15 * * * *
enableSched = 1
counttype = number of events
relation = greater than
quantity = 0
alert.suppress = 1
alert.suppress.period = 30m
alert.suppress.fields = src_ip
action.email = 1
action.email.to = soc-alerts@example.internal
```

要点：`alert.suppress.fields = src_ip` 让同一个来源在 30 分钟内只告警一次，是降噪的关键；阈值 10 需用你自己的历史基线校准。

### 步骤 8：提速——用 tstats 与加速数据模型

```text
| tstats count WHERE index=security earliest=-7d by sourcetype, _time span=1h
```

`tstats` 直接读索引元数据，比全量 `search` 快得多。对 Network Traffic、Authentication 等数据模型开启加速后，可把常用检测迁移到 `| tstats summariesonly=true ... from datamodel=...`，显著提升大时间窗查询性能。

## 0x03 检测或防御

- **CIM 优先**：规则里尽量用 `src_ip`、`dest_ip`、`user`、`action`、`signature`，而不是 `src`、`IP`、`_username`。换个日志源就能复用。
- **告警分级**：同一条规则按置信度分层——单事件 low、关联多源 medium、确认成功登录/横向移动 high。
- **基于风险的告警（RBA）**：把多个 low 级别事件写入风险索引积累风险分，达到阈值再开单，比逐条开单更可持续。
- **节流与抑制**：`alert.suppress` 按关键字段去重；维护白名单 lookup（如扫描器、监控探针），在搜索开头用 `NOT [ | inputlookup scan_sources.csv | fields src_ip ]` 排除。
- **摘要索引与加速**：长周期趋势类查询用 summary indexing 或加速数据模型；避免在高峰时段跑全量 `transaction`。
- **规则版本管理**：把 SPL 纳入 Git 管理，变更走评审；每次调整阈值都记录依据与回测结果。

**回测示例（验证告警是否过度触发）**：

```text
index=linux sourcetype=linux:secure earliest=-30d "Failed password"
| bin _time span=15m
| stats count AS failures dc(user) AS users by _time, src_ip
| where failures >= 10
| stats count AS alert_candidates dc(src_ip) AS distinct_sources by src_ip
| sort - alert_candidates
```

## 0x04 常见坑

- **通配前置**：`*keyword` 无法利用索引分词，非常慢；尽量用字段匹配或变更后置通配。
- **字段名称混淆**：`rename` 会覆盖原字段名；需要保留原字段时先 `eval orig=field` 再 rename。
- **时间窗口错配**：`earliest=-24h` 与 `earliest=-1d@d` 完全不同；告警建议用 `@m` 对齐分钟边界，避免重启调度时漏窗口。
- **`_time` 与 `_indextime`**：日志延迟到达时，按 `_time` 的告警可能永远看不到刚进来的数据。对延迟敏感场景加 `WHERE _indextime >= relative_time(now(), "-15m")`。
- **null 值参与统计**：`stats count by user` 会把空 user 聚成一类；先 `where isnotnull(user)` 过滤。
- **`head` 与 `sort` 顺序**：`head` 在 `sort` 之前会取到未排序的前 N 条，结果看似随机。
- **正则性能**：`rex` 用非捕获组与具体字符类，避免 `.*` 跨字段贪婪匹配；高频日志优先做索引时抽取。
- **告警阈值拍脑袋**：先把规则设为 only create alert 或仅记录，回测 30 天后再定阈值，否则容易形成告警疲劳。
- **权限与可见性**：保存的告警运行在所有者权限下；所有者看不到某索引时，告警会静默无结果。

## 0x05 参考

- Splunk SPL 参考手册：<https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual>
- 搜索语法与管道命令：<https://docs.splunk.com/Documentation/Splunk/latest/Search/SearchAbout>
- 创建定时告警：<https://docs.splunk.com/Documentation/Splunk/latest/Alert/Definescheduledalerts>
- 告警抑制与节流：<https://docs.splunk.com/Documentation/Splunk/latest/Alert/Alertactions>
- Common Information Model：<https://docs.splunk.com/Documentation/CIM/latest/User/Overview>
- `tstats` 与加速数据模型：<https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Tstats>

## 0x06 授权声明

本文所有查询、配置与回测方法，仅用于**你自己拥有或已获得明确书面授权的系统与日志数据**上的防御验证、检测开发与运营优化。请勿用本文方法访问未授权的日志系统、导出他人数据或绕过访问控制；文中内容为防守方建设检测能力之用途，不构成攻击指引。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
