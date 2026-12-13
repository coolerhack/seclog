---
id: 1461
title: 威胁狩猎实战：用查询发现隐藏的横向移动
date: 2026-12-13
tags: [检测运营, 威胁狩猎, 横向移动, 2026]
status: published
author: K4
cover: null
---

攻击者拿到一台主机后，极少停在原地——他们会枚举域内用户、探测内网端口、用窃取的凭据登录其它机器，最终摸到域控或核心数据。这些「横向移动」行为在单点告警里往往不显眼（一次成功的登录、一次正常的 SMB 连接），但把多台主机、多个日志源串起来看，就会露出马脚。威胁狩猎（Threat Hunting）就是**主动假设「已经失陷」，用查询去验证假设**的过程。本文面向 SOC 与分析师，给出一套能照着做的狩猎流程与可跑查询。所有操作针对你自己拥有或授权的环境；相关技术仅用于**授权环境下的防御验证**。

## 0x00 引言：狩猎 vs 告警

- **告警驱动（Detective）**：等 SIEM 报警再响应，被动且只能发现已写规则的已知行为。
- **狩猎驱动（Hunting）**：先提出假设（如「内网是否存在Pass-the-Hash」），再用查询在历史数据里找证据，主动发现漏检的入侵。

一次完整狩猎 = **假设 → 数据 → 查询 → 研判 → 处置/反馈**。本文以「横向移动」为主题，给出从 Windows 事件日志到 SIEM 的可执行查询。

## 0x01 原理/背景：横向移动的常见手法与可观测信号

| 手法 | 典型信号 |
| --- | --- |
| 凭据窃取与复用（Pass-the-Hash / 票据） | 同一账号短时间内登录多台主机；`LogonType=3` 网络登录激增；异常时间登录 |
| SMB/远程服务扩散 | 从一台工作站向多台主机发起 SMB(445)/RPC(135) 连接；`Event ID 5140` 共享访问 |
| 远程执行（PsExec / WMI / WinRM） | 服务安装（`7045`）、`wmiprvse.exe` 子进程、`winrm` 远程命令；Sysmon `Event ID 1` |
| 域控侦察 | `net group "Domain Admins" /dom`、`nltest /dclist`、LDAP 大量查询（Event `4662`） |
| 账户滥用 | 普通用户被加入高权限组（`4732`）；管理员账号从异常主机登录 |

核心研判逻辑：**单个事件正常，组合与基线偏离才可疑**。例如「域管理员账号从一台普通员工工作站发起网络登录」在正常基线里几乎不应出现。

## 0x02 环境与前置条件

- 启用了审核策略的 Windows 主机/域控制器，或集中收集了事件日志的 SIEM（ELK / Splunk / Sentinel 等）。
- 关键事件 ID：`4624`（登录）、`4625`（失败）、`4648`（显式凭据）、`4672`（特权登录）、`4697`/`7045`（服务安装）、`5140`（共享访问）、`4720`/`4732`（账户/组变更）。
- 推荐部署 Sysmon 以获取进程创建（`Event ID 1`）与网络连接（`Event ID 3`）细节。

```bash
# 检查 Windows 审核策略是否覆盖关键事件（在授权主机上运行，PowerShell）
auditpol /get /subcategory:"Logon" /subcategory:"Special Logon" /subcategory:"Process Creation"

# Sysmon 是否安装与服务状态
Get-Service Sysmon64 -ErrorAction SilentlyContinue | Select-Object Status, Name
```

## 0x03 分步实操：从查询到研判

### 步骤一：找出「一个账号登录多台主机」的异常

这是横向移动最典型的信号。在 SIEM 里按账号聚合登录事件的源主机数量。

**Splunk SPL 示例**：

```sql
index=wineventlog EventCode=4624 LogonType=3
| where NOT match(User, "(?i)SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS")
| stats dc(ComputerName) as host_count, values(ComputerName) as hosts,
        earliest(_time) as first, latest(_time) as last by User
| where host_count >= 5
| convert ctime(first) as first, ctime(last) as last
| sort - host_count
```

**Elastic / KQL 思路（Kibana）**：

```
event.code: "4624" and winlog.logon.type: "3"
and not user.name: ("SYSTEM" or "LOCAL SERVICE" or "NETWORK SERVICE")
```
再对 `user.name` 做 `cardinality(host.name)` 聚合，阈值设为 ≥5。

### 步骤二：定位「域管理员从非跳板机登录」

```
index=wineventlog EventCode=4624 User="*DA*" OR User="Administrator"
| where LogonType=3
| stats count by ComputerName, User, IpAddress
| lookup jump_hosts.csv ComputerName   // 你维护的合法跳板机清单
| where isnull(jump_host)
```

研判：管理员账号从非跳板机、非管理网段登录，是高优先级信号。

### 步骤三：发现远程执行痕迹

```sql
index=wineventlog (EventCode=7045 OR EventCode=4697)
| search Service_Name="*" 
| where match(Service_Command_Line, "(?i)cmd.exe|powershell|\\\\")
| stats count by ComputerName, Service_Name, Service_Command_Line, User
```

Sysmon 进程链（关注 `wmiprvse.exe` / `psexesvc.exe` 拉起 shell）：

```sql
index=sysmon EventCode=1
| where match(ParentImage, "(?i)wmiprvse|psexesvc|winrm|services.exe")
| where match(Image, "(?i)cmd.exe|powershell.exe|rundll32.exe")
| stats count by ComputerName, ParentImage, Image, CommandLine
```

### 步骤四：枚举行为（域侦察）

```sql
index=sysmon EventCode=1
| where match(CommandLine, "(?i)net group|nltest|netdom|dsquery|Get-ADComputer|Get-ADUser")
| stats count by ComputerName, User, CommandLine
```

### 步骤五：时间线关联与研判

把上述信号按主机与时间排成时间线，回答三个问题：

1. **起点**：哪台主机最早出现异常（患者零）？
2. **路径**：账号/连接如何从 A 扩散到 B、C？
3. **意图**：是否触及域控、核心数据库、密钥文件等高价值目标？

```bash
# 在单机上导出登录事件时间线做快速研判（PowerShell，授权主机）
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddDays(-3)} \
  -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, @{n='User';e={$_.Properties[8].Value}},
                @{n='LogonType';e={$_.Properties[10].Value}},
                @{n='SourceIP';e={$_.Properties[18].Value}} |
  Sort-Object TimeCreated | Format-Table -AutoSize
```

## 0x04 检测与防御：把发现转成加固

1. **收敛特权账号登录路径**：域管理员仅允许从专用跳板机/管理网段登录，其余位置拒绝；开启「Restricted Admin」减少凭据暴露。

2. **启用 LSA Protection / Credential Guard**：阻止 LSASS 内存读取，缓解凭据窃取（Mimikatz 类工具）。

```powershell
# 检查 Credential Guard / LSA Protection 状态（授权主机）
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -ErrorAction SilentlyContinue
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
  Select-Object -ExpandProperty VirtualizationBasedSecurityStatus
```

3. **限制远程管理协议**：非必要关闭 WinRM/PSRemoting；对 445/135 端口做网络分段与访问控制。

4. **建立检测规则**：把上面的高价值查询固化为 SIEM 告警（账号跨多主机登录、管理员异源登录、Sysmon 远程执行进程链）。

5. **闭环**：狩猎发现的问题要转成检测规则或加固项；未发现问题的假设也要记录，作为下次狩猎的基线。

## 0x05 常见坑

- **只看成功登录**：失败登录激增（爆破）、`4648`（显式凭据）同样是重要信号。
- **忽略服务账号**：服务账号常被滥用且不在「高权限用户」清单里，需单独纳入监控。
- **阈值一刀切**：跨主机登录阈值要结合业务基线（运维批量巡检也会触发），先用宽阈值观察再收紧。
- **数据不全就下结论**：日志缺失会制造「看起来正常」的假象，狩猎前先确认数据覆盖率。
- **只狩猎不落地**：发现异常却没转成检测规则，下次同样的攻击还会漏。

## 0x06 参考

- MITRE ATT&CK — Lateral Movement（TA0008）：<https://attack.mitre.org/tactics/TA0008/>
- Microsoft Sysmon 事件 ID 说明：<https://learn.microsoft.com/sysinternals/downloads/sysmon>
- Splunk / Elastic 官方文档（SPL 与 KQL 语法）：<https://docs.splunk.com/>、<https://www.elastic.co/guide/>
- Microsoft 事件日志审计策略与 4624 字段说明：<https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624>

## 0x07 授权声明

本文所有查询、脚本与加固步骤，仅用于**你自己拥有或已获得明确书面授权的网络与主机**上的防御验证与安全运营。请勿对未授权的系统进行扫描、登录尝试或数据采集；文中内容为防守方发现与收敛风险之用途，不构成攻击指引。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
