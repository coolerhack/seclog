---
id: 1366
title: Windows Event ID 溯源：4624/4688/4697 实战解读
date: 2026-12-01
tags: [检测运营, 日志分析, Windows, 2026]
status: published
author: K4
cover: null
---

Windows 安全日志里，4624、4688、4697 分别回答三个问题：**谁登进来了**、**进来后跑了什么**、**有没有留下持久化服务**。单独看任何一条都容易误判；把三者按时间线拼起来，才是可用的攻击链证据。本文给出从审计策略开启、字段解读、PowerShell 查询、关联分析到检测规则的完整流程，命令均可直接在自己的授权主机上运行。相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：三条事件串成一条链

一个典型场景：外部 VPN 账号被爆破成功（4624 类型 2/10），攻击者执行编码后的 PowerShell（4688 带命令行），随后安装名为 “Update Service” 的服务指向临时目录中的二进制（4697）。如果只盯 4624，你看到的是“一次正常登录”；三条一起看，才是入侵。

## 0x01 原理/背景：字段含义与登录类型

**4624：账户已成功登录**

| 登录类型 | 含义 | 研判要点 |
|----------|------|----------|
| 2 | 交互式登录（本机键盘） | 非运维时段出现要核实 |
| 3 | 网络登录（SMB、远程管理） | 关注来自异常主机的横向移动 |
| 4 | 批处理 | 计划任务触发，核对任务名 |
| 5 | 服务 | 服务启动账号，核对服务名 |
| 8 | NetworkCleartext | 明文凭据，需排查来源 |
| 10 | RemoteInteractive（RDP） | 重点关注来源 IP 与账号 |

关键字段：`TargetUserName`、`LogonType`、`IpAddress`、`WorkstationName`、`LogonID`。`LogonID` 是把 4624 与后续 4688 串起来的**关联键**。

**4688：新进程已创建**

默认只记录进程名；要记录命令行必须开启审计策略。关键字段：`NewProcessName`、`CommandLine`、`ParentProcessName`、`SubjectUserName`、`TokenElevationType`。

**4697：服务已安装**

关键字段：`ServiceName`、`ServiceFileName`、`ServiceType`、`ServiceStartType`、`SubjectUserName`。重点看 `ServiceFileName` 是否指向临时目录、用户目录或奇怪的扩展名。

## 0x02 环境或前置条件

```powershell
# 以管理员身份运行：开启进程创建审计并记录命令行
auditpol /set /subcategory:"Process Creation" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# 确认服务安装审计已开启
auditpol /get /subcategory:"Security System Extension"

# 确认安全日志容量足够（避免高频事件把关键记录冲掉）
wevtutil get-log Security | findstr /i "maxsize retention"
wevtutil sl Security /ms:209715200   # 200MB，按磁盘情况调整
```

在域环境里，以上策略应通过 GPO 统一下发，并配置 Windows Event Forwarding 或-agent 把日志集中到 SIEM。仅靠单机日志，攻击者清日志就能抹掉证据。

## 0x03 分步实操

### 步骤 1：取最近 24 小时的成功登录

```powershell
Get-WinEvent -FilterHashtable @{
  LogName   = 'Security'
  Id        = 4624
  StartTime = (Get-Date).AddHours(-24)
} | Where-Object { $_.Properties[8].Value -in 2,3,5,10 } |
  Select-Object TimeCreated,
    @{n='User';e={$_.Properties[5].Value}},
    @{n='Type';e={$_.Properties[8].Value}},
    @{n='SrcIP';e={$_.Properties[18].Value}},
    @{n='LogonID';e={$_.Properties[3].Value}} |
  Sort-Object TimeCreated | Format-Table -Auto
```

`Properties` 索引在不同版本上偶有差异，先用 `Get-WinEvent ... | Select -First 1 -ExpandProperties` 核对字段顺序再用于生产规则。

### 步骤 2：找异常来源与非工作时段

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddDays(-7)} |
  Where-Object { $_.Properties[8].Value -eq 10 } |
  Group-Object { $_.Properties[18].Value } |
  Sort-Object Count -Descending |
  Select-Object -First 20 Count,Name
```

再叠加时间条件：工作日 09:00–18:00 之外出现的 RDP 成功登录，逐条核实。

### 步骤 3：拉取进程创建并筛高危命令行

```powershell
Get-WinEvent -FilterHashtable @{
  LogName='Security'; Id=4688; StartTime=(Get-Date).AddHours(-24)
} | Where-Object {
  $_.Message -match '(?i)(powershell.*-enc|cmd\.exe /c|mshta|rundll32|certutil|bitsadmin|wscript|cscript)'
} | Select-Object TimeCreated, Id,
    @{n='Cmd';e={($_.Message -split "`n" | Select-String 'Command Line' | Select-Object -First 1).ToString()}} |
  Format-List
```

匹配关键词只是初筛，重点是**父子关系**：`winword.exe` → `powershell.exe`、`explorer.exe` → `cmd.exe` → `powershell.exe` 这类链路远比单独一条命令行可疑。

### 步骤 4：服务安装排查

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4697; StartTime=(Get-Date).AddDays(-30)} |
  Select-Object TimeCreated,
    @{n='Service';e={($_.Message -split "`n" | Select-String 'Service Name' | Select-Object -First 1).ToString()}},
    @{n='Path';e={($_.Message -split "`n" | Select-String 'Service File Name' | Select-Object -First 1).ToString()}} |
  Format-Table -Auto

# 与当前服务清单交叉验证
Get-CimInstance Win32_Service |
  Where-Object { $_.PathName -match '(?i)(Temp|AppData|Users\\Public|\\ProgramData\\.*\.exe)' } |
  Select-Object Name,State,StartMode,PathName
```

指向 `%TEMP%`、`C:\Users\Public\`、奇怪子目录的 `ServiceFileName` 是强信号，但也可能是正规软件的自更新服务——结合签名与安装时间核实。

### 步骤 5：按 LogonID 串联三条事件

```powershell
# 1) 记下可疑 4624 的 LogonID，2) 查同一 LogonID 下的进程创建
$logonId = '0x3e7'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddDays(-7)} |
  Where-Object { $_.Message -match [regex]::Escape($logonId) } |
  Select-Object TimeCreated, Id, Message |
  Format-List
```

在同一会话内依次出现“登录 → 异常命令行 → 服务安装”，可判定为高置信度事件，立即进入应急响应流程。

## 0x04 检测或防御

**Sigma 风格规则（概念示例）：**

```yaml
title: Suspicious Service Installation Path
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4697
    ServiceFileName|contains:
      - '\\Temp\\'
      - '\\Users\\Public\\'
  condition: selection
level: high
```

**防御动作**：
- 限制本地管理员数量，RDP 仅允许跳板机来源，启用账户锁定与 MFA；
- 用 LAPS/Windows LAPS 管理本地管理员口令；
- 对 4688 的可疑父子进程、4697 的可疑路径建立告警而不是只留档；
- 集中收集日志并设置留存（建议 ≥ 180 天），防止本地日志被清除。

## 0x05 常见坑

1. **没开命令行审计就查 4688**：只有事件 ID 没有 `CommandLine`，分析价值大打折扣；先回到 0x02 开启策略。
2. **`Properties` 索引硬编码**：不同 Windows 版本的事件结构可能不同，正式规则应基于命名字段或 XML 解析。
3. **把服务启动（7035/7040 系统日志）当成安装**：4697 才是安装事件，别混用日志源。
4. **忽略 LogonID 的生命周期**：登录结束后 ID 会被复用，跨很长时间关联会产生误报。
5. **安全日志被覆盖**：未调整日志大小时，4688 高频产生会迅速挤掉 4624/4697，形成证据空洞。
6. **PowerShell 事件 4104 未开启**：脚本块日志能提供解码后的内容，与 4688 的 `-enc` 互为补充，建议一并启用。

## 0x06 参考

- Microsoft：Audit Process Creation：https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688
- Microsoft：Audit Security System Extension（4697）：https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697
- Microsoft：4624 登录类型说明：https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624
- SigmaHQ 规则库：https://github.com/SigmaHQ/sigma
- Windows Event Forwarding：https://learn.microsoft.com/en-us/windows/security/threat-protection/use-windows-event-forwarding-to-assist-in-intrusion-detection

> 授权声明：本文所有技术细节、命令与检测思路仅用于授权环境下的防御验证、资产自查与日志分析。请勿对未授权系统使用。
