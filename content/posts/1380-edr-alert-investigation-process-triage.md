---
id: 1380
title: EDR 告警调查：从一条可疑进程告警开始的溯源
date: 2026-12-02
tags: [工具实战, EDR, 终端安全, 2026]
status: published
author: K4
cover: null
---

EDR 告警最常见的形态是“某个进程做了可疑的事”。单看这一条告警，往往无法判断是管理员的合法操作还是攻击链的一环。本文用一台 Windows 测试机 + Sysmon + PowerShell，把一条进程告警拆成可复现的调查流程：确认进程身份 → 还原进程树 → 看命令行与网络连接 → 查持久化与落地文件 → 给出处置结论。所有命令都可在你自己的授权终端上直接运行。相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：调查的目标是把“可疑”变成“有证据的结论”

一条进程告警最终要回答四个问题：**是谁启动的、做了什么、还碰了什么、是否需要隔离**。如果调查结束时只写下“疑似恶意，已结束进程”，等于没有结论——既无法判断是否清除干净，也无法回答“相同手法是否在其它主机出现”。下面每一步都围绕这四个问题取证。

## 0x01 原理/背景：进程告警为什么必须看父子关系

EDR/Sysmon 的 Event ID 1 记录进程创建，关键字段包括：

- `Image`：进程可执行文件路径；
- `CommandLine`：启动参数，最能体现意图；
- `ParentImage` / `ParentProcessId`：父进程，决定这条链是否自然；
- `User`：运行账号；
- `ProcessId` / `ProcessGuid`：用于串联后续网络、文件事件；
- `Hashes`：可与威胁情报比对。

判读的核心不是“进程名像不像恶意”，而是**父子关系是否符合业务常识**。例如 `winword.exe` 直接派生 `cmd.exe` 再派生 `powershell.exe`，比 `powershell.exe` 由运维跳板机启动更值得怀疑。攻击者也会伪造父进程，因此要用 `ProcessGuid` 交叉核对事件序列。

## 0x02 环境或前置条件

- Windows 10/11 或 Server 2016+ 测试机，具备管理员权限；
- 已安装 Sysmon（推荐 SwiftOnSecurity 配置模板并按自己的环境裁剪）；
- 已开启安全日志的进程创建审计（Event ID 4688，含命令行）；
- 一台能接收日志的 SIEM 或本机 JSON 导出目录；
- **明确授权**：只在自己的实验机或已获书面许可的资产上操作。

确认前置条件：

```powershell
# Sysmon 服务状态
Get-Service Sysmon* -ErrorAction SilentlyContinue | Select-Object Name, Status

# 进程创建审计是否开启（包含命令行）
auditpol /get /subcategory:"Process Creation"

# 查看 Sysmon 配置版本
sysmon64.exe -c 2>$null | Select-String -Pattern 'ConfigVersion|HashAlgorithms'
```

## 0x03 分步实操

### 步骤 1：锁定告警事件，取出完整字段

```powershell
# 按时间窗查询 Sysmon 进程创建事件
$start = (Get-Date).AddHours(-6)
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'
  Id = 1
  StartTime = $start
} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Id, Message |
  Select-Object -First 20
```

在输出中记录 `ProcessGuid`、`Image`、`CommandLine`、`ParentImage`、`User`。如果日志量大，先按 `CommandLine` 过滤可疑关键字，再回查完整事件。

### 步骤 2：还原进程树

```powershell
# 把指定时间窗的进程创建事件解析成表，按父进程 ID 排序观察链条
$events = Get-WinEvent -FilterHashtable @{
  LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=(Get-Date).AddHours(-6)
} -ErrorAction SilentlyContinue

$events | ForEach-Object {
  $x = [xml]$_.ToXml()
  [pscustomobject]@{
    Time      = $_.TimeCreated
    PID       = $x.Event.EventData.Data | Where-Object Name -eq 'ProcessId' | Select-Object -ExpandProperty '#text'
    ParentPID = $x.Event.EventData.Data | Where-Object Name -eq 'ParentProcessId' | Select-Object -ExpandProperty '#text'
    Image     = $x.Event.EventData.Data | Where-Object Name -eq 'Image' | Select-Object -ExpandProperty '#text'
    Command   = $x.Event.EventData.Data | Where-Object Name -eq 'CommandLine' | Select-Object -ExpandProperty '#text'
    User      = $x.Event.EventData.Data | Where-Object Name -eq 'User' | Select-Object -ExpandProperty '#text'
  }
} | Sort-Object Time | Format-Table -AutoSize -Wrap
```

判读：从最上层异常进程开始，逐级向下记录每个子进程；同时向上确认父进程是否仍在运行、其路径是否合理。

### 步骤 3：核对文件、签名与网络

```powershell
# 文件元数据与数字签名
Get-Item '<可疑进程路径>' -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, CreationTime, LastWriteTime
Get-AuthenticodeSignature '<可疑进程路径>' -ErrorAction SilentlyContinue |
  Select-Object Status, SignerCertificate

# 进程当前的网络连接（实时调查时用）
Get-NetTCPConnection -OwningProcess '<PID>' -ErrorAction SilentlyContinue |
  Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State

# Sysmon Event ID 3：按 ProcessGuid 关联历史网络连接
$pg = '<上一步记录的 ProcessGuid>'
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3; StartTime=(Get-Date).AddDays(-2)} `
  -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -like "*$pg*" } |
  Select-Object -First 20 TimeCreated, Message
```

判读重点：未签名或签名不匹配、创建时间接近告警时间、连接非常规外网地址/端口，三者任一都提高置信度。

### 步骤 4：检查持久化与横向痕迹

```powershell
# 常见自启动位置
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location
Get-ScheduledTask -ErrorAction SilentlyContinue |
  Where-Object { $_.Actions.Execute -match 'powershell|cmd|wscript|<可疑目录>' } |
  Select-Object TaskName, State, @{n='Exec';e={$_.Actions.Execute}}

# 最近修改的系统关键目录（按告警时间窗）
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -Force -ErrorAction SilentlyContinue |
  Select-Object Name, CreationTime, LastWriteTime
```

如果发现新增计划任务或启动项，记录其创建时间并与进程时间线比对，确认是不是同一条链产生的。

### 步骤 5：形成结论并处置

把证据按时间线整理成四行结论：入口（父进程与来源）、执行（命令行与文件）、影响（网络与写入）、范围（同账号/同主机是否还有其它异常）。处置顺序建议：

1. 先用 EDR 隔离主机（保留内存与磁盘证据），不要立即重启；
2. 结束恶意进程前导出命令行、句柄与网络连接快照；
3. 删除持久化项前备份样本与注册表导出；
4. 在 SIEM 中用同一 `Image` 哈希或命令行特征全量回溯，确认是否有其它主机命中。

## 0x04 检测或防御

把上面的人工流程固化成检测规则，才能从“单点调查”升级为“规模化发现”：

```yaml
title: Office Spawns Command Shell
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
      - '\outlook.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\wscript.exe'
  condition: selection
level: high
```

防御侧配套措施：对脚本解释器做约束策略（WDAC/AppLocker）、限制宏执行、关键服务器禁止普通用户运行 `powershell.exe`、把 EDR 告警接入工单并要求填写上述四行结论才能关闭。

## 0x05 常见坑

1. **只看进程名**：合法工具被滥用时名字毫无异常，命令行与父进程才是关键。
2. **忽略时间线**：进程创建时间与文件落地时间对不上，容易把两个事件错误关联。
3. **直接杀进程**：不取证就处置，导致无法回答“是否清除干净”。
4. **不核对父进程真实性**：攻击者可注入到合法进程，需结合 `ProcessGuid` 与事件顺序交叉验证。
5. **告警全量当高危**：软件安装、CI 构建也会产生相似链；先建立白名单基线再提高等级。

## 0x06 参考

- Sysmon 官方文档与事件 ID 说明：https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- MITRE ATT&CK（Defense Evasion / Persistence 战术）：https://attack.mitre.org/
- Sigma 规则仓库（进程创建类检测示例）：https://github.com/SigmaHQ/sigma

## 0x07 授权声明

本文所有查询命令、检测规则与处置步骤，仅用于你自己拥有或已获得明确书面授权的终端与日志环境。对他人主机进行远程查询、进程终止或隔离前必须取得授权；取证过程中不要访问与事件无关的个人数据。相关技术细节仅用于授权环境下的防御验证，不提供可直接武器化的攻击代码。
