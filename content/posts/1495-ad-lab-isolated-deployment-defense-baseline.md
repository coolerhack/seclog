---
id: 1495
title: 自建 AD 域环境用于授权安全学习：隔离部署与防御基线核查
date: 2026-12-23
tags: [工具实战, Active Directory, 靶场, 2026]
status: published
author: K4
cover: null
---

Active Directory（AD）是企业身份与权限的核心，也是攻防教学中最容易被「只讲攻击工具、不讲环境与防御」带偏的主题。本文从**防守方与实验管理员**视角出发，讲清楚如何在完全隔离的授权靶场里自建一套最小 AD 域，并用可执行命令完成域控基线核查、审计开启与异常检测，帮助读者把「看得懂域内风险」落到「查得清、防得住」。文中不含任何凭据窃取或域内横向移动利用代码，所有操作**仅用于授权环境下的防御验证**。

## 0x00 引言：为什么先学搭建与基线，再谈攻防

在真实企业里，域控一旦失陷，影响的是全网身份认证。对学习者而言，自建靶场的价值不是「复现某个攻击」，而是亲手观察：

- 域控的 DNS、Kerberos、LDAP、SYSVOL、复制等依赖是如何协同工作的；
- 哪些配置（弱口令策略、过宽的 Domain Admins、未签名的 LDAP、NTLMv1）会把风险放大；
- 当异常发生时，Windows 安全日志与域控审计能留下哪些可落地的证据。

把这三件事做扎实，比背几十条攻击命令更有长期价值。

## 0x01 原理/背景：AD 的关键对象与风险面

| 组件 | 作用 | 防守方关注点 |
| --- | --- | --- |
| 森林 / 域 / OU | 管理边界与策略容器 | OU 委托权限是否过宽，是否有非预期管理员 |
| 域控（DC） | 持有目录副本、处理认证 | 是否启用 LDAP 签名与通道绑定、是否限制来源网段 |
| KRBTGT | Kerberos 票据签名密钥 | 仅在已确认凭据泄露时按微软规范双重轮换 |
| SYSVOL / GPO | 组策略分发 | 脚本与计划任务是否可被非管理员写入 |
| Kerberos / NTLM | 认证协议 | NTLMv1 应禁用；服务主体名称（SPN）梳理与弱口令排查 |
| 安全审计 | 4662/4624/4768/4769/4732 等事件 | 域对象 ACL 变更、特权组变更、异常票据请求 |

常见高风险配置包括：Domain Admins 成员过多、管理员账户日常登录普通工作站、服务账户使用弱口令或永不过期、LDAP 未强制签名、域控与业务网络无分段、审计日志未集中留存。

## 0x02 环境或前置条件（仅隔离靶场）

- 虚拟化平台：Hyper-V / VirtualBox / VMware 均可，**网络模式选「内部网络」或「仅主机」**，严禁桥接到生产或互联网；
- 虚拟机 1：Windows Server 2022/2025（评估版，负责 DC + DNS）；
- 虚拟机 2：Windows 10/11（加入域的客户端，用于观察策略生效与日志）；
- 宿主机：**先建快照**，并为靶场单独分配一段私有网段（例如 `192.168.56.0/24`，DC 固定 `192.168.56.10`）；
- 权限：仅在你自己拥有或已获书面授权的隔离环境操作；不要把实验账号、口令带入任何生产域。

```powershell
# 以管理员身份在宿主机上确认虚拟交换机为内部/仅主机（Hyper-V 示例，只读）
Get-VMSwitch | Select-Object Name, SwitchType, NetAdapterInterfaceDescription
# SwitchType 应为 Internal 或 Private，不应为 External（桥接）
```

## 0x03 分步实操：从建域到基线核查

### 步骤一：配置 DC 网络与静态地址

在 DC 虚拟机上（示例网卡名为 `Ethernet0`，按实际 `Get-NetAdapter` 结果调整）：

```powershell
Get-NetAdapter | Select-Object Name, Status, LinkSpeed
New-NetIPAddress -InterfaceAlias 'Ethernet0' -IPAddress 192.168.56.10 -PrefixLength 24 -DefaultGateway 192.168.56.1
Set-DnsClientServerAddress -InterfaceAlias 'Ethernet0' -ServerAddresses 127.0.0.1
```

> 时钟同步：Kerberos 默认容忍 5 分钟时钟偏差，宿主机与虚拟机时间不同步会导致认证失败，先确认 `Get-Date` 与时区一致。

### 步骤二：安装 AD DS 并提升为域控

```powershell
# 仅隔离靶场：安装角色并创建单次标签森林
Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
Import-Module ADDSDeployment
Install-ADDSForest `
  -DomainName 'lab.seclog.local' `
  -DomainNetbiosName 'SEClogLAB' `
  -ForestMode 'WinThreshold' -DomainMode 'WinThreshold' `
  -InstallDns:$true `
  -SafeModeAdministratorPassword (Read-Host -AsSecureString 'DSRM 口令') `
  -Force:$true
# 完成后自动重启，以域管理员登录
```

建立快照：此时是「干净基线」，后续每次实验后回滚，避免污染。

### 步骤三：创建实验 OU、用户与组（用于观察策略与权限）

```powershell
Import-Module ActiveDirectory
New-ADOrganizationalUnit -Name 'Lab-Users' -Path 'DC=lab,DC=seclog,DC=local'
New-ADOrganizationalUnit -Name 'Lab-Admins' -Path 'DC=lab,DC=seclog,DC=local'

# 示例：创建教学用账户与组（口令仅用于隔离靶场）
New-ADUser -Name 'LabUser01' -SamAccountName 'labuser01' `
  -UserPrincipalName 'labuser01@lab.seclog.local' `
  -Path 'OU=Lab-Users,DC=lab,DC=seclog,DC=local' `
  -AccountPassword (Read-Host -AsSecureString '实验口令') -Enabled:$true
New-ADGroup -Name 'Lab-Helpdesk' -GroupScope Global -Path 'OU=Lab-Users,DC=lab,DC=seclog,DC=local'
Add-ADGroupMember -Identity 'Lab-Helpdesk' -Members 'labuser01'
```

### 步骤四：防御基线核查（可执行自查命令）

以下全部为**只读查询**，用于建立基线并在实验后对比差异：

```powershell
# 1) 域控与复制健康
Get-ADDomainController -Filter * | Select-Object Name, Site, IPv4Address, IsGlobalCatalog
repadmin /replsummary

# 2) 特权组成员清单（重点审计 Domain Admins / Enterprise Admins / Schema Admins）
foreach ($g in 'Domain Admins','Enterprise Admins','Schema Admins','Administrators') {
  Write-Host "== $g =="
  Get-ADGroupMember -Identity $g -Recursive | Select-Object Name, SamAccountName, ObjectClass
}

# 3) 密码与锁定策略
Get-ADDefaultDomainPasswordPolicy | Select-Object MinPasswordLength, ComplexityEnabled, LockoutThreshold, MaxPasswordAge

# 4) 使用永不过期口令的账户（服务账户风险面）
Get-ADUser -Filter 'PasswordNeverExpires -eq $true' -Properties PasswordNeverExpires, Enabled |
  Select-Object SamAccountName, Enabled, PasswordNeverExpires

# 5) LDAP 签名与通道绑定（在域控本地执行，1=启用/要求）
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' |
  Select-Object 'LDAPServerIntegrity','LdapEnforceChannelBinding'

# 6) 域根对象的 ACL（审计谁拥有 WriteDacl / WriteOwner 等高权限）
$root = (Get-ADDomain).DistinguishedName
(Get-Acl "AD:\$root").Access |
  Where-Object { $_.ActiveDirectoryRights -match 'WriteDacl|WriteOwner|GenericAll|CreateChild' } |
  Select-Object IdentityReference, ActiveDirectoryRights, AccessControlType
```

基线判定要点：`LDAPServerIntegrity=2` 表示要求 LDAP 签名，`LdapEnforceChannelBinding=2` 表示始终强制通道绑定；特权组应人数最少且仅含专用管理账户；域根 ACL 中出现非预期主体的高权限即需复核。

### 步骤五：开启审计并做检测规则

```powershell
# 开启域控关键审计子类别（需要管理员权限）
auditpol /set /subcategory:"Directory Service Access" /success:enable /failure:enable
auditpol /set /subcategory:"Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable

# 只读检索近期关键事件
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4662,4732,4768,4769,4771; StartTime=(Get-Date).AddHours(-24)} |
  Select-Object TimeCreated, Id, ProviderName, Message | Format-List
```

**Sigma 检测骨架（针对目录复制/域对象权限异常）**：

```yaml
title: Suspicious Directory Replication Rights Usage (DCSync-like Access)
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    ObjectType|contains: '19195a5b-6da0-11d0-afd3-00c04fd930c9'  # domainDNS 类
    AccessMask|contains:
      - '0x100'   # WRITE_DAC
      - '0x40000' # ADS_RIGHT_DS_CONTROL_ACCESS (Replicating Directory Changes)
  condition: selection
falsepositives:
  - 合法的域控复制与备份程序（按源主机白名单过滤）
level: high
```

> 4662 中 `Replicating Directory Changes` 与 `Replicating Directory Changes All` 对应的扩展权限 GUID 为 `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` 与 `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`，在日志的 `Properties` 字段中检索更精确。请结合源 IP、账户与合法复制拓扑做白名单收敛。

## 0x04 检测或防御：靶场加固清单

1. **管理员分层（Tiering）**：Domain Admins 仅用于域控管理，禁止在日常工作站登录；为运维与业务分别设账户。
2. **强制 LDAP 签名与通道绑定**：`LDAPServerIntegrity=2`、`LdapEnforceChannelBinding=2`，并禁用 NTLMv1（组策略：网络安全 → LAN Manager 身份验证级别）。
3. **Windows LAPS**：为域控与成员机本地管理员口令启用 LAPS，避免全域共享本地口令。
4. **服务账户治理**：清理 `PasswordNeverExpires` 与弱口令，使用组托管服务账户（gMSA），按最小权限授予。
5. **审计集中化**：把 DC 安全日志转发到 SIEM，重点监控 4662、4732、4728、4740、4768/4769/4771、7045，并保留至少 180 天。
6. **网络分段**：域控仅接受来自受管网段的管理与管理协议流量，禁止从互联网直接可达。

## 0x05 常见坑

- **把靶场桥接到生产网络**：哪怕只是临时开桥接，也可能让实验域控发出的 DNS/广播干扰真实网络；始终坚持内部/仅主机网络。
- **回滚快照不做记录**：多次回滚后账号、SID、密码策略容易与文档不一致，建议每次实验前后各存一份基线导出（`Get-ADUser`/`Get-ADGroupMember` 输出 CSV）。
- **Kerberos 时间偏差**：虚拟机休眠恢复后时钟漂移超过 5 分钟会认证失败，开启时间同步并核对时区。
- **DNS 指向错误**：客户端必须把首选 DNS 指向实验域控，否则无法定位域与 SRV 记录。
- **评估版到期**：Windows Server 评估版有使用期限，到期需重新部署或转换版本。
- **误以为「配好审计就能发现一切」**：默认只记成功/失败的部分子类别，需显式开启 Directory Service Access 等子类别，且日志必须外发保存，防止本机被篡改。

## 0x06 参考

- Microsoft Learn：Active Directory Domain Services 部署与规划：<https://learn.microsoft.com/windows-server/identity/ad-ds/plan/active-directory-domain-services>
- Microsoft Learn：AD 安全审计与 4662 事件：<https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4662>
- Microsoft Learn：LDAP 签名与通道绑定：<https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/how-to-enable-ldap-signing>
- Microsoft Learn：Windows LAPS：<https://learn.microsoft.com/windows-server/identity/laps/laps-overview>
- CIS Microsoft Windows Server Benchmark：<https://www.cisecurity.org/benchmark/microsoft_windows_server>

## 0x07 授权声明

本文所有部署命令、自查命令与检测规则，仅用于**你自己拥有或已获得明确书面授权的隔离实验环境**中的防御验证与安全基线建设。文中**不提供任何凭据窃取、权限提升或域内横向移动的利用代码与一键工具用法**；请勿将实验配置、账号或方法带入未授权系统或生产域。发现真实安全问题请通过合法渠道报告，并遵守所在地区法律法规。
