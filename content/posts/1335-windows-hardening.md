---
id: 1335
title: Windows 安全加固基线
date: 2026-10-27
tags: [检测运营, Windows加固, 2026]
status: published
author: K4
cover: null
---

> 面向蓝队/运维：以 **Microsoft 安全基线（Security Baseline）** 与 **CIS Benchmark** 为主轴，给出可落地的 Windows（客户端/服务器）加固要点与验证方法。适用于工作站、成员服务器与域控制器，按"纵深防御、最小权限、可验证"三原则执行。

## 1. 加固依据与标准

| 标准/工具 | 发布方 | 特点与适用 |
| --- | --- | --- |
| **Microsoft Security Baseline** | 微软 | 经过微软测试、官方推荐的安全配置起点；以 GPO 形式交付。通过**安全合规工具包 SCT**（Security Compliance Toolkit）下载 |
| **OSConfig** | 微软 | Windows Server 2025 推荐的部署机制，安全配置"栈"，支持 PowerShell / Windows Admin Center / Azure Policy，含 **300+ 项安全设置**，支持本地与 Azure Arc 共同管理 |
| **CIS Benchmark（L1/L2）** | Center for Internet Security | 厂商中立、社区驱动的硬 baseline。L1=必备基线（显著影响小），L2=纵深防御（影响可用性、需测试）。CIS L1 常作为 ISO 27001、NIS2、多政府框架的合规要求 |
| **STIG** | 美国 DoD | 国防/强监管场景的强制技术实现指南（如 Windows Server 2025 STIG） |

> 实践建议：域环境用 **SCT 的 GPO 模板**（或 Intune Settings Catalog 对标 CIS）统一下发；按"工作站 / 成员服务器 / 域控"分别建 GPO，避免单一巨型策略，便于排错与例外登记。

## 2. 账号与权限

- **重命名/禁用内置 Administrator 与 Guest 账户**；Guest 必须禁用。
- **标准用户无本地管理员权限**；管理员使用独立的高权限账户；限制本地管理员数量（最小权限）。
- **Windows LAPS**：为每台机器的本地管理员生成唯一密码（已内置；旧版 LAPS 插件自 Windows 11 23H2 起弃用并屏蔽）。
- **用户账户控制 UAC**：保持默认或更高，阻止无声提权。

## 3. 密码与认证策略（CIS L1 示例值）

| 项目 | CIS L1 推荐 |
| --- | --- |
| 最小密码长度 | ≥ 14 字符 |
| 密码复杂度 | 启用 |
| 最长密码年龄 | ≤ 365 天 |
| 账户锁定阈值 | ≤ 5 次失败尝试 |
| 账户锁定时长 | ≥ 15 分钟 |
| Guest 账户 | 禁用 |

- 强制 **Kerberos AES256**，避免弱加密套件；域控上**周期性轮换 KRBTGT 密码（连做两次，中间等复制完成）**，防 Kerberoasting 票据伪造。
- 域环境启用 **Tiering（分层管理）**：域管理员账户禁止登录工作站/成员服务器；保护特权组并监控其变更。
- 清理过期/僵尸账户与计算机对象。

## 4. 网络与防火墙

- **Windows Defender Firewall** 三配置文件全部开启，入站默认拒绝。
- **限制 RDP**：启用 NLA、限定至 VPN/已知 IP、强凭据 + MFA、改默认端口需谨慎（不如网络层限制）。
- **禁用 LLMNR 与 NetBIOS-NS**：阻断名称投毒 / NTLM Relay（Responder 类攻击）。
- **强制 SMB 签名**：Windows 11 24H2 专业版/企业版默认双向强制；Windows Server 2025 默认仅出站强制，需自行补"入站强制"。
- **禁用 SMBv1**：历史蠕虫（EternalBlue/WannaCry）利用面，必须关闭。
- **审计并淘汰 NTLM**：NTLMv1 已在 Windows 11 24H2 / Server 2025 移除，各版本 NTLM 均进入弃用；优先 Kerberos。

## 5. 服务与功能削减

- 关闭非必要服务与 Windows 功能（如远程注册表、遥测等非业务必需项）。
- **禁用 AutoRun / AutoPlay**，阻断 U 盘自动执行。
- **来自互联网的 Office 宏默认禁用**（或要求签名）；Mark of the Web（MoTW）机制对下载文件施加 SmartScreen / 宏拦截。
- **移除 PowerShell 2.0**（Windows 11 24H2 / Server 2025 已默认移除），并**启用 PowerShell 日志（Script Block Logging / Module Logging）**。

## 6. 终端防护（Defender 体系）

- **Microsoft Defender Antivirus** 开启实时保护 + 云交付保护；PUA 保护设为 Block；网络保护 Block 模式；每日快速扫描 + 每周全盘扫描。
- **Attack Surface Reduction（ASR）规则**：先用 **Audit 模式跑 2–4 周**识别误报，再切 Block。高频规则示例：
  - 阻止 Office 创建子进程
  - 阻止从 lsass.exe 窃取凭据
  - 阻止可执行内容来自邮件/Webmail
  - 阻止 JavaScript/VBScript 启动下载内容
  - 高级防勒索（Use advanced protection against ransomware）
- **Credential Guard / LSA 保护**：隔离 LSASS 中的凭据，防 Mimikatz 类读取。
- **BitLocker 全盘加密**：OS 盘 XTS-AES 256-bit，固定数据盘与可移动盘按要求启用；恢复密钥备份至 Entra ID/Azure AD。

## 7. 日志与审计

- 启用**高级审计策略**：登录/注销、账户管理、进程创建等；**开启命令行审计（Event ID 4688）**——溯源 APT / 恶意 PowerShell 的关键。
- 部署 **Sysmon** 获取更丰富的端点遥测（进程、网络、文件、注册表）。
- 通过 **WEF（Windows Event Forwarding）/ SIEM** 集中转发日志，使其在被篡改时仍可保留。
- 设置足够的日志大小与保留期（合规常要求 90–180 天）。

## 8. 域环境（AD）加固要点

- **特权账户分层（Tier 0/1/2）**；域管不登录普通主机。
- 监控并保护**特权组**变更；定期轮换 KRBTGT。
- 关注 **Kerberoasting / AS-REP Roasting** 痕迹（服务账户弱密码、不设 Kerberos 预认证）。
- 用 SCT/CIS-CAT 做**评分化基线核查**，对偏差出具整改项。

## 9. 验证与持续合规

- 用 **Microsoft Security Compliance Toolkit（SCT）** 导出/导入 GPO 基线，或 **CIS-CAT** 做评分扫描，得到具体整改清单。
- 对每台新机采用"黄金镜像（Golden Image）"预置基线；镜像按周期（如每月）重建以追平补丁与基准更新。
- **先实验室后生产**：在镜像生产角色的测试机应用基线 → 跑业务流验证 → 按 IT→试点→推广分批灰度；保留回滚路径。
- **例外登记**：无法落地的项记录"基准版本+条目号、影响系统、业务理由、补偿控制、风险责任人、复核/过期日期"，并在扫描工具中设为已知例外，避免噪声淹没真实回归。

## 10. 实操速查（PowerShell 片段）

```powershell
# 查看当前账户锁定策略（需管理员）
secedit /export /cfg C:\temp\secpol.cfg /areas SECURITYPOLICY
Select-String -Path C:\temp\secpol.cfg -Pattern "LockoutThreshold|PasswordLength"

# 用 SCT 把基线 GPO 导入 AD（示例，需先解压基线包）
# Baseline-ADImport.ps1 -Path ".\Windows Server 2025 Security Baseline\GPOs"

# 验证防火墙三配置文件状态
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction

# 关闭 SMBv1
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart

# 禁用 LLMNR / NetBIOS 通过组策略或注册表（示例注册表项）
# HKLM\Software\Policies\Microsoft\Windows\DNSClient -> EnableMulticast=0
```

## 参考来源

- Microsoft Learn — 指定服务器及客户端端点的安全基线（含 SCT / OSConfig 说明）：https://learn.microsoft.com/zh-cn/training/modules/design-solutions-securing-server-client-endpoints/6-specify-security-baselines-server-client-endpoints
- Prajwal Desai — Windows Server 2025 Security Baseline (v2506) Released（SCT 包内容与变更）：https://www.prajwaldesai.com/windows-server-2025-security-baseline/
- CIS Benchmark Hardening for Windows 11（L1/L2 对照、密码/Defender/ASR 建议值）：https://diakite.be/blog/posts/cis-benchmark-windows11
- Cybersecurity101 — Windows Hardening Checklist Cheat Sheet（综合加固清单）：https://cybersecurity101.net/cheatsheets/windows-hardening
- Radical Security — System Hardening With CIS Benchmarks（GPO 分批、漂移监控、例外登记方法论）：https://radicalsec.net/blog/cis-benchmarks-system-hardening.html


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
