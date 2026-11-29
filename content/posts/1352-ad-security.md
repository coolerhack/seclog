---
id: 1352
title: Windows AD 安全（攻击与防御）
date: 2026-10-29
tags: [工具实战, AD域, 2026]
status: published
author: K4
cover: null
---

> Active Directory（AD）是企业身份与访问管理的核心，也是攻击者夺取域控（Domain Admin）的必经之地。绝大多数勒索软件与 APT 的"最终目标"都是域管。本笔记从架构出发，梳理高频攻击技术（含 MITRE ATT&CK 技术 ID）与对应的加固/检测要点，作为红蓝双方的共同参考。攻击技术细节建议配合本库 `02-红队作战/红队攻击/ad域渗透.md` 与 `09-知识库/知识库/速查表/AD 攻击命令 (impacket, bloodhound等).md` 使用。

## 一、AD 核心架构（先懂结构才懂攻击面）

| 组件 | 作用 |
|---|---|
| 域控制器 DC | 存储目录数据库（NTDS.dit），处理认证与策略下发，**属于 Tier 0** |
| 域 / 林 Domain / Forest | 信任边界；林是最高容器，域间可建信任关系 |
| OU | 组织单位，用于委派管理与 GPO 链接 |
| GPO | 组策略，集中下发安全配置，**可被滥用实现持久化** |
| FSMO 角色 | 5 种单主操作角色（如 Schema/RID/PDC 等） |
| 信任 Trust | 域/林间认证通道，可能被利用横向 |
| AD CS | 证书服务，错误模板配置可造成提权（ESC1–ESC15） |
| KRBTGT | 签发 Kerberos 票据的账号，其哈希失窃即黄金票据 |

## 二、高频攻击技术与 ATT&CK 映射

| 攻击技术 | 说明 | MITRE ATT&CK |
|---|---|---|
| **Kerberoasting** | 请求有 SPN 的服务票据（TGS），离线爆破服务账号明文密码；弱口令 + RC4 加密最危险 | T1558.003 |
| **AS-REP Roasting** | 针对关闭 Kerberos 预认证（`DONT_REQ_PREAUTH`）的账号，直接获取可离线破解的 AS-REP | T1558.004 |
| **DCSync** | 利用目录复制权限（DS-Replication-Get-Changes）模拟 DC 拉取任意用户哈希，含 KRBTGT | T1003.006 |
| **Golden Ticket** | 用 KRBTGT 哈希伪造任意 TGT，获得域内任意访问且持久隐蔽 | T1558.001 |
| **Silver Ticket** | 用服务账号哈希伪造特定服务的 ST，针对性持久化 | T1558.002 |
| **Pass-the-Hash / Ticket** | 用哈希或票据而非明文密码横向移动 | T1550.002 / T1550.003 |
| **LLMNR/NBT-NS 投毒 + NTLM Relay** | 抢占内网名称解析，诱骗受害者向攻击者认证并中继到 SMB/LDAP 提权 | T1557.001 |
| **强制认证 Forced Auth** | PetitPotam / PrinterBug 等迫使 DC 向攻击者发起 NTLM 认证（配合 Relay 至 AD CS） | T1187 |
| **无约束委派 Unconstrained Delegation** | 服务缓存用户 TGT，失陷后可提取并冒充任意用户（含域管） | — |
| **AD CS 滥用** | 错误证书模板（ESC1–ESC8 等）可申请他人身份证书，等价于提权 | — |
| **攻击路径 / ACL 滥用** | BloodHound 发现的最短提权路径；AdminSDHolder、DCSync 权限、影子管理员等 | — |
| **GPO 滥用** | 修改 GPO 实现批量下发后门/计划任务（如 7045/4698 事件） | — |

> 红队要点：开局先做信息收集（ldapsearch / PowerView / BloodHound），识别 Kerberoastable 账号、无约束委派主机、危险 ACL 与 AD CS 模板；以 gMSA、AES 加密、预认证开启的账号为低优先目标。

## 三、防御与加固（蓝队视角，按优先级）

### 1. 分层管理模型（Tier Model / Enterprise Access Model）
将资产分为三层，**凭证绝不跨层暴露**：
- **Tier 0（控制平面）**：域控、AD CS、Entra Connect、备份/PAM；管理员**绝不在** Tier 1/2 机器上登录。
- **Tier 1（服务器/应用平面）**：业务服务器、数据库。
- **Tier 2（工作站/用户平面）**：普通用户终端。
- 通过 GPO 拒绝跨层登录；Tier 0 操作使用专用 **PAW（特权访问工作站）**。

### 2. 凭证与账号卫生
- **Domain Admins** 控制在个位数；Enterprise/Schema Admins 默认清空；服务账号不得入特权组。
- 部署 **Windows LAPS** 为每台机器本地管理员生成唯一随机口令。
- 服务账号优先用 **gMSA/dMSA**（自动轮转 120 位口令，不可交互登录），否则用 ≥25 位随机口令 + AES。
- 特权账号加入 **Protected Users** 组，并勾选"敏感账户，不能被委派"。

### 3. 协议加固（阻断中继与降级）
- 全域**禁用 NTLMv1**，逐步削减 NTLMv2；强制 **SMB 签名**、**LDAP 签名 + 通道绑定（Channel Binding）**。
- 通过 GPO **禁用 LLMNR、NBT-NS、mDNS**，分割广播域。
- 强制 **AES**（msDS-SupportedEncryptionTypes），**禁用 RC4/DES**；开启 Kerberos Armoring（FAST）。
- **所有账号开启 Kerberos 预认证**（消除 AS-REP Roasting）。

### 4. 委派与 KRBTGT
- 移除非 DC 的**无约束委派**；约束委派/RBCD 配置须登记并定期复核。
- 将 `ms-DS-MachineAccountQuota` 设为 **0**（防止普通用户加机器账号用于资源委派攻击）。
- **定期双重置 KRBTGT 密码**（间隔 ≥24h，待复制完成），失陷后必做；180 天为基线。

### 5. AD CS 与 ACL 审计
- 审计全部证书模板（ESC1–ESC15），移除"申请者提供主题"、关闭 `EDITF_ATTRIBUTESUBJECTALTNAME2`（ESC6）、Web 注册启用 EPA 并限制 NTLM（ESC8）；CA 私钥入 HSM，CA 视为 Tier 0。
- 基线化并监控 **AdminSDHolder**；审计域根对象上的 DCSync 权限、重置密码/修改成员/WriteDACL 等危险 ACL；清理 `adminCount=1` 的陈旧账号。

### 6. 监控与检测（ITDR）
集中身份日志到 SIEM，重点事件：
- 4768（TGT 请求）、4769（TGS 请求，关注 RC4 类型与异常高频请求 → Kerberoasting）
- 4662（带复制 GUID 的非 DC 操作 → DCSync）
- 4728/4732/4756（特权组成员变更）、5136（目录对象 ACL 修改）
- 4720/4738（账号创建/修改）、7045/4698（服务/计划任务安装）
- 部署 **Microsoft Defender for Identity** 传感器做行为检测；定期跑 **BloodHound / PingCastle** 主动发现攻击路径并修复。
- 权威政府参考：CISA/NSA《Detecting and Mitigating Active Directory Compromises》(2024)，将同类技术映射到优先级缓解措施。

## 四、常用工具速查

| 用途 | 工具 |
|---|---|
| 攻击路径图谱 | BloodHound / SharpHound / bloodhound-python |
| LDAP/SMB 枚举 | PowerView、ldapsearch、enum4linux-ng、NetExec(nxc) |
| Kerberos 滥用 | Rubeus、Impacket（GetUserSPNs/GetNPUsers/getST/ticketer）、kerbrute |
| 中继/强制认证 | Impacket ntlmrelayx、Responder、PetitPotam、Coercer |
| AD CS | Certipy、Certify |
| 凭证dump | Impacket secretsdump、Mimikatz |
| 防御/评估 | Defender for Identity、PingCastle、Purple Knight、BloodHound |

## 参考来源

- Microsoft《如何预防横向移动（Tier Model / PAW）》：<https://www.microsoft.com/en-us/security/blog/2022/10/26/how-to-prevent-lateral-movement-attacks-using-microsoft-365-defender>
- Microsoft《缓解 Kerberoasting 指南》(2024)：<https://www.microsoft.com/en-us/security/blog/2024/10/11/microsofts-guidance-to-help-mitigate-kerberoasting>
- Microsoft《2025 AD DS 关键威胁缓解指南》（无约束委派、Golden Ticket、KRBTGT）：<https://www.microsoft.com/en-us/windows-server/blog/2025/12/09/microsofts-guidance-to-help-mitigate-critical-threats-to-active-directory-domain-services-in-2025>
- Active Directory Security Checklist（Forestall，整合 Microsoft/CISA/NSA 建议）：<https://forestall.io/identity-glossary/active-directory-security-checklist-for-beginners>
- AD 架构与纵深防御（Isosecu）：<https://isosecu.com/blog/understanding-active-directory>
- AD 与 Entra ID 加固指南（NHIM）：<https://nhimg.org/active-directory-entra-id-hardening-guide>
- AD Attack & Defense 实战（含事件 ID 与工具）：<https://martian1337.gitbook.io/notes/training-and-career/platforms/offensive-security/active-directory-attack-and-defense-hands-on>
- MITRE ATT&CK Enterprise（技术 ID 参照）：<https://attack.mitre.org/>
- ADSecurity.org（Sean Metcalf）：<https://adsecurity.org/>


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
