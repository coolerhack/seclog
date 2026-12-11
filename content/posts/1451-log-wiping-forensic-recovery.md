---
id: 1451
title: 日志被清除后的痕迹恢复：从"一片空白"里重建时间线
date: 2026-12-11
tags: [应急响应, 取证, 日志恢复, 2026]
status: published
author: K4
cover: null
---

攻击者入侵后的标准动作之一就是清除日志：`>& /var/log/auth.log`、`: > access.log`、`wevtutil cl System`、删除 journal、清空 shell history。当你接手一台"日志一片空白"的主机时，并不意味着无迹可查——**清除动作本身会留下副作用**，而系统中往往存在多份相互印证的旁路记录。本文给出一套在授权主机上可照着执行的痕迹恢复流程：先保住易失证据，再从文件层、进程层、系统日志层与外部旁路四条线重建时间线。所有操作针对你自己拥有或已获书面授权的系统；相关技术仅用于**授权环境下的防御验证**。

## 0x00 引言：日志被清不等于证据消失

面对被清空的日志，常见错误是直接放弃或重装系统。实际上可用信息往往来自：

- 仍被进程持有（deleted 但打开中）的日志文件句柄；
- 日志轮转留下的历史副本（`.1`、`.gz`）与未同步的 journal；
- 文件系统层残留与备份/快照；
- 外部旁路：SIEM 集中日志、WAF/反向代理、堡垒机、云审计、EDR 遥测、NetFlow。

处置顺序：**冻结现场 → 固定易失数据 → 检查残留句柄与副本 → 外部旁路交叉印证 → 重建时间线**。

## 0x01 原理/背景：不同清除方式留下不同痕迹

| 清除方式 | 直接后果 | 可用旁路 |
| --- | --- | --- |
| `> file` 截断 | 文件内容清空，但 inode 仍在、句柄可能仍被持有 | 打开中的 fd、journal、轮转副本 |
| `rm file` 删除 | 目录项消失，数据块可能仍在 | `/proc/<pid>/fd`、extundelete/取证镜像 |
| `shred` 覆写 | 原文件被覆写 | 轮转副本、外部集中日志、备份 |
| `journalctl --vacuum` / 清空 journal | 系统 journal 被删 | 远端 journald、审计日志、旧 journal 文件残片 |
| `wevtutil cl`（Windows） | 事件日志清空 | EVTX 备份/转发、USN 日志、Sysmon、ETW |
| `history -c` / 删 `.bash_history` | shell 历史消失 | 进程列表、审计日志、其他用户历史、终端记录 |

核心原理：**单一日志源可被清除，但攻击者往往只清了他知道的那几份**，跨源关联是恢复的关键。

## 0x02 环境或前置条件

- 一台你负责的、疑似日志被清除的主机（本文以 Linux 为主，附 Windows 命令）。
- root / sudo 权限，能读取 `/proc`、文件系统原始块与外部日志平台。
- 一块空间足够的取证目录（不要放在被调查分区的待恢复区域）。
- 有外部日志/SIEM/备份访问权限则效果最佳；没有就依赖本地残留。
- 关键原则：**先固定易失证据，不要重启**（重启会丢失内存中的句柄与网络连接）。

```bash
# 建立只读取证目录并固定易失数据
IR=/tmp/ir-log-$(date +%F); sudo mkdir -p "$IR"
sudo ps auxf > "$IR/ps.txt"
sudo ss -lntup > "$IR/ss.txt"
sudo lsof -nP -iTCP > "$IR/lsof-tcp.txt"
sudo last -a > "$IR/last.txt" 2>/dev/null
sudo date -u > "$IR/utc.txt"
# 对磁盘做只读镜像（条件允许时，优先在离线环境做）
# sudo dd if=/dev/sdX of=/mnt/evidence/disk.img bs=4M status=progress conv=noerror,sync
```

## 0x03 分步实操

### 步骤 1：找回"被删除但仍被打开"的日志

```bash
# 列出已被删除但仍被进程持有句柄的文件（标记 (deleted)）
sudo lsof +L1 2>/dev/null | grep -iE 'deleted|log' | head -50

# 直接从 /proc 的 fd 恢复：先定位持有者
sudo ls -l /proc/*/fd 2>/dev/null | grep -i 'deleted' | grep -iE 'log|auth|messages' | head -30

# 示例：若 PID 1234 的 fd 5 指向已删除的 auth.log，可复制到取证目录
# sudo cp /proc/1234/fd/5 /tmp/ir-log-$(date +%F)/auth.log.recovered
```

### 步骤 2：搜集轮转副本与未同步 journal

```bash
# 日志轮转历史副本（含压缩归档）
sudo find /var/log -type f \( -name '*.1' -o -name '*.gz' -o -name '*.old' -o -name '*~' \) \
  -printf '%TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null | sort | tail -60

# 解压后检索关键事件
sudo zgrep -iE 'Accepted|Failed|sudo|session opened|invalid user' /var/log/auth.log*.gz 2>/dev/null | tail -50

# journald：检查是否还有旧归档文件，以及运行时 journal
sudo ls -la /var/log/journal/*/ 2>/dev/null | head -40
sudo journalctl --list-boards 2>/dev/null | tail -20
sudo journalctl --verify 2>/dev/null | tail -20

# 若 journal 被 vacuum，检查是否转发到远端（/etc/systemd/journal-upload.conf.d/）
grep -riE 'Remote|Upload|NULL' /etc/systemd/journald.conf /etc/systemd/journal-upload.conf.d/ 2>/dev/null | head -20
```

### 步骤 3：文件系统层与审计旁路

```bash
# 检查文件时间异常：日志目录里 ctime 与 mtime 不一致的文件（清除会更新 ctime）
sudo find /var/log -type f -printf '%TY-%Tm-%Td %TH:%TM|%CY-%Cm-%Cd %CH:%CM %p\n' 2>/dev/null \
  | awk -F'|' '{split($1,m," ");split($2,c," ");if(m[1]!=c[1])print}' | head -40

# ext 文件系统：尝试恢复已删除文件（仅在离线镜像上操作，勿写回原盘）
# sudo debugfs -R 'ls -d /var/log' /dev/sdX 2>/dev/null
# sudo extundelete /dev/sdX --restore-file /var/log/auth.log --output-dir /mnt/recover

# Linux auditd 是否独立留存（常被攻击者忽略）
sudo ls -la /var/log/audit/ 2>/dev/null
sudo ausearch -m USER_LOGIN,USER_AUTH,EXECVE -ts recent 2>/dev/null | tail -40
```

Windows 侧对应命令（在授权主机执行）：

```powershell
# 查看事件日志清除事件（Event ID 1102 = 安全日志被清除）
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102} -MaxEvents 20 |
  Select-Object TimeCreated, Id, ProviderName, Message | Format-List

# Sysmon 日志独立留存与转发的证据
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 20 |
  Select-Object TimeCreated, Id | Format-Table

# USN 日志中近期文件变动（需 fsutil 启用）
fsutil usn readjournal C: csv | Select-Object -Last 40
```

### 步骤 4：外部旁路交叉印证（最关键）

```bash
# 1) 集中式日志/SIEM：查询该主机被清除时间段前后的记录
#    （按你所在平台语法，示例为通用思路）
#    host:<target> AND (ssh OR sudo OR exec) AND timestamp:[<t1> TO <t2>]

# 2) 堡垒机/跳板机登录记录
sudo grep -iE '<目标主机名|IP>' /var/log/bastion/*.log 2>/dev/null | tail -40

# 3) 反向代理/WAF 访问日志（Web 入口行为）
sudo grep -iE '<目标IP>' /var/log/nginx/access.log 2>/dev/null | tail -40

# 4) 云审计（若为主机在云上）
#    AWS CloudTrail / Azure Activity Log / 阿里云 ActionTrail 查询该实例相关 API 调用

# 5) 网络连接遥测：NetFlow / EDR 记录的外联
sudo grep -iE '<目标IP>' /var/log/netflow/*.log 2>/dev/null | tail -40
```

### 步骤 5：重建时间线

把各来源的事件按 UTC 对齐，形成统一时间线（示例格式）：

```text
2026-12-11T03:12:08Z  [堡垒机]  用户 admin 从 203.0.113.7 登录目标主机
2026-12-11T03:14:51Z  [SIEM/ssh]  Failed password for root ...（暴力尝试 23 次）
2026-12-11T03:16:02Z  [EDR]       进程 /bin/sh 由 sshd 派生，执行 curl 外联
2026-12-11T03:18:40Z  [WAF]       目标主机向 198.51.100.23 发起异常 POST
2026-12-11T03:20:11Z  [审计旁路]  auth.log ctime 变更 —— 日志被清除时点
```

时间线的价值在于回答"何时进入、如何进入、做了什么、 clearance 前后差异"，为根因与影响面判断提供依据。

## 0x04 检测与防御规则

**检测"日志被清除"这一动作本身**，应作为高优先级告警：

```yaml
title: Security Log Cleared (Potential Anti-Forensics)
id: 3c4d5e6f-1451-4a22-9b33-000000001451
status: experimental
logsource:
  product: linux
detection:
  selection:
    Image|endswith:
      - '/truncate'
      - '/shred'
    CommandLine|contains:
      - '/var/log/'
      - 'auth.log'
      - 'messages'
  condition: selection
falsepositives:
  - 正常的 logrotate（需白名单其进程与路径）
level: high
```

Windows 侧检测安全日志清除：Event ID **1102**（Security 日志被清除）与 **104**（日志服务关闭），应实时转发到 SIEM 并告警。

**长期防御**：

- 日志**实时集中化**到本地之外（SIEM/日志服务器），本地清除不影响已转发副本；
- 开启 auditd 并配置 `auditctl -w /var/log -p wa` 监控日志目录写入；
- journald 配置远端上传（`systemd-journal-upload`）；
- 关键主机启用不可变/只追加（WORM）日志存储；
- 定期备份日志并校验完整性（哈希链）。

## 0x05 常见坑

1. **接手后立刻重启**：丢失内存中的 deleted 句柄与连接表，破坏易失证据；
2. **在原盘上做恢复写入**：`extundelete` 等工具写回原分区会覆盖待恢复数据，务必在镜像上操作；
3. **只信本地日志**：已被清除，必须依赖集中日志/EDR/堡垒机等外部源；
4. **忽略时间戳可信度**：`touch -r` 可伪造 mtime，注意 ctime 与外部源的 UTC 对齐；
5. **忘记 Windows 旁路**：事件日志被清但 USN 日志、Sysmon、ETW、转发日志可能仍在；
6. **看得见恢复不了就宣布无证据**：应保留镜像交由专业取证，避免过早下结论；
7. **恢复后不加固**：若不建立集中日志与清除告警，下次仍会被"一清了之"。

## 0x06 参考

- NIST SP 800-61 Rev.2 事件处理指南：<https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf>
- NIST SP 800-86（数字取证指南）：<https://csrc.nist.gov/publications/detail/sp/800-86/final>
- SANS 日志与取证资源：<https://www.sans.org/security-resources/>
- MITRE ATT&CK T1070（Indicator Removal on Host）：<https://attack.mitre.org/techniques/T1070/>
- systemd journald 文档：<https://www.freedesktop.org/software/systemd/man/journald.conf.html>

## 0x07 授权声明

本文所有排查命令、检测规则与恢复步骤，仅用于你自己拥有或已获得明确书面授权的系统上的防御验证与取证响应。请勿对未授权主机执行文件恢复、句柄读取或日志操作；所有技术细节旨在帮助防守方在事件中发现与保全证据，不构成攻击指引。若涉及可能违法的安全事件，应保留证据并按法规向相关部门报告。
