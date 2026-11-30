---
id: 1370
title: Linux auth.log 与 systemd journal 的入侵痕迹排查：从失败登录到提权落地
date: 2026-12-01
tags: [检测运营, 日志分析, Linux, 2026]
status: published
author: K4
cover: null
---

主机被入侵后，最容易被忽略也最不该忽略的证据往往就在 `auth.log` 和 systemd journal 里：SSH 爆破的失败记录、新用户创建、sudo 提权、异常会话、服务被改动——这些动作几乎都会在认证日志里留下痕迹。本文给出一套**照着就能跑**的排查流程：确认日志位置 → 时间线基线 → 爆破识别 → 成功登录甄别 → 提权与账号变更 → 服务与持久化痕迹 → 固化成检测规则。所有命令都在自己的授权主机上执行。相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：为什么先查认证日志

攻击者拿到立足点后，无论横向、提权还是留后门，都绕不开“登录 / 切换身份 / 创建账号 / 改动服务”这几类动作，而它们正是认证与审计日志的核心记录对象。比起翻遍 Web 日志，从 `auth.log` / journal 入手能最快回答三个问题：**有没有爆破、有没有成功登入、登入后干了什么**。

## 0x01 原理/背景：两套日志体系

| 日志源 | 典型路径 | 记录内容 | 备注 |
|--------|----------|----------|------|
| Debian/Ubuntu `auth.log` | `/var/log/auth.log` | sshd、sudo、su、useradd、cron 认证 | 经 rsyslog 写入 |
| RHEL 系 `secure` | `/var/log/secure` | 同上 | 名称不同，字段类似 |
| systemd journal | 二进制，用 `journalctl` 读 | 所有单元日志，含 sshd/sudo/useradd | 与文本日志互补，可能保留更久 |

一个常见误区：只盯 `auth.log`。在纯 journald 环境或日志被轮转/清理后，journal 往往是更完整的那份。两边都要看，且要交叉比对。

## 0x02 环境或前置条件

**权限与合规**：以 root 或具备 sudo 审计权限的账号执行；只排查自己负责的授权主机；日志可能含用户名/IP，输出注意留存与脱敏。

**先定位日志与保留窗口：**

```bash
# 认证日志文件是否存在、多大、覆盖时间
ls -lh /var/log/auth.log* /var/log/secure* 2>/dev/null
head -1 /var/log/auth.log 2>/dev/null; tail -1 /var/log/auth.log 2>/dev/null

# journal 的最早/最新记录，确认覆盖窗口
journalctl --utc -o short-iso | sed -n '1p;$p'

# journal 是否持久化（否则重启即丢）
ls -ld /var/log/journal 2>/dev/null || echo 'journal 仅内存存储，重启后丢失'
```

**做一份只读快照，避免排查过程中日志继续滚动：**

```bash
mkdir -p /tmp/seclog-ir
cp -a /var/log/auth.log* /tmp/seclog-ir/ 2>/dev/null
journalctl --utc -o short-iso > /tmp/seclog-ir/journal.txt
```

## 0x03 分步实操

### 步骤 1：建立时间线基线

```bash
# 每天的认证事件量，找异常尖峰
grep -h '^' /tmp/seclog-ir/auth.log* 2>/dev/null \
  | awk '{print $1" "$2}' | sort | uniq -c | sort -rn | head -20

# 全部 sshd 事件的时间分布（journal 版）
grep -i 'sshd' /tmp/seclog-ir/journal.txt | awk '{print $1}' \
  | cut -dT -f1 | sort | uniq -c | sort -rn | head -20
```

### 步骤 2：识别 SSH 爆破

```bash
# 失败登录次数 Top IP
grep -iE 'Failed password|Invalid user|authentication failure' /tmp/seclog-ir/auth.log* 2>/dev/null \
  | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' \
  | sort | uniq -c | sort -rn | head -20

# 被爆破的用户名 Top
grep -iE 'Invalid user|Failed password for' /tmp/seclog-ir/auth.log* 2>/dev/null \
  | sed -E 's/.*for (invalid user )?([^ ]+).*/\2/' | sort | uniq -c | sort -rn | head -20

# journal 版本（字段名略有差异）
journalctl -u sshd --since '7 days ago' --no-pager 2>/dev/null \
  | grep -iE 'Failed password|Invalid user' | wc -l
```

判定要点：单 IP 短时间失败数十上百次、用户名集中在 root/admin 等，即为爆破。注意区分是自己做的合规扫描还是外部攻击。

### 步骤 3：甄别“爆破之后是否成功登入”

这是最关键的一步——失败很多不可怕，怕的是失败之后紧跟着一次成功。

```bash
# 某来源 IP 的成功登录记录
grep -iE 'Accepted (password|publickey)' /tmp/seclog-ir/auth.log* 2>/dev/null \
  | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -20

# 把某 IP 的失败与成功按时间排在一起看（把 <IP> 换成可疑来源）
IP='<可疑IP>'
grep -F "$IP" /tmp/seclog-ir/auth.log* 2>/dev/null \
  | grep -iE 'Failed password|Accepted password|Accepted publickey' | tail -60

# 成功登录的用户与来源汇总
grep -iE 'Accepted (password|publickey)' /tmp/seclog-ir/auth.log* 2>/dev/null \
  | awk '{for(i=1;i<=NF;i++){if($i=="for")u=$(i+1); if($i=="from")ip=$(i+1)} print u, ip}' \
  | sort | uniq -c | sort -rn | head -30
```

判定：先大量失败、随后“Accepted password”成功，且来源 IP 相同或同段——高度疑似爆破得手，须立即升级处置。

### 步骤 4：排查提权与账号变更

```bash
# sudo 执行记录（关注非运维账号、高危命令）
grep -iE 'sudo:.*COMMAND=' /tmp/seclog-ir/auth.log* 2>/dev/null \
  | grep -vE 'COMMAND=(/usr/bin/)?(less|cat|tail|grep)' | tail -50

# 新增用户 / 修改密码 / 加入高权限组
grep -iE 'useradd|adduser|usermod|passwd|groupadd|gpasswd' /tmp/seclog-ir/auth.log* 2>/dev/null | tail -50

# su 切换与 session 打开
grep -iE 'su:|session opened' /tmp/seclog-ir/auth.log* 2>/dev/null | tail -50
```

看到陌生的 `useradd`、把用户加入 `wheel/sudo`、或非预期账号执行 `sudo -i`，都要视为强信号。

### 步骤 5：服务与持久化痕迹

```bash
# 近期被创建/修改的 systemd unit
find /etc/systemd/system /lib/systemd/system -type f -mtime -7 2>/dev/null | head -30

# 新增的定时任务
for u in root $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | grep -v '^#'; done \
  | grep -v '^$' | head -30

# SSH 授权公钥变动
find /home /root -path '*/.ssh/authorized_keys' -mtime -30 -ls 2>/dev/null
```

## 0x04 检测或防御

**把上面的排查固化成 Sigma 规则（概念示例，字段按 SIEM 调整）：**

```yaml
title: SSH Brute Force Followed by Success
status: experimental
logsource:
  product: linux
  service: sshd
detection:
  fail:
    message|contains: 'Failed password'
  success:
    message|contains: 'Accepted password'
  timeframe: 10m
  condition: fail | count() by src_ip >= 20 | near success by src_ip
level: high
```

**配套防御**：

- 配置 fail2ban 对 SSH 失败登录自动限流（先告警观察，再开阻断，配 `ignoreip` 排除办公出口）；
- 禁用 root 直登、禁用密码登录改用密钥、限制 `AllowUsers`；
- 把日志远程转发到独立的日志服务器，避免本机被攻陷后抹除痕迹；
- 开启 `auditd` 记录账号与权限变更，与认证日志互补。

## 0x05 常见坑

1. **日志已被清理**：入侵者常清 `auth.log` 或删 journal。此时看 `journalctl --verify`、备份日志、以及 `/var/log` 下轮转文件（`auth.log.1`、`auth.log.2.gz`）。
2. **时间不同步**：多台机器 timezone 不一，跨机关联会错位。统一用 UTC 分析（`journalctl --utc`），并核对 NTP。
3. **只看失败不看成功**：失败多不等于失陷；真正的结论在“失败之后有没有成功”。
4. **NAT 出口混淆**：公司 NAT 后大量用户共用一个 IP，成功登录未必是攻击者，要结合账号行为判断。
5. **journal 非持久**：默认配置下 journal 存在 `/run`，重启即丢。应创建 `/var/log/journal` 开启持久化。
6. **密钥登录无“密码失败”前奏**：密钥泄露或私钥被窃的直接登录不会有爆破痕迹，别因“没有 Failed password”就排除失陷。

## 0x06 参考

- `journalctl` 官方文档：https://www.freedesktop.org/software/systemd/man/journalctl.html
- OpenSSH 日志与审计：https://www.openssh.com/manual.html
- fail2ban 文档：https://www.fail2ban.org/wiki/index.php/Main_Page
- Sigma 规则规范：https://sigmahq.io/docs/basics/rules.html
- MITRE ATT&CK Valid Accounts：https://attack.mitre.org/techniques/T1078/

> 授权声明：本文所有技术细节、命令与检测思路仅用于授权环境下的防御验证、资产自查与日志分析。请勿对未授权系统使用。
