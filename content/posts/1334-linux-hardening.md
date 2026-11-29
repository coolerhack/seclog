---
id: 1334
title: Linux 系统安全加固基线
date: 2026-10-24
tags: [检测运营, Linux加固, 2026]
status: published
author: K4
cover: null
---

> 适用对象：暴露在公网的 Linux 服务器（Debian/Ubuntu、RHEL/AlmaLinux/Rocky/CentOS）。
> 基线依据：CIS Benchmark（互联网安全中心基准）、OpenSCAP、STIG 及主流 2025 运维实践。
> 核心思想：**纵深防御（defense in depth）**——没有单一工具能保护系统，需多层叠加。

## 1. 基线总览（CIS Level 1 速查）

| 控制域 | 关键动作 |
|---|---|
| 账号与认证 | 禁用 root 直登、仅密钥登录、强密码策略 |
| 远程访问 | SSH 加固（改端口/禁密/ fail2ban / 2FA） |
| 网络 | 默认拒绝入站（UFW / firewalld / nftables） |
| 内核 | sysctl 加固（IP 伪造、SYN、ASLR） |
| 强制访问控制 | SELinux（RHEL 系）或 AppArmor（Debian 系）开启强制模式 |
| 文件系统 | /tmp 等挂载 noexec,nosuid,nodev；禁用无用文件系统 |
| 审计与扫描 | auditd、Lynis、OpenSCAP 定期评估 |
| 补丁管理 | 自动安全更新（unattended-upgrades / dnf-automatic） |
| 备份 | 加密、异地、版本化、定期恢复演练 |

## 2. 账号与认证

```bash
# 创建非 root 管理员
adduser sysadmin
usermod -aG sudo sysadmin   # Debian/Ubuntu
# RHEL 系用 wheel 组：usermod -aG wheel sysadmin
```

- 设置密码复杂度（`/etc/security/pwquality.conf`）：`minlen=12`、`dcredit`、`ucredit`、`lcredit`、`ocredit`。
- 锁定长期不活跃账号、设置密码过期策略。
- 限制 `su`/`sudo` 权限到特定组。

## 3. SSH 加固（默认入口必须优先处理）

编辑 `/etc/ssh/sshd_config`：

```ini
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
Port 2222                      # 改非标端口，减少扫描噪声（非替代真实加固）
# ChallengeResponseAuthentication yes   # 启用 2FA 时
```

```bash
# 本地生成 ED25519 密钥（推荐，优于 RSA）
ssh-keygen -t ed25519 -C "your_email@example.com"
ssh-copy-id sysadmin@server_ip
systemctl restart ssh
# ⚠️ 改配置前务必开第二个会话测试，避免把自己锁在外面
```

- **2FA（可选但强烈推荐）**：Google Authenticator / Duo PAM 模块，`/etc/pam.d/sshd` 加 `auth required pam_google_authenticator.so`。
- 固定来源 IP 时可用 UFW 限制 SSH 仅放行特定 IP。

## 4. 防火墙：默认拒绝入站

**UFW（Debian/Ubuntu）**
```bash
ufw default deny incoming
ufw default allow outgoing
ufw allow 2222/tcp          # 你改过的 SSH 端口
ufw allow 443/tcp
ufw enable
# 仅放行固定 IP：ufw allow from 203.0.113.10 to any port 2222 proto tcp
```

**firewalld（RHEL/AlmaLinux/Rocky）**
```bash
systemctl enable --now firewalld
firewall-cmd --permanent --add-service=ssh
firewall-cmd --reload
```

- 不用的端口立即关闭；可选记录丢弃包以增进可见性。
- 不用 IPv6 时可整体阻断。

## 5. Fail2Ban：暴力破解动态封禁

```bash
apt install fail2ban -y      # 或 dnf install fail2ban
```

`/etc/fail2ban/jail.local`：
```ini
[sshd]
enabled = true
port = 2222
filter = sshd
logpath = /var/log/auth.log
maxretry = 5
bantime = 3600
findtime = 10m
```
```bash
systemctl enable --now fail2ban
fail2ban-client status sshd
```

## 6. 内核加固（sysctl）

`/etc/sysctl.d/99-hardening.conf`：
```ini
kernel.kptr_restrict = 2
kernel.sysrq = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.tcp_synack_retries = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.log_martians = 1
kernel.randomize_va_space = 2   # ASLR
```
```bash
sysctl --system
```

## 7. 强制访问控制（MAC）

- **RHEL 系 → SELinux**：保持 `Enforcing` 模式（`getenforce` 应为 Enforcing），服务需逐一适配策略。
- **Debian 系 → AppArmor**：默认启用，确认运行正常。
- MAC 在即使服务被攻破时也能大幅限制损害范围（最小权限）。

## 8. 文件系统安全

- 独立分区：`/var`、`/tmp`、`/home`。
- 安全挂载选项：`/tmp`、`/var/tmp` 使用 `noexec,nosuid,nodev`。
- 禁用无用文件系统（cramfs、hfs、vfat 等）。
- 敏感数据用 LUKS / eCryptfs 加密；用户配磁盘配额。

## 9. 补丁管理与审计

- Debian/Ubuntu：`apt install unattended-upgrades` 启用自动安全更新；`apt list --upgradable` 周检。
- RHEL 系：`dnf install dnf-automatic`，启用仅安全更新（全量自动更新可能破坏生产）。
- 大版本补丁后按需重启，或用 Ubuntu Pro livepatch 热补。

**审计与合规扫描**
```bash
# Lynis（开源安全审计，给分+建议）
apt install lynis && lynis audit system

# OpenSCAP（自动化 CIS/STIG 合规评估）
sudo apt install libopenscap8 scap-security-guide
sudo oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis \
  --results results.xml /usr/share/xml/scap/ssg/content/ssg-ubuntu2004-ds.xml
```
- `auditd` 跟踪 `/etc`、`/var/log`、`/root` 访问；`logrotate` 周轮转压缩。

## 10. 备份与容器隔离

- 工具：`rsync`、`borgbackup`、`restic`，异地 + 版本化 + 加密。
- **每月恢复演练**（校验和验证），否则备份形同虚设。
- 容器：以非 root 运行、只读根、启用 seccomp；systemd 服务用 `ProtectSystem=full`、`ProtectHome=true`、`PrivateTmp=true` 沙箱化。

## 11. 速记清单（上线前逐项核对）

- [ ] 最小 OS 安装
- [ ] 自动安全更新已启用
- [ ] root 直登已禁用
- [ ] SSH 密钥认证已配置（密码已禁）
- [ ] SSH 端口非标 + fail2ban 已配
- [ ] 防火墙默认拒绝入站
- [ ] 入侵检测（fail2ban/Lynis）已部署
- [ ] 集中式日志已配置
- [ ] 定期漏洞扫描
- [ ] CIS/STIG 合规基准已应用
- [ ] MAC（SELinux/AppArmor）已强制
- [ ] 加密自动备份 + 恢复演练
- [ ] 应急响应预案就绪

## 参考来源

- CIS Benchmarks：https://www.cisecurity.org/cis-benchmarks
- PetroSky《Linux VPS Security Checklist—CIS Level 1》：https://petrosky.io/fr/blog/linux-vps-security-checklist-cis
- WeHaveServers《Secure SSH on Ubuntu/Debian (Keys, Fail2Ban, UFW)》：https://wehaveservers.com/blog/linux-sysadmin/how-to-secure-ssh-on-ubuntu-debian-keys-fail2ban-ufw/
- PC-Freak《Harden a Linux Server in 2025》：https://www.pc-freak.net/blog/harden-linux-server-2025-practical-steps-sysadmins/trackback
- Hosting Forums《How to Secure a Linux Server in 2025》：https://www.hosting-forums.com/d/970-how-to-secure-a-linux-server-in-2025
- Networkers Home《Linux Security — Hardening, SELinux, AppArmor》：https://www.networkershome.com/fundamentals/linux/linux-security-hardening-best-practices/
- OpenSCAP：https://www.open-scap.org/


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
