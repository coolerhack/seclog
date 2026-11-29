---
id: 1351
title: SSH 远程连接安全加固配置
date: 2025-04-16
tags: [检测运营, SSH, 2026]
status: published
author: K4
cover: null
---

 FTP、Telnet 用明文传输，容易被中间人窃听；SSH 加密传输解决了这个问题，但它自身也有弱口令、版本泄露、root 直登等风险。SSH 是服务器的"大门"，加固优先级最高。本文给出一套可落地的配置。

> 本文为防御/运维导向，所有操作仅限你有权管理的系统。

## 0x01 配置文件位置

```bash
# 服务端配置
/etc/ssh/sshd_config

# 改之前先备份
cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak

# 改完检查语法并重启
sshd -t
systemctl restart sshd      # 注意是 sshd 不是 ssh.server
```

**警告**：改 SSH 配置前务必保留一个已登录的会话，防止配置错误把自己锁在外面。

## 0x02 修改默认端口

```bash
# /etc/ssh/sshd_config
Port 2222
```

改完重启，并在防火墙放行新端口：
```bash
firewall-cmd --permanent --add-port=2222/tcp
firewall-cmd --reload
systemctl restart sshd
```

**说明**：改端口只是减少自动化扫描噪音（"隐蔽安全"），不能替代强密码和密钥。

## 0x03 隐藏版本指纹

```nginx
# /etc/ssh/sshd_config
DebianBanner no
```

原文提到的 `sed -i 's/OpenSSH_8.2p1/welcome_O.OpO/g' /usr/sbin/sshd` 是**危险操作**——直接改二进制可能导致 sshd 异常，不推荐。正确做法是：
1. 用 `DebianBanner no` 隐藏 Debian 特有横幅
2. 编译时定制版本字符串（高级）
3. 保持 OpenSSH 及时更新，比隐藏版本更重要

## 0x04 禁止 root 直登

```bash
# /etc/ssh/sshd_config
PermitRootLogin no
```

先用普通用户登录再 `su`/`sudo` 提权。这是公网服务器必做项。

## 0x05 强制密钥登录、禁用密码

```bash
# /etc/ssh/sshd_config
PubkeyAuthentication yes
PasswordAuthentication no
PermitEmptyPasswords no
```

客户端生成密钥：
```bash
ssh-keygen -t ed25519 -C "your-email"
ssh-copy-id -p 2222 user@server
```

## 0x06 限制登录失败次数

原文用 `pam_tally2`，但新版系统已弃用，改用 `pam_faillock`：

```bash
# /etc/security/faillock.conf
deny = 3
unlock_time = 60
even_deny_root
root_unlock_time = 60
```

或在 `/etc/pam.d/sshd` 顶部加：
```pam
auth required pam_faillock.so preauth deny=3 unlock_time=60
auth [default=die] pam_faillock.so authfail deny=3 unlock_time=60
account required pam_faillock.so
```

查看锁定状态：
```bash
faillock --user <用户名>
faillock --user <用户名> --reset    # 解锁
```

## 0x07 其它推荐配置

```bash
# /etc/ssh/sshd_config
MaxAuthTries 3              # 单次连接最多尝试 3 次
LoginGraceTime 30           # 登录超时 30 秒
AllowUsers alice bob        # 白名单用户
# 或 AllowGroups sshusers
X11Forwarding no
PermitTunnel no
ClientAliveInterval 300     # 心跳检测
ClientAliveCountMax 2
```

配合 fail2ban 自动封禁：
```bash
apt install fail2ban
# /etc/fail2ban/jail.local
[sshd]
enabled = true
port = 2222
maxretry = 3
bantime = 3600
```

## 0x08 完整加固配置模板

```bash
Port 2222
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
DebianBanner no
AllowUsers alice bob
```

应用：
```bash
sshd -t && systemctl restart sshd
```

## 0x09 检测与验证

```bash
# 检查当前生效配置
sshd -T | grep -E 'port|permitrootlogin|passwordauthentication|maxauthtries'

# 从另一台机器测试
ssh -p 2222 user@server

# 查看登录失败记录
grep 'Failed password' /var/log/auth.log | tail -20
```

## 0x0A 常见坑

1. **没留会话就重启**：配置错误把自己锁在外面
2. **只改配置没放行防火墙**：新端口连不上
3. **禁用密码前没配好密钥**：直接把自己锁死
4. **用 sed 改 sshd 二进制**：可能破坏程序，不推荐
5. **pam_tally2 在新版系统不存在**：用 pam_faillock 替代

## 0x0B 小结

SSH 加固优先级：**禁 root 直登 → 密钥替代密码 → 限制尝试次数 → 改端口降噪 → 隐藏指纹**。核心是"认证强 + 暴露面小 + 有封禁"，改端口只是辅助。任何配置变更都要先留一个活跃会话兜底。

## 0x0C 参考

- OpenSSH 官方手册：https://www.openssh.com/manual.html
- CIS SSH 加固基线：https://www.cisecurity.org/cis-benchmarks/

> 本文用于服务器安全加固实践。所有操作请在你有权管理的系统上进行。
