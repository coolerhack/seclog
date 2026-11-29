---
id: 1351
title: 远程连接安全配置（ssh）
date: 2025-04-16
tags: [检测运营, SSH, 2026]
status: published
author: K4
cover: null
---

常规的远程连接传输，比如ftp，telnet，都是通过明文传输，容易受到中间人攻击

常用的ssh远程协议，ssh的数据传输是加密的，可以防止会话被窃取。

但是某种程度上，ssh容易受到弱口令等攻击

# 1、修改隐藏默认端口

通过配置文件sshd_config，可以修改默认的端口号，重启ssh可以生效

systemctl restart ssh.server

同时我们为了防止被一些侦测工具探测出端口指纹，我们可以修改配置文件，增加DebianBanner no这一行，可以隐藏ssh携带系统的版本信息。

使用sed -i命令可以清除指纹信息

sed -i 's/OpenSSH_8.2p1/welcome_O.OpO/g' /usr/sbin/sshd



# 2、禁止特权用户登录

其实也就是禁止root用户远程登录，公网服务器加固需要

只需要将配置文件中的PermitRootLogin设置为no重启ssh服务即可

# 3、限制尝试登录次数

通过修改/etc/pam.d目录下的login和sshd文件，增加ssh服务非法登录次数限制

在login中增加一行

auth required pam_tally2.so onerr=fail deny=3 unlock_time=30 even_deny_root root_unlock_time=30



even_deny_root：限制root用户

deny：限制用户登录尝试次数

unlock_time：限制普通用户登录锁定时间

root_unlock_time：设定root用户锁定时间


在sshd文件中添加

auth required pam_tally2.so onerr=fail deny=3 unlock_time=60 even_deny_root root_unlock_time=60

和

account    required     pam_tally2.so


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
