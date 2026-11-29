---
id: 1348
title: Linux 系统不安全服务排查与加固
date: 2025-04-18
tags: [检测运营, Linux安全, 2026]
status: published
author: K4
cover: null
---

 Linux 服务器默认会跑一些后台服务，其中不少服务如果暴露在公网或配置不当，就是现成的入侵入口——未授权访问、弱口令、信息泄露。本文讲怎么系统排查这些"不安全服务"，以及如何关闭或加固。

> 本文为防御/运维导向，所有操作仅限你有权管理的系统。

## 0x01 为什么服务暴露是风险

一个服务一旦监听在 `0.0.0.0`，就等于向全网敞开。常见风险：
- **未授权访问**：Redis、Memcached、Zookeeper 默认无认证
- **信息泄露**：SNMP 弱团体字可读内网拓扑
- **远程执行**：Zabbix、Docker API 等有历史 RCE
- **欺骗攻击**：DHCP 服务可被伪造进行中间人

## 0x02 需要重点关注的端口与服务

原文整理了几个"少见但危险"的端口：

```text
67/68    DHCP 服务       劫持欺骗
161      SNMP 服务       破解、搜索内网信息
2181     Zookeeper 服务  未授权访问
8069     Zabbix 服务     远程执行、SQL 注入
11211    Memcache 服务   未授权访问
```

补充一份更全的高危清单：

```text
2375/2376   Docker API      未授权 → 直接控制宿主机
6379        Redis           未授权 → 写 SSH 公钥/计划任务
11211       Memcached       未授权 → 信息泄露/放大攻击
9200/9300   Elasticsearch   未授权 → 数据泄露
27017       MongoDB         未授权 → 数据泄露
102         WebLogic        反序列化 RCE
8080/8081   各类管理后台    弱口令
```

## 0x03 查看当前运行的服务

```bash
# systemd 系统（主流）
systemctl list-units --type=service --state=running
systemctl list-unit-files --type=service | grep enabled

# 老式 sysv（chkconfig）
chkconfig --list

# 看监听端口和对应进程（最关键）
ss -lntp
# 或
netstat -lntp

# 确认某服务是否在运行
ps -aux | grep "服务名"
```

**关键习惯**：先看 `ss -lntp` 的监听地址。绑定 `0.0.0.0` 的高危服务要立刻处理。

## 0x04 关闭不需要的服务

```bash
# 立即停止 + 禁止开机自启
systemctl stop atd.service
systemctl disable atd.service

# 确认已关闭
systemctl status atd.service
ss -lntp | grep atd
```

该关的典型服务：`atd`、`cups`、`postfix`、`rpcbind`、`nfs-server`、`telnet-server`（除非明确需要）。

## 0x05 不能关的服务怎么加固

**Redis**：
```bash
# /etc/redis/redis.conf
bind 127.0.0.1
requirepass <强密码>
protected-mode yes
rename-command CONFIG ""
```

**SNMP**：
```bash
# 改默认团体字 public/private
# /etc/snmp/snmpd.conf
com2sec notConfigUser default <复杂团体字>
# 限制来源 IP
```

**Docker API**：绝不监听 `0.0.0.0:2375`，用 TLS 认证或 Unix socket。

**通用原则**：最小监听地址 + 认证 + 防火墙白名单。

## 0x06 防火墙兜底

即使服务配置有误，防火墙是最后一道防线：

```bash
# 只放行必要端口，默认拒绝入站
iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -s <管理IP> -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# 或用 firewalld
firewall-cmd --permanent --remove-service=mysql
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<IP>" port port="6379" protocol="tcp" accept'
firewall-cmd --reload
```

## 0x07 检测与自查脚本

```bash
#!/bin/bash
echo "=== 公网监听的高危端口 ==="
ss -lntp | grep -E '0.0.0.0|::: ' | grep -E ':6379|:11211|:2181|:8069|:2375|:9200|:27017'

echo "=== 开机自启服务数 ==="
systemctl list-unit-files --type=service | grep enabled | wc -l

echo "=== 可疑的 telnet/rpcbind ==="
systemctl is-active telnet.socket rpcbind.service 2>/dev/null
```

## 0x08 常见坑

1. **只 stop 没 disable**：重启后又起来
2. **忘了 `ss -lntp`**：只看 `systemctl` 会漏掉非 systemd 管理进程
3. **改了配置没重启服务**：配置不生效
4. **防火墙规则没持久化**：iptables 重启丢失，需 `iptables-save`
5. **容器端口映射**：宿主机没监听但容器映射了 `-p 0.0.0.0:6379`

## 0x09 小结

排查流程：**列监听端口 → 对照高危清单 → 关闭不需要的服务 → 加固必须保留的 → 防火墙兜底**。关键指标是所有高危服务的监听地址，绑定 `0.0.0.0` 的未授权服务等于敞开的门。

## 0x0A 参考

- CIS Benchmark：https://www.cisecurity.org/cis-benchmarks/
- 腾讯云安全加固指南：https://cloud.tencent.com/document/product/296

> 本文用于系统安全加固实践。所有操作请在你有权管理的系统上进行。
