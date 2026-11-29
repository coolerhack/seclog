---
id: 1348
title: Linux系统不安全服务排查
date: 2025-04-18
tags: [检测运营, Linux安全, 2026]
status: published
author: K4
cover: null
---

系统服务实在后台运行，我们需要对后台运行的服务进行排查。

我们需要学会常见的端口和对应的服务

这里举几个少见的

```plain
67/68    DHCP服务    劫持欺骗
161    SNMP服务    破解、搜索内网信息
2181    Zookeeper服务    未授权访问
8069    Zabbix服务    远程执行，sql注入
11211    Memcache服务    未授权访问
```

我们可以通过命令查询系统服务的运行级信息

```plain
chkconfig --list
```


也可以通过

```plain
systemctl list-units --type=service
```

查询系统服务的运行情况


针对不安全的服务，我们不需要的前提下，可以选择关闭服务

```plain
systemctl stop atd.service
```

可以查看服务是否开启

```plain
ps -aux | grep "服务名"
```


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
