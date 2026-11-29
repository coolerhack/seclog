---
id: 1349
title: SUIDSGID文件权限排查
date: 2025-04-16
tags: [检测运营, Linux安全, 2026]
status: published
author: K4
cover: null
---

从权限划分来讲，Linux主要分为管理员和普通用户两种。

如果操作人员没有进行安全配置，会导致系统权限问题，最典型的就是SUID提升权限，给予用户一个临时所有者的权限来运行一个程序。

简单说就是，Linux中每个文件夹都有一个单独的权限划分，可能它的上一级目录没有root权限，但是子目录有root权限，那么里面的一些文件就可以以root权限运行造成危险。

Linux中常见三种权限是r（可读）、w（可写）、x（可执行）


但是当s的标识出现的时候，


此时被称为Set UID，简称SUID权限。此时该文件的属主权限为root，并且可以执行操作。

常见导致SUID提权的可执行程序包括Nmap、vim、find、bash、more、less、nano、pkexec

我们可以利用find命令来查询Linux中的具有SUID权限的文件

find / -perm -u=s -type f 2>/dev/null


可以看到find和pkexec具有SUID权限，接下来测试是否可以进行root权限执行命令


这里我们通过find搜索一个存在的文件，并且拼接一个命令进行执行，可以发现返回的权限是root权限

okexec不高于0.120版本的时候，存在提权的安全问题。该漏洞允许任何非特权用户获取root权限


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
