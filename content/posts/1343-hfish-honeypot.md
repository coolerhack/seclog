---
id: 1343
title: hfish蜜罐搭建
date: 2023-09-02
tags: [检测运营, 蜜罐, 2026]
status: published
author: K4
cover: null
---

## 前提条件

docker环境准备

```bash
yum install -y yum-utils
yum-config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
yum install -y docker-ce docker-ce-cli --allowerasing
```

## 拉取镜像

docker pull imdevops/hfish

docker images 查看是否拉取下来

## 启动镜像

主节点部署

docker run -d -it -p 8080:8080 -p 8989:8989 -p 9000:9000 -p 9001:9001 -p 6379:6379 IMAGE ID

子节点部署

docker run -d -it -p 7879:7879 -p 6379:6379 -p 8080:8080 -p 8989:8989 -p 9000:9000 -p 11211:11211 -e CLUSTER_IP=主节点IP:6379 -e NODE_NAME=clinet IMAGE ID

## 常见端口

- 21 为 FTP 端口
- 22 为 SSH 端口
- 23 为 Telnet 端口
- 3306 为 Mysql 端口
- 6379 为 Redis 端口
- 8080 为 暗网 端口
- 8989 为 插件 端口
- 9000 为 Web 端口
- 9001 为 系统管理后台 端口
- 11211 为 Memcache 端口
- 7879 为集群通信 RPC 端口
- 环境变量 CLUSTER_IP 为集群主节点IP地址
- 环境变量NODE_NAME为客户端节点名称，集群唯一，不可重名


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
