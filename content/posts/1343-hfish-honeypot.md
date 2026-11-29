---
id: 1343
title: HFish 蜜罐搭建与威胁感知实践
date: 2023-09-02
tags: [检测运营, 蜜罐, 2026]
status: published
author: K4
cover: null
---

 蜜罐是主动防御的好工具——放一个"看起来有漏洞"的假服务，谁碰它谁就是攻击者。HFish 是一款国产开源蜜罐，支持多服务模拟、集群部署、攻击画像。本文讲从零搭建到分析告警的完整流程。

> 本文为防御导向，蜜罐部署在你自己的隔离网段，切勿用于攻击他人。

## 0x01 蜜罐的价值

- **低误报**：正常用户不会访问蜜罐，访问即恶意
- **威胁情报**：拿到攻击源 IP、payload、攻击手法
- **拖延攻击者**：消耗对方时间，为真实系统争取响应窗口
- **内部威胁发现**：内网蜜罐能发现横向移动的攻击者

## 0x02 环境准备：安装 Docker

```bash
# CentOS / Rocky
yum install -y yum-utils
yum-config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
yum install -y docker-ce docker-ce-cli --allowerasing
systemctl enable --now docker

# Ubuntu
apt update && apt install -y docker.io
systemctl enable --now docker

# 验证
docker --version
```

## 0x03 拉取镜像

```bash
docker pull imdevops/hfish
docker images | grep hfish
```

## 0x04 单节点部署

```bash
# 主节点
docker run -d -it --name hfish \
  -p 8080:8080 -p 8989:8989 -p 9000:9000 \
  -p 9001:9001 -p 6379:6379 \
  imdevops/hfish

# 查看启动状态
docker ps | grep hfish
docker logs hfish | tail -20
```

## 0x05 集群部署（多节点）

```bash
# 子节点：通过 CLUSTER_IP 指向主节点，NODE_NAME 集群唯一
docker run -d -it --name hfish-node \
  -p 7879:7879 -p 6379:6379 -p 8080:8080 \
  -p 8989:8989 -p 9000:9000 -p 11211:11211 \
  -e CLUSTER_IP=<主节点IP>:6379 \
  -e NODE_NAME=node01 \
  imdevops/hfish
```

**环境变量说明**：
- `CLUSTER_IP`：主节点 IP:6379（Redis 通信端口）
- `NODE_NAME`：节点名称，集群内**必须唯一**，不可重名

## 0x06 端口与功能对照

| 端口 | 服务 | 用途 |
|------|------|------|
| 21 | FTP | 模拟 FTP 服务 |
| 22 | SSH | 模拟 SSH 服务 |
| 23 | Telnet | 模拟 Telnet |
| 3306 | MySQL | 模拟数据库 |
| 6379 | Redis | 模拟缓存服务 / 集群通信 |
| 8080 | Web | 服务端口 |
| 8989 | 插件 | 插件管理 |
| 9000 | Web | 管理界面 |
| 9001 | 后台 | 系统管理后台 |
| 11211 | Memcache | 模拟缓存服务 |
| 7879 | RPC | 集群通信 |

## 0x07 访问管理与初始化

```bash
# 浏览器打开管理后台
# http://<服务器IP>:9001

# 默认账号密码（首次登录后立即修改！）
# admin / admin
```

初始化步骤：
1. 登录后立刻修改默认密码
2. 配置节点信息、告警推送（邮件/钉钉/企业微信/飞书）
3. 在"服务管理"里启用需要的蜜罐模板
4. 配置 IP 白名单（把运维 IP 排除，避免自己触发告警）

## 0x08 告警分析与情报利用

蜜罐捕获到攻击后：

```bash
# 查看捕获的攻击日志（管理界面或 API）
# 关注：源 IP、攻击服务、payload、时间戳

# 对攻击 IP 做情报研判
# 微步在线 https://x.threatbook.com/
# VirusTotal https://www.virustotal.com/

# 在出口防火墙封禁恶意 IP
iptables -I INPUT -s <攻击IP> -j DROP
```

**分析要点**：
- 攻击频率突增 → 可能有自动化扫描波次
- 同一 IP 打多个蜜罐 → 批量扫描器
- payload 特征 → 判断攻击工具（如 sqlmap、masscan）

## 0x09 常见坑

1. **蜜罐暴露在公网无防护**：蜜罐本身可能有漏洞，要放在隔离网段
2. **默认口令没改**：攻击者可能反控蜜罐管理后台
3. **未排除运维 IP**：自己的扫描触发大量误报
4. **容器端口冲突**：6379 等端口宿主机已占用会导致启动失败
5. **只部署不看告警**：蜜罐价值在数据分析，不是摆设

## 0x0A 合规提示

- 蜜罐部署在你拥有或已获授权的网络内
- 不要用蜜罐主动引诱/攻击他人
- 捕获的攻击数据用于防御分析与情报共享，注意隐私合规

## 0x0B 小结

蜜罐是"低误报的入侵探测器"。部署流程：**装 Docker → 拉镜像 → 起容器 → 改口令 → 配告警 → 看数据**。集群部署用 `CLUSTER_IP` + 唯一 `NODE_NAME`。记住：蜜罐的价值在告警分析，部署完不看等于白干。

## 0x0C 参考

- HFish 项目：https://github.com/hacklangstudio/hfish
- 蜜罐技术指南：https://www.wooyun.org/

> 本文用于安全防御实践与威胁感知建设。蜜罐请部署在授权网络内。
