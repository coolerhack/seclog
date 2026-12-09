---
id: 1441
title: 用 Docker 搭建漏洞靶场：vulhub 使用指南与网络隔离实践
date: 2026-12-09
tags: [工具实战, 靶场, Docker, 2026]
status: published
author: K4
cover: null
---

想学 Web 漏洞复现，最省事的方式是 vulhub：它把带着已知漏洞的旧版应用打包成 Docker Compose，一条命令就能拉起一个可复现的环境。但“能跑起来”和“跑得安全”是两回事——很多人把靶场端口直接映射到 `0.0.0.0`、用 root 权限跑容器、测完不关，结果自己的机器成了别人的靶场。本文从环境准备讲起，手把手把 vulhub 靶场搭起来，并把**网络隔离、生命周期管理和清理**作为重点，确保它只在你本机的受控范围内运行。相关技术仅用于**授权环境下的防御验证**。

## 0x01 原理/背景：vulhub 是什么，为什么适合本地学习

vulhub 是一个开源项目，按 CVE / 漏洞编号组织目录，每个目录里是一个 `docker-compose.yml` 和必要的配置，描述了“某个存在漏洞的应用版本 + 依赖服务（数据库、缓存等）”的完整编排。它的价值在于：

- **可复现**：版本、配置、依赖都被固定，避免“我这儿复现不出来”的环境差异；
- **隔离**：漏洞应用在容器里运行，与宿主机文件系统、进程空间隔离；
- **可控**：随起随停，测完即删，不污染长期环境。

但需要清醒认识：vulhub 里的应用**本身就是故意留了漏洞的旧版本**，容器一旦被外部访问，就是真实的风险。所以“网络隔离”不是可选项，而是使用前提。

## 0x02 环境或前置条件

- 一台 Linux 主机或虚拟机（建议用专门的学习虚拟机，不要用生产机/办公主力机）；
- Docker Engine 与 Docker Compose v2；
- 约 2–4 GB 可用内存、若干 GB 磁盘（镜像较大）；
- **明确边界**：靶场只监听回环地址或独立隔离网络，绝不对公网/公司内网暴露。

```bash
# 1) 确认 Docker 环境
docker --version
docker compose version          # Compose v2（注意是 docker compose，不是 docker-compose）
docker info | grep -iE 'Server Version|Operating System'

# 2) 把当前用户加入 docker 组（避免每次 sudo；Join 后需重新登录）
# sudo usermod -aG docker $USER   # 按你的发行版与策略决定是否需要

# 3) 下载 vulhub（仅用于本地学习）
git clone --depth 1 https://github.com/vulhub/vulhub.git ~/vulhub
cd ~/vulhub && ls | head
```

## 0x03 分步实操：从启动到复现的完整流程

### 步骤 1：选一个靶场并读懂它的 compose 文件

```bash
# 以某 Web 漏洞环境为例（目录名随 vulhub 更新而定，选一个你需要的）
cd ~/vulhub/<某个漏洞目录>/
ls -la
cat docker-compose.yml        # 起容器前先读清楚：暴露哪些端口、用了哪些镜像
```

读 compose 文件时重点看三件事：`ports`（映射端口）、`image`（镜像版本）、`depends_on`（依赖服务）。这决定了它的暴露面和资源占用。

### 步骤 2：把监听地址收敛到回环（关键安全设置）

默认 compose 常写成 `8080:80`，等价于 `0.0.0.0:8080->80`，会监听所有网卡。本地学习应改成只监听回环：

```yaml
# docker-compose.yml 片段：只绑定 127.0.0.1
services:
  web:
    image: <vulhub 镜像>
    ports:
      - "127.0.0.1:8080:80"    # 关键：加 127.0.0.1 前缀
```

修改后再次确认没有其它服务监听公网：

```bash
# 检查最终监听地址（应看到 127.0.0.1:8080，而非 0.0.0.0:8080）
docker compose ps
ss -lntp 2>/dev/null | grep -E ':8080|:3306' || netstat -lntp 2>/dev/null | grep -E ':8080|:3306'
```

### 步骤 3：启动与验证

```bash
# 拉取镜像并后台启动
docker compose up -d

# 观察启动日志（等应用初始化完成）
docker compose logs -f | head -50

# 验证服务可访问（仅本机）
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/

# 资源占用观察，避免把宿主机拖垮
docker stats --no-stream
```

### 步骤 4：用独立网络进一步隔离（进阶）

如果靶场有多个服务（Web + 数据库），建议放到一个**独立的 bridge 网络**，并只把需要访问的那个端口映射到回环：

```bash
# 创建一个隔离网络
docker network create --driver bridge lab-net

# 在 compose 里声明外部网络
# networks:
#   default:
#     external: true
#     name: lab-net

# 确认容器只在隔离网络内互通
docker network inspect lab-net | grep -E '"Name"|"IPv4Address"'
```

这样即使靶场里某个服务被“攻破”，攻击者也只能看到隔离网络内的其它容器，碰不到宿主机网络和其它服务。

### 步骤 5：复现与记录（防御视角）

复现时把重点放在“**我如何检测与防御**”，而不只是“如何打进去”：

1. 复现前先在靶场侧开启访问日志：`docker compose logs -f` 常驻一个终端；
2. 复现后回到日志，找到攻击请求的特征（参数、payload、UA、频率）；
3. 把这些特征沉淀成一条 Suricata / Sigma 规则（参见本系列检测运营相关文章）；
4. 记录“如果这是生产系统，我该如何配置 WAF / 参数白名单 / 最小权限来挡住它”。

### 步骤 6：收尾清理（测完即删）

```bash
# 停止并删除本靶场的容器与网络（在当前 compose 目录执行）
docker compose down

# 确认没有残留容器
docker ps -a | grep -iE '<镜像关键字>' || echo '无残留容器'

# 若不再需要该靶场镜像，释放磁盘（谨慎：确认镜像不再被其它靶场共用）
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep -i '<镜像关键字>'
# docker rmi <image_id>
```

## 0x04 检测或防御：靶场本身也是“资产”

从防守方视角，靶场环境需要被当作真实资产来管理：

- **暴露面监控**：定期扫描本机 `127.0.0.1` 之外是否有靶场端口监听；云主机上尤其要检查安全组是否误开；
- **资源异常**：靶场容器 CPU/内存持续打满，可能意味着被外部利用（挖矿/扫描）；
- **生命周期**：给靶场设置“到期清理”提醒，避免遗忘长期运行；
- **宿主机加固**：Docker socket（`/var/run/docker.sock`）权限要严格控制，不要把宿主机目录 `--privileged` 挂进靶场容器。

一条本地检查命令，周期性确认没有对公网暴露：

```bash
# 列出所有端口映射，找出绑定到 0.0.0.0 的（应为空或仅为你明确需要的服务）
docker ps --format '{{.Names}}\t{{.Ports}}' | grep '0.0.0.0' || echo '未发现公网端口映射'
```

## 0x05 常见坑

1. **端口映射到 `0.0.0.0`**：最常见的坑。一定要加 `127.0.0.1:` 前缀，或用隔离网络。
2. **用生产机/办公机搭靶场**：漏洞应用 + 高权限网络环境 = 真实风险。用专门的学习虚拟机。
3. **不读 compose 就 `up`**：不知道暴露了哪些端口、依赖了哪些服务，等于闭眼开车。
4. **测完不清理**：容器长期运行，既占资源又扩大暴露窗口。养成 `down` 的习惯。
5. **`--privileged` 或挂载宿主机根目录**：靶场容器一旦被突破就可能触及宿主机，坚决避免。
6. **镜像越攒越多**：定期清理不再使用的镜像与构建缓存（`docker system df` 查看）。
7. **把 vulhub 里的 PoC 直接拿去打真实目标**：靶场 PoC 只适用于你自己搭的环境，对未授权目标使用可能违法。

## 0x06 参考

- vulhub 官方仓库：<https://github.com/vulhub/vulhub>
- Docker Compose 官方文档：<https://docs.docker.com/compose/>
- Docker 网络官方文档：<https://docs.docker.com/network/>
- Docker 安全最佳实践：<https://docs.docker.com/engine/security/>
- OWASP Juice Shop（另一款练习靶场）：<https://github.com/juice-shop/juice-shop>

## 0x07 授权声明

本文所有操作、命令与配置，仅用于**你自己拥有或已获得书面授权的环境**中搭建学习靶场与防御验证。请勿将靶场端口暴露到公网或未授权网络，不要使用文中思路对任何未授权目标发起测试。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
