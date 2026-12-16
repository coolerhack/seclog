---
id: 1476
title: 靶机网络隔离：用 VirtualBox/VMware 搭建安全实验环境
date: 2026-12-16
tags: [工具实战, 靶场, 网络隔离, 2026]
status: published
author: K4
cover: null
---

做漏洞复现、恶意样本分析或渗透学习，第一原则不是「工具装齐」，而是「实验环境绝不能连到生产网络」。一旦靶机桥接到办公网，勒索样本或反弹 Shell 就可能横向感染真实资产。本文给出用 VirtualBox 与 VMware 搭建**网络隔离**靶场的完整流程：选对网络模式、划分子网、配置仅主机/内部网络与受控出口、做快照与还原、并给出验证隔离是否真的生效的命令。所有操作仅用于**授权环境下的防御验证**与自有实验环境。

## 0x00 引言：隔离是靶场的第一道也是最后一道防线

一个合格的实验环境要同时满足两点：靶机之间能互通（否则无法练习横向），但靶场整体与生产/办公网络、以及互联网（除非特意受控）相互隔离。 VirtualBox 的「内部网络（intnet）」和 VMware 的「自定义 VMnet / Host-only」正是为此设计。

## 0x01 原理/背景

虚拟化软件提供几种典型网络模式，选错是绝大多数「靶场翻车」的根因：

| 模式 | 能否访问外网 | 与宿主机通信 | 适用 |
| --- | --- | --- | --- |
| 桥接（Bridged） | 是，直接进办公网 | 是 | ❌ 靶场禁用：靶机会成为办公网一台真实主机 |
| NAT | 是（经宿主机） | 否（默认） | 攻击机可用；靶机避免直接暴露 |
| 仅主机（Host-only） | 否（默认） | 是 | 宿主机管理靶机，靶机不出网 |
| 内部网络（Internal/intnet） | 否 | 否（仅同网段虚机互通） | ✅ 靶机之间互通且与宿主机/外网隔离 |

推荐拓扑：**攻击机用 Host-only 或双网卡（一块 NAT 用于更新、一块隔离网段用于打靶）**，**靶机统一放 Internal/Host-only 隔离网段**，整个靶场默认无外网出口。需要联网更新时，临时、单独、受控地开启，用完即关。

## 0x02 环境与前置条件

- 宿主机一台，内存建议 ≥ 8GB（需同时跑多台虚机）；
- VirtualBox 或 VMware Workstation（二选一，本文两者都给）；
- 关闭宿主机上与靶场网段冲突的 DHCP/网桥服务；
- 从可信来源获取靶机镜像（Vulhub、DVWA、OSCP 风格靶场等），导入前记录来源与校验值。

## 0x03 分步实操

### 方案 A：VirtualBox（内部网络隔离）

**步骤一：创建隔离网络**

```bash
# 用 VBoxManage 创建名为 labnet 的内部网络，将其设为 "内部网络" 模式
# （Internal 模式无 DHCP，靶机需静态 IP；Host-only 则由 VBox 提供 DHCP）
VBoxManage hostonlyif create            # 如需 Host-only 网卡 vboxnet0
VBoxManage hostonlyif ipconfig vboxnet0 --ip 192.168.56.1 --netmask 255.255.255.0
```

在图形界面中：文件 → 主机网络管理器 → 新建，设为 `192.168.56.1/24`，可启用 DHCP（地址段 `192.168.56.100–200`）。

**步骤二：配置每台虚机的网卡**

```bash
# 攻击机：网卡1 用 Host-only（与靶机同段，用于打靶）
VBoxManage modifyvm "attacker" --nic1 hostonly --hostonlyadapter1 vboxnet0

# 靶机：网卡1 用内部网络 labnet，与宿主机/外网完全隔离
VBoxManage modifyvm "target1" --nic1 intnet --intnet1 labnet
VBoxManage modifyvm "target2" --nic1 intnet --intnet1 labnet
```

> 关键点：Internal 网络的 `labnet` 只在同为 `labnet` 的虚机间互通，宿主机和外网都不可达——这是最干净的靶机网段。若需从宿主机 SSH 管理靶机，改用 Host-only 而非 Internal。

**步骤三：给靶机配静态 IP（Internal 无 DHCP）**

```bash
# 在靶机内部（以 Linux 为例）编辑 netplan 或 interfaces
# /etc/netplan/01-netcfg.yaml 片段：
# addresses: [192.168.100.10/24]
sudo netplan apply
ip addr show | grep 192.168.100
```

**步骤四：快照与还原基线**

```bash
# 靶机干净状态打快照
VBoxManage snapshot "target1" take clean --description "pre-lab baseline"
# 实验后一键还原
VBoxManage snapshot "target1" restore clean
```

### 方案 B：VMware Workstation（自定义 VMnet）

**步骤一：规划 VMnet**

编辑 → 虚拟网络编辑器：
- `VMnet1`（Host-only）：`192.168.101.0/24`，仅主机模式，用于宿主机管理；
- `VMnet2`（自定义/仅主机）：`192.168.102.0/24`，**取消 NAT 与 DHCP 的对外桥接**，作为靶机隔离段。

**步骤二：绑定虚机到隔离段**

虚机设置 → 网络适配器 → 自定义 → 选 `VMnet2`。攻击机可加第二块网卡 `VMnet1` 用于管理。

**步骤三：验证与快照**

```bash
# 宿主机查看 VMnet 是否存在且无对外桥接
ipconfig | findstr "192.168.102"     # Windows 宿主机
# 或用 VMware 自带的 vmnetcfg 检查 VMnet2 未勾选 "桥接到物理网卡"

# VMware 快照可用命令行（vmrun）或图形界面：VM → Snapshot → Take Snapshot
```

### 通用步骤：验证隔离真的生效

隔离配置完后，**必须实测**，不要只看界面：

```bash
# 1) 在靶机上测试：不应能访问外网
ping -c 2 8.8.8.8          # 应超时/不可达
curl -sS --max-time 5 https://example.com || echo "无外网：符合预期"

# 2) 在靶机上测试：应无法访问办公/生产网段
ping -c 2 <你的生产网段IP>   # 应不可达

# 3) 在攻击机上测试：应能到达靶机隔离段
ping -c 2 192.168.100.10    # 靶机应可达
nmap -sn 192.168.100.0/24   # 只应看到靶场内的主机

# 4) 抓包确认靶机流量没有出现在物理网卡上
sudo tcpdump -i eth0 host 192.168.100.10 -c 5   # 物理网卡应看不到靶场流量
```

## 0x04 检测或防御

把靶场当成一个需要防护的小网络来经营：

1. **默认无外网**：隔离段不开 NAT，需要更新时单独给某台虚机临时挂 NAT，用完移除并记录。
2. **快照基线**：每次实验前从干净快照启动，实验后还原，避免残留后门/样本污染下次实验。
3. **宿主机防护**：宿主机开启防火墙，禁止隔离段主动访问宿主机敏感端口；共享目录设为只读或用独立账号。
4. **样本管控**：恶意样本只在隔离段内分析，不通过共享剪贴板/文件夹向外传递；分析完彻底清理。
5. **命名与标注**：虚机命名标注「LAB-隔离-勿接生产」，避免误把靶机网卡桥接到办公网。

## 0x05 常见坑

- **把网卡设成桥接**：这是最致命的错误，靶机会直接出现在办公网并获得真实 IP。建完虚机第一件事就检查网络模式。
- **Internal 网络没配 IP**：Internal 模式不带 DHCP，靶机需手动配静态 IP，否则「互相 ping 不通」会被误判为隔离成功。
- **虚拟 DHCP 泄露到物理网**：自定义 VMnet 时若误勾选桥接到物理网卡，隔离段会与办公网打通，务必在虚拟网络编辑器里核对。
- **快照时机不对**：装好系统但未打补丁时打快照，还原后带着旧漏洞——这本身可能正是实验所需，但要心里有数。
- **共享文件夹双向可写**：靶机通过共享目录写回宿主机是常见逃逸路径，尽量只读或干脆不共享。
- **时间不同步**：隔离后 NTP 不可达，日志时间会漂移；分析取证时以统一时钟记录，必要时手动校时。

## 0x06 参考

- VirtualBox 官方文档（网络模式）：<https://www.virtualbox.org/manual/ch06.html>
- VMware 虚拟网络编辑器说明：<https://docs.vmware.com/>
- OWASP 测试环境搭建建议：<https://owasp.org/www-project-web-security-testing-guide/>
- Vulhub 靶场（Docker 方式，另需网络隔离）：<https://github.com/vulhub/vulhub>

## 0x07 授权声明

本文所有网络配置、命令与验证步骤，仅用于**你自己拥有或已获得明确书面授权的实验环境**中搭建隔离靶场与防御验证。请确保靶场与生产/办公网络物理或逻辑隔离，勿将靶机桥接到真实业务网络，也不要在隔离环境之外运行恶意样本或攻击工具。文中内容为防守方安全建设与合规学习之用途，不构成攻击指引。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
