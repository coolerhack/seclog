---
id: 1433
title: CVE-2026-147502：NFS-Ganesha SETACL 请求数量校验缺失导致堆溢出
date: 2026-12-09
tags: [CVE分析, NFS-Ganesha, 内存破坏, 2026]
status: published
author: K4
cover: null
---

NFS-Ganesha 是把 NFS 协议带到用户态的文件服务器，常见于科研存储、HPC 与容器化 NAS 场景。CVE-2026-147502 影响 V4.0 至 V15.14：其 XDR 解码函数 `xdr_setaclargs` 在解析 NFSACL v3 SETACL 请求时未校验 ACL 条目数量与声明值是否一致，未认证客户端只需一个特制请求即可造成堆内存破坏，轻则崩溃 `ganesha.nfsd`，重则可能执行代码。本文从解码逻辑讲起，给出资产自查、检测规则与加固方案。相关技术仅用于**授权环境下的防御验证**。

## 0x00 漏洞速览

| 项目 | 内容 |
| --- | --- |
| CVE 编号 | CVE-2026-147502 |
| 漏洞类型 | CWE-1284 输入中指定数量校验不当（堆缓冲区溢出） |
| CVSS | v4.0 9.3 Critical `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`；v3.1 9.8 / v2.0 10.0 |
| 影响版本 | NFS-Ganesha `>= V4.0, <= V15.14` |
| 修复版本 | 上游已在 Gerrit 评审提交修复（change 1264793），请升级到包含该提交的版本或应用厂商补丁 |
| 在野情况 | 公开资料未见确认在野利用；NVD 于 2026-12-08 收录 |
| 公开 PoC | 未发现可信的完整利用代码；漏洞机制与触发条件来自 VulnCheck 公告及源码引用 |
| 前置条件 | 攻击者可网络访问 NFS-Ganesha 服务端口，且允许 AUTH_NONE（无认证）NFSACL v3 请求 |
| 主要参考 | VulnCheck（CNA）、NVD、NFS-Ganesha 上游 Gerrit 修复评审与源码 |
| 发现者 | Suk Eunho |

## 0x01 成因：声明数量与真实条目数不一致，解码却照单全收

问题的核心在 NFSACL v3 的 SETACL 请求解码路径。请求里带有若干“计数”字段（例如 `acl_access_count`），XDR 解码器应当：

1. 读取声明的条目数；
2. 校验该数在合理上限内；
3. 按该数分配/写入缓冲区，并确认实际解析的条目数与之匹配。

在受影响的 `xdr_setaclargs`（`src/Protocols/XDR/xdr_nfsacl.c`）中，这一步校验存在缺陷：公告描述的触发形态是 `acl_access_count` 声明为 0、却跟随 4096 个条目。解码器按其中一套数量关系推进写入，导致对堆缓冲区的越界写。

几个关键点：

- **无需认证**：公告明确提到单条 `AUTH_NONE` 的 NFSACL v3 SETACL 请求即可触发，这把门槛降到极低——不需要任何账号或凭据；
- **单请求即可 DoS**：即使无法稳定控制写内容让代码执行，仅让 `ganesha.nfsd` 崩溃就足以造成存储服务中断；
- **CWE-1284**：这是“输入数量校验不当”这一类问题的典型代表，根因是协议解码层把攻击者可控的计数字段直接当成内存操作依据。

工程教训：**任何从网络读取的“长度/数量/offset”字段都必须先做范围校验（含上限），再用于分配或写入**；XDR/PKCS/BER 这类二进制解码尤其要防止“声明数与实到数脱节”。

## 0x02 可执行自查命令

以下命令用于盘点与只读排查，针对你自己的存储服务。

```bash
# 1) 确认是否运行 NFS-Ganesha 及其版本（<= V15.14 受影响）
ps -ef | grep -E '[g]anesha.nfsd'
ganesha.nfsd --version 2>/dev/null || rpm -qa 2>/dev/null | grep -i ganesha || dpkg -l 2>/dev/null | grep -i ganesha
docker ps --format '{{.Names}}\t{{.Image}}' | grep -i ganesha

# 2) 确认 NFS/ACL 服务监听端口（2049 及 RPC 相关端口）
ss -lntp 2>/dev/null | grep -E ':2049|:111|:875' || netstat -lntp 2>/dev/null | grep -E ':2049|:111|:875'

# 3) 检查是否允许 AUTH_NONE / 弱认证（查看 Ganesha 导出配置）
grep -nE 'SecType|DisableAcl|Access_Policy|NFS_Protocols|Enable_NFSv3' /etc/ganesha/ganesha.conf 2>/dev/null

# 4) 只读查看服务日志中是否有 SETACL 异常或进程崩溃重启记录
journalctl -u nfs-ganesha --since '7 days ago' 2>/dev/null \
  | grep -iE 'setacl|acl|segfault|crash|core|ganesha.nfsd' | tail -100
grep -iE 'setacl|segfault|core dumped' /var/log/ganesha/ganesha.log 2>/dev/null | tail -100

# 5) 确认内核是否留下 core 转储（崩溃迹象）
coredumpctl list 2>/dev/null | grep -i ganesha | tail -20
ls -lt /var/crash 2>/dev/null | head

# 6) 从可信网段确认 2049 暴露面（仅扫自己的资产）
nmap -sS -p 2049,111 --open <你自己的存储网段>/24
```

判定要点：

- 版本 ≤ V15.14 且 `2049`/RPC 端口对不可信网段开放 → 高风险；
- 配置中出现允许 `AUTH_NONE` 或 NFSv3 ACL 导出 → 触发门槛更低，优先收敛；
- 日志里有 `ganesha.nfsd` 崩溃/重启且时间集中 → 结合 SETACL 记录判断是否已被攻击，按事件响应处理。

## 0x03 检测规则

**网络层检测（Suricata 风格）**：NFS v3 跑在 TCP 2049 上且是 ONC RPC 编码，直接匹配 SETACL 结构比较复杂。务实做法是先对“非白名单源访问 NFS 端口”告警，再在协议侧做细粒度检测。

```suricata
# /etc/suricata/rules/local.rules —— 仅检测访问，不构造任何请求
alert tcp any any -> $NFS_SERVERS 2049 ( \
    msg:"LOCAL NFS-Ganesha access from non-authorized source"; \
    flow:established,to_server; \
    sid:1000020; rev:1; \
    classtype:attempted-admin;)
```

**主机层审计（Sigma 风格，基于 Ganesha 日志）**：

```yaml
title: NFS-Ganesha 进程异常崩溃或 SETACL 高频调用
logsource:
  product: linux
  service: nfs-ganesha
detection:
  selection_crash:
    message|contains:
      - 'segfault'
      - 'core dumped'
      - 'ganesha.nfsd.*crash'
  selection_acl:
    message|contains: 'SETACL'
    count|gte: 20
  condition: selection_crash or selection_acl
falsepositives:
  - 计划内的大批量 ACL 迁移（应有变更工单）
level: high
```

**补充建议**：在 NFS 前置防火墙/负载均衡上统计单源到 2049 的连接数与请求速率，任何“单一来源短时间大量小请求”都值得复核；保留 `journalctl -u nfs-ganesha` 日志至少 30 天以便溯源。

## 0x04 修复与加固

1. **升级到包含修复提交的版本**。上游已在 Gerrit 评审 change `1264793`（`ffilz/nfs-ganesha`）合入对 `xdr_setaclargs` 数量校验的修复。请升级发行版提供的安全更新，或从源码构建含该提交的版本：

```bash
# 以源码构建为例（在隔离的构建机上）
git clone https://github.com/nfs-ganesha/nfs-ganesha.git
cd nfs-ganesha && git submodule update --init --recursive
# 确认已合入修复 change 1264793 对应提交后再构建
mkdir build && cd build && cmake -DUSE_FSAL_VFS=ON .. && make -j"$(nproc)"
```

2. **网络层收敛（升级前的临时缓解）**：

```bash
# 仅允许可信客户端网段访问 NFS 端口
iptables -A INPUT -p tcp --dport 2049 -s <可信客户端网段>/24 -j ACCEPT
iptables -A INPUT -p tcp --dport 2049 -j DROP
# 同理处理 111(portmapper)、875 等 RPC 端口
```

3. **禁用弱认证**：在 `ganesha.conf` 中为导出配置强制强认证（如 `SecType = krb5`），避免 `AUTH_NONE` 直达 ACL 处理逻辑；如业务允许，禁用 NFSv3 ACL 相关能力或升级到 NFSv4 ACL 并由受控客户端访问。

4. **纵深防御**：

   - NFS 服务只放在内网专用 VLAN，禁止公网暴露；
   - 开启 `ganesha.nfsd` 的 core dump 与日志集中收集，便于崩溃取证；
   - 对存储服务建立“异常重启”告警，与变更窗口联动降噪；
   - 跟踪上游 release 与发行版安全公告，修复版本发布后第一时间升级。

## 0x05 官方与 GitHub 参考

- CVE Program 记录：<https://www.cve.org/CVERecord?id=CVE-2026-147502>
- NVD 详情：<https://nvd.nist.gov/vuln/detail/CVE-2026-147502>
- VulnCheck 顾问条目：<https://www.vulncheck.com/advisories/nfs-ganesha-v4-0-through-v15-14-heap-buffer-overflow-via-nfsacl-setacl-xdr-setaclargs>
- 上游 Gerrit 修复评审 change 1264793：<https://review.gerrithub.io/c/ffilz/nfs-ganesha/+/1264793>
- 受影响源码 `xdr_nfsacl.c`：`https://github.com/nfs-ganesha/nfs-ganesha/blob/V15.14/src/Protocols/XDR/xdr_nfsacl.c#L120-L161`
- 相关调用点 `nfs_worker_thread.c`：`https://github.com/nfs-ganesha/nfs-ganesha/blob/V15.14/src/MainNFSD/nfs_worker_thread.c#L1883-L1892`
- Tenable CVE 条目：<https://www.tenable.com/cve/CVE-2026-147502>

## 0x06 授权声明

本文所有自查命令、检测规则与加固建议，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、资产审计与安全加固。请勿对未授权的 NFS-Ganesha 服务发送任何构造的 SETACL 请求或进行崩溃测试。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
