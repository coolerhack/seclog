---
id: 1432
title: CVE-2026-145810：NebulaGraph metad 未授权用户管理 RPC 可接管整个图集群
date: 2026-12-09
tags: [CVE分析, NebulaGraph, 认证绕过, 2026]
status: published
author: K4
cover: null
---

图数据库的元数据服务（metad）掌握着账号、权限与全部分区拓扑，本应是集群里最需要authentication的部分。CVE-2026-145810 却显示：NebulaGraph 3.8.0 及更早版本的 metad Thrift MetaService 在用户与角色管理 RPC 上完全没有认证，任何能连到 metad 端口的人都能列出密码哈希、创建账号、授予 GOD 角色并重置口令。更麻烦的是，截至披露日上游尚无修复版本。本文从成因讲起，给出资产自查、日志检测与无补丁条件下的加固方案。相关技术仅用于**授权环境下的防御验证**。

## 0x00 漏洞速览

| 项目 | 内容 |
| --- | --- |
| CVE 编号 | CVE-2026-145810 |
| 漏洞类型 | CWE-306 关键功能缺少认证（metad Thrift MetaService 用户/角色管理 RPC 未鉴权） |
| CVSS | v4.0 9.3 Critical `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`；v3.1 9.8 Critical（VulnCheck） |
| 影响版本 | vesoft-inc / nebula `>= 0, <= 3.8.0`（即当前所有已发布版本） |
| 修复版本 | **暂无**（上游自 2024-05 的 v3.8.0 后未发布新版本，无 fixed version 条目） |
| 在野情况 | 公开资料未见确认在野利用；披露日为 2026-12-06 |
| 公开 PoC | 未发现可信的完整利用代码；技术细节来自 CVE 记录引用的 v3.8.0 源码行 |
| 前置条件 | 攻击者可网络访问 metad 的 Thrift 端口（默认 9559） |
| 主要参考 | VulnCheck（CNA）、NVD、vesoft-inc/nebula v3.8.0 源码 |

> 注意：默认配置里 metad Thrift 监听在 `--local_ip=127.0.0.1`，若保持回环绑定则外部无法直连；风险主要出现在为满足分布式部署而把 `--local_ip` 改成非回环地址的场景。另有 HTTP 服务 `0.0.0.0:19559`，与 Thrift MetaService 是不同监听，不要混淆。

## 0x01 成因：认证代码本身就是可达的未认证入口

CVE 记录的三条技术引用都指向 v3.8.0 标签下的同一个文件：`src/meta/processors/user/AuthenticationProcessor.cpp` 的若干行。也就是说，NebulaGraph 用来做用户认证的那段代码，恰恰是无需认证就能到达的处理逻辑。

metad 的 Thrift MetaService 把“用户管理”“角色管理”这类 RPC 和普通查询 RPC 放在同一服务面上，但没有在 RPC 入口统一强制会话校验。结果是：

- 未认证调用方可以直接调用列出用户/密码哈希的 RPC，拿到的是**未加盐 MD5** 哈希，离线破解成本极低；
- 可以创建账号、给任意账号授予 `GOD` 角色（NebulaGraph 的最高权限角色），或重置已有账号密码；
- 一旦拿到 GOD 权限，集群内所有 graph space 的数据与 schema 都在掌控之中，等价于整库沦陷。

这里有两个典型的工程教训：

1. **管理面与数据面必须分层且默认拒绝**。把高权限管理 RPC 和数据查询 RPC 暴露在同一端口、靠调用方“自觉”认证，是危险的架构。
2. **不要用可逆/弱哈希保存口令**。未加盐 MD5 在 2026 年不应出现在任何新系统的凭据存储里，建议 Argon2id / bcrypt / scrypt。

## 0x02 可执行自查命令

以下命令均为只读或资产盘点，针对你自己负责的集群。

```bash
# 1) 盘点 metad 进程与其监听地址（重点看是否为 127.0.0.1）
ps -ef | grep -E '[n]ebula-metad|[m]etad' 
ss -lntp 2>/dev/null | grep -E '9559|19559' || netstat -lntp 2>/dev/null | grep -E '9559|19559'

# 2) 核对配置文件里 local_ip 是否被改成非回环地址（受影响暴露面）
grep -nE '^\s*--(local_ip|port|ws_ip|ws_http_port)' /usr/local/nebula/etc/nebula-metad.conf 2>/dev/null
# 容器部署：
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' | grep -i nebula
kubectl get svc,pod -A -o wide 2>/dev/null | grep -i nebula

# 3) 确认版本（<= 3.8.0 全部在影响范围）
nebula-metad --version 2>/dev/null || \
  grep -riE 'version|3\.8\.0' /usr/local/nebula/etc/ 2>/dev/null | head -20
docker images --format '{{.Repository}}:{{.Tag}}' | grep -i nebula

# 4) 从edgeless视角确认 9559 是否对内网/公网开放（仅扫自己的资产）
nmap -sS -p 9559,19559 --open <你自己的metad网段>/24

# 5) 只读审计：连接到自己的 metad 后，检查异常账号与近期变更
#    用官方 nebula-console，仅做 SHOW，不做任何 CREATE/ALTER/DROP
nebula-console -addr <你的metad-ip> -port 9669 -u <你的管理员账号> -p '<密码>' \
  -e 'SHOW USERS'
nebula-console -addr <你的metad-ip> -port 9669 -u <你的管理员账号> -p '<密码>' \
  -e 'SHOW ROLES'
```

判定要点：

- `local_ip` 为 `0.0.0.0` 或具体网卡地址、`9559` 对非可信网段开放 → 高风险，立即收敛；
- `SHOW USERS` 出现你不认识的账号、或存在非预期 GOD 角色账号 → 按入侵事件处理；
- 版本 ≤ 3.8.0 且无网络层收敛 → 需尽快按第 0x04 节做补偿性加固。

## 0x03 检测规则

**网络层检测（Suricata 风格）**：metad 使用 Thrift 二进制协议，直接解析 RPC 名较重，务实做法是对“访问 metad 管理端口的非白名单源”告警。

```suricata
# /etc/suricata/rules/local.rules —— 仅检测连接，不构造任何请求
alert tcp any any -> $NEBULA_METAD_HOSTS 9559 ( \
    msg:"LOCAL NebulaGraph metad port access from non-authorized source"; \
    flow:established,to_server; \
    sid:1000010; rev:1; \
    classtype:attempted-admin;)
```

在 `suricata.yaml` 里把 `$NEBULA_METAD_HOSTS` 定义为你的 metad 地址组，并用 `pass` 规则先放行跳板机/运维网段，再让上面的 `alert` 命中其它来源，避免误报刷屏。

**主机层审计（Sigma 风格，基于 metad 日志）**：

```yaml
title: NebulaGraph metad 出现用户/角色变更或异常登录
logsource:
  product: nebula
  service: metad
detection:
  selection_change:
    event|in:
      - 'create_user'
      - 'alter_user'
      - 'drop_user'
      - 'grant_role'
      - 'revoke_role'
      - 'reset_password'
  selection_login:
    event: 'auth'
    source_ip|not_in:
      - '10.0.0.0/8'      # 按你的运维网段调整
  condition: selection_change or selection_login
falsepositives:
  - 已登记的账号变更工单（应有关联编号与操作人）
level: high
```

**补充查询**：把 metad 日志按 `source_ip` 建基线，任何“首次出现的源 IP 调用了用户管理类 RPC”都值得人工复核；同时检索是否存在来自公网地址的成功连接。

## 0x04 修复与加固

由于**上游暂无修复版本**，本 CVE 只能靠“网络收敛 + 认证前置 + 凭据轮换”来缓解。

1. **第一优先级：网络层隔离，绝不让 metad Thrift 端口暴露**

```bash
# 回环绑定（单机/测试）：确认 local_ip=127.0.0.1 后重载配置
grep -n '^--local_ip' /usr/local/nebula/etc/nebula-metad.conf

# 主机防火墙：仅允许可信 gossip/运维网段访问 9559
iptables -A INPUT -p tcp --dport 9559 -s <可信网段>/24 -j ACCEPT
iptables -A INPUT -p tcp --dport 9559 -j DROP
# 云上同步收紧安全组，移除 0.0.0.0/0 规则
```

2. **分布式部署的折中**：若必须跨机访问 metad，务必放在独立内网/VPC 内，配合 mTLS 或 SSH 隧道 / 服务网格 Sidecar 做认证前置，绝不裸奔 Thrift 端口。

3. **凭据与权限补偿**：

```bash
# 审计并收敛 GOD 角色（只保留确需的管理账号）
nebula-console -addr <ip> -port 9669 -u <管理员> -p '<密码>' -e 'SHOW ROLES'
# 轮换所有账号口令；由于哈希为未加盐 MD5，建议视为已泄露处理
```

4. **纵深防御**：

   - 把管理面（metad）与数据面（graphd/storaged）放到不同网络分区；
   - 对 metad 端口的访问做全量流量日志留存，便于事后溯源；
   - 跟踪 vesoft-inc/nebula 仓库，一旦发布修复版本立即升级；
   - 在资产清单中把 NebulaGraph 标记为“已披露未修复”，纳入例外风险台账并设定复核日期。

## 0x05 官方与 GitHub 参考

- CVE Program 记录（CNA: VulnCheck，2026-12-06）：<https://www.cve.org/CVERecord?id=CVE-2026-145810>
- NVD 详情：<https://nvd.nist.gov/vuln/detail/CVE-2026-145810>
- VulnCheck 披露说明：<https://www.vulncheck.com/>
- 受影响源码（v3.8.0，`AuthenticationProcessor.cpp`）：<https://github.com/vesoft-inc/nebula>
- 仓库发布页（确认当前最新为 v3.8.0）：<https://github.com/vesoft-inc/nebula/releases>
- 详情分析：<https://severitydaily.com/nebulagraph-cve-2026-145810-vulncheck-december-6-2026-metad-thrift-metaservice-missing-authentication-authenticationprocessor-cpp-god-role-unsalted-md5-cwe-306-9-8-vs-9-3-no-fixed-version-latest-relea>

## 0x06 授权声明

本文所有自查命令、检测规则与加固建议，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、资产审计与安全加固。请勿对未授权的 NebulaGraph 集群连接 metad 端口、调用用户管理 RPC 或尝试任何形式的凭据操作。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
