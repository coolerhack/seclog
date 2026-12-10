---
id: 1442
title: CVE-2026-96784：MaxKey Passkey 注册未校验身份导致管理员预认证接管（CVSS 10.0）
date: 2026-12-10
tags: [CVE分析, MaxKey, 认证绕过, 2026]
status: published
author: K4
cover: null
---

MaxKey 是国内团队 Dromara 社区开源的单点登录（SSO）与身份访问管理（IAM）系统，支持 OAuth 2.x、OIDC、SAML 2.0、CAS、JWT、SCIM 等协议，常被当作企业统一登录入口。2026 年 12 月，其默认启用的 Passkey（通行密钥）注册接口被披露存在严重的认证绕过：服务端在处理 Passkey 绑定时，既不校验请求者是否已登录，也不校验请求者是否是目标账号本人。只要知道目标用户 ID，攻击者就能在未登录状态下给该账号绑定一把自己掌握的通行密钥，并以该用户身份登录。由于官方初始化数据中管理员 ID 为 `1`，保留默认数据的部署等于直接交出管理员权限。该问题由腾讯玄武实验室 XlabAI 团队等发现，GitHub Advisory GHSA-q2xr-792r-2r22 给出 CVSS 4.0 满分 10.0。本文从防守视角梳理成因、自查、检测与修复。相关技术仅用于**授权环境下的防御验证**。

## 0x00 漏洞速览

| 项目 | 内容 |
| --- | --- |
| CVE 编号 | CVE-2026-96784 |
| 漏洞类型 | CWE-287 Improper Authentication（Passkey 绑定未校验登录态与归属 → 预认证账户接管） |
| CVSS | v4.0 10.0 `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`；v3.1 9.8（NVD/Tenable） |
| 影响版本 | MaxKey ≤ v4.1.12（官方镜像内显示 v4.1.12 GA；NVD 记为 4.2.0 之前版本） |
| 修复版本 | 4.2.0（官方 release tag / commit 729dc5f； Advisory 原文 Patched 字段在披露时仍标 None，建议以 4.2.0 与实际运行版本核对） |
| 在野情况 | 截至披露未见确认在野利用；CISA KEV（2026-12-07）未收录；EPSS 约 0.008 |
| 公开 PoC | Advisory 附受控 PoC（`poc/` 目录，基于官方 Docker 镜像 `maxkeytop/maxkey:latest` 复现），未给出可直接打真实目标的武器化脚本 |
| 前置条件 | 网络可达 MaxKey 对外 HTTP 接口；passkey 功能默认启用；知道目标用户 ID（默认管理员为 1，未达通行密钥数量上限） |
| 主要参考 | GitHub Advisory GHSA-q2xr-792r-2r22、NVD、cve.org、Tenable、厂商 4.2.0 发布说明 |
| 发现者 | 腾讯玄武实验室 XlabAI Team、Atuin 自动化漏洞发现引擎等 |

> 同一来源还披露了 CVE-2026-96783（官方镜像内置 RSA 私钥可伪造 JWT），根因不同，需单独评估；本文聚焦 96784 的 Passkey 绑定问题。

## 0x01 成因：把"绑密钥"当成了"无主认领"

Passkey（通行密钥）是基于设备密钥的无密码登录方式。正常流程应当是：**用户先登录自己的账号 → 再把本设备的公钥绑定到该账号**。绑定动作必须与一个已认证的会话绑定，并证明"请求者确实是该账号的主人"。

MaxKey 的问题在于，Passkey 注册接口默认开启，但服务端在绑定时做了两件致命的事：

1. 注册起始（registration start）请求直接从请求体接受 `userId`、`username`、`displayName`，并据此生成注册挑战（challenge）；
2. 注册完成（registration finish）请求同样从请求体读取 `userId`，把提交的公钥挂到该用户下，**全程不校验请求者是否已登录、是否为该账号所有者，也不把 challenge 绑定到已登录会话**。

于是一个未认证攻击者只要知道目标 `userId`，就能：本地生成一把自己的 passkey → 以目标 userId 调起注册 → 把这把 key 绑到目标账号 → 用它登录成目标用户。官方默认初始化数据里管理员的 `user_id = 1`，若部署保留了默认数据且未达到 passkey 数量上限，就等于把管理员账号拱手让人。

MaxKey 通常是各业务系统的统一登录入口（OAuth2/OIDC/SAML/CAS/JWT/SCIM）。拿到管理员身份后，攻击者能改用户、改应用与认证配置，甚至波及所有集成的下游系统——这就是 CVSS 给出后续系统（SC/SI/SA）全 High 的原因。

工程教训三条：

1. **任何"绑定/挂载凭证"的操作都必须在已认证会话上下文里完成**，并二次校验归属；
2. **挑战值（challenge/nonce）必须与会话强绑定且一次性**，不能由请求方自报身份后签发；
3. **默认初始化账号要强制首登改密/改 ID**，默认管理员 ID 可预测会放大一切"按 ID 定位"类漏洞。

## 0x02 可执行自查命令

以下命令均为只读盘点或连通性探测，针对你自己拥有/授权的 MaxKey 部署。请按实际部署的路径与端口替换占位符。

```bash
# 1) 确认运行镜像与版本（Docker 部署常见形态）
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' | grep -i maxkey
docker inspect <maxkey容器名> --format '{{.Config.Image}} {{.Created}}'

# 2) 从容器内读取应用版本标记
docker exec -it <maxkey容器名> sh -c 'cat /opt/maxkey/VERSION 2>/dev/null; ls -l /opt/maxkey/*.jar 2>/dev/null'

# 3) 判断版本是否在影响范围（<= 4.1.12 需重点关注）
#    官方 Advisory 以镜像内 v4.1.12 GA 复现；4.2.0 为修复版本

# 4) 探测 Passkey 相关接口是否对公网可达（只探测是否返回，不提交任何绑定）
#    先用 OPTIONS / HEAD 看端点是否存在，避免产生真实注册
BASE="https://maxkey.example.com"   # 替换为你的域名
for p in /sign/login/passkey /api/passkey/register/start /passkey/register; do
  code=$(curl -k -s -o /dev/null -w '%{http_code}' -X OPTIONS "$BASE$p")
  echo "$p -> HTTP $code"
done

# 5) 检查是否存在来自公网地址的对 passkey 端点的 POST（网关/Nginx 日志）
grep -iE 'passkey' /var/log/nginx/access.log 2>/dev/null \
  | grep -iE 'POST' | awk '{print $1}' | sort | uniq -c | sort -rn | head -20

# 6) 数据库侧：盘点已绑定的通行密钥与默认管理员（只读查询，按你的库表调整）
# mysql -u<user> -p -e "
#   SELECT id, username, user_id FROM maxkey_passkey ORDER BY id DESC LIMIT 20;
#   SELECT id, username FROM maxkey_user WHERE id IN (1,2) OR username='admin';
# "
```

判定要点：

- 版本 ≤ 4.1.12（或镜像显示 v4.1.12 GA）→ 在影响范围；
- Passkey 接口对不可信网络可达、且日志里出现大量外部来源的注册 POST → 高度可疑，优先收敛网络并排查账号；
- 数据库中出现与你本人/本人设备不符的通行密钥，或 `id=1` 管理员下多出陌生 passkey → 立即按应急流程处理（禁用、轮换、审计）。

## 0x03 检测规则

**Web 日志检测思路**：关注 passkey 注册/认证端点上的异常来源与高频调用。端点的确切路径以你部署版本的接口清单为准，下面用关键字匹配，避免硬编码路径。

```bash
# 统计 passkey 相关请求的方法、状态码、来源 IP（只做日志分析）
grep -iE 'passkey' /var/log/nginx/access.log 2>/dev/null \
  | awk '{print $1, $6, $9}' | sort | uniq -c | sort -rn | head -30

# 关注 registrationFinish 成功（HTTP 200）但来源 IP 非内网的地址
# 内网网段请按实际调整
grep -iE 'passkey.*(finish|register)' /var/log/nginx/access.log 2>/dev/null \
  | grep ' 200 ' \
  | grep -vE ' (10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'
```

**Suricata 风格（边界侧，只告警不阻断业务）**：

```suricata
# $MAXKEY_HOSTS 为你的 MaxKey 服务器组，$MGMT_NETS 为可信管理网段
alert http any any -> $MAXKEY_HOSTS any ( \
    msg:"LOCAL MaxKey passkey registration endpoint from external source"; \
    http.uri; content:"passkey"; nocase; \
    http.method; content:"POST"; \
    flow:established,to_server; \
    sid:1000070; rev:1; \
    classtype:attempted-admin;)
```

配合 `pass` 规则先放行 `$MGMT_NETS`，再让上面的 `alert` 命中其它来源。

**SIEM 检测思路（Sigma 风格）**：把"passkey 绑定成功的外部来源"与"管理员账号新增加密认证方式"作为两条规则；任一条命中且无法对应到有效工单，就转人工复核。同时监控 MaxKey 审计日志里 `admin` 的认证方式变更与登录来源地突变。

## 0x04 修复与加固

1. **升级到 4.2.0**（首选）。获取官方发行包并核对仓库 tag 与提交：

```bash
# 官方发布页与修复提交（只读核对）
# https://github.com/dromara/MaxKey/releases/tag/4.2.0
# https://github.com/dromara/MaxKey/commit/729dc5f5c54a4fc64c12421e96b2735e5d3ad07d

# Docker 部署升级后确认镜像摘要与运行版本
docker pull maxkeytop/maxkey:4.2.0
docker images --digests | grep maxkey
```

2. **临时缓解（补丁到位前）**：
   - 若业务暂不需要 Passkey，关闭/下线 passkey 注册与认证接口，或在前置网关对其返回 403；
   - 把 MaxKey 管理面与登录接口限制在可信网络/VPN 后再发布，减少公网暴露；
   - 排查并清除 `userId=1` 及其它账号下非本人绑定的通行密钥，必要时重置这些账号的认证方式。

3. **默认初始化治理**： deployment 若仍使用官方默认数据，尽快修改默认管理员 ID/用户名与密码，确保首登强制改密；这是放大本漏洞影响的关键条件。

4. **下游联动核查**：把 MaxKey 当作统一身份源的部署，在确认无异常绑定后，复核各集成系统的授权令牌与会话，必要时全局登出并轮换密钥，避免残留会话被继续使用。

5. **关注同源问题**：CVE-2026-96783（镜像内置 RSA 私钥可伪造 JWT）与本文问题根因不同，需按同一公告单独评估与修复。

## 0x05 官方与 GitHub 参考

- GitHub Advisory GHSA-q2xr-792r-2r22（含成因、CVSS 向量、受控 PoC 与修复进展）：<https://github.com/dromara/MaxKey/security/advisories/GHSA-q2xr-792r-2r22>
- 官方 4.2.0 发布说明：<https://github.com/dromara/MaxKey/releases/tag/4.2.0>
- 修复提交 729dc5f：<https://github.com/dromara/MaxKey/commit/729dc5f5c54a4fc64c12421e96b2735e5d3ad07d>
- NVD 详情：<https://nvd.nist.gov/vuln/detail/CVE-2026-96784>
- CVE Program 记录：<https://www.cve.org/CVERecord?id=CVE-2026-96784>
- Tenable CVE 页面（CVSS v2/v3/v4 对照）：<https://www.tenable.com/cve/CVE-2026-96784>

## 0x06 授权声明

本文所有自查命令、检测规则与加固建议，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、资产审计与安全加固。请勿对未授权的 MaxKey 部署尝试绑定通行密钥、伪造登录或执行任何形式的利用行为；文中提及的 PoC 仅为说明漏洞机理，不构成可直接使用的攻击指引。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
