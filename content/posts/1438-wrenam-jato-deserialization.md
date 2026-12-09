---
id: 1438
title: CVE-2026-142005：Wren:AM 旧版 JATO 界面未授权 Java 反序列化可致 RCE
date: 2026-12-09
tags: [CVE分析, Wren:AM, 反序列化, 2026]
status: published
author: K4
cover: null
---

Wren:AM 是 Wren Security 维护的开源身份与访问管理（IAM）产品，前身是 OpenAM。CVE-2026-142005 出在它的**旧版 JATO 用户界面**上：服务端会反序列化请求参数 `jato.clientSession`，却没有限制可以反序列化的类。更糟的是，这个参数在旧版 JATO 页面渲染表单时都会被处理——其中包括 `/ui/` 下**无需认证即可访问**的旧密码重置页面。于是未认证的远程攻击者可以让服务器反序列化任意 Java 对象，若服务器 classpath 上存在可用的 gadget 类，就可能远程代码执行。本文梳理成因、给出资产自查、边界检测与修复/临时拦截方案。相关技术仅用于**授权环境下的防御验证**。

## 0x00 漏洞速览

| 项目 | 内容 |
| --- | --- |
| CVE 编号 | CVE-2026-142005 |
| 漏洞类型 | CWE-502 不可信数据反序列化（旧版 JATO `jato.clientSession` 参数未限制类） |
| CVSS | v3.1 9.8 Critical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`（厂商/GitHub 评分） |
| 影响版本 | `org.wrensecurity.wrenam:openam-console` `<= 15.3.0`（Wren:AM 15.3.0 及更早） |
| 修复版本 | Wren:AM **15.3.1**（所有 JATO 反序列化改用类白名单 `org.forgerock.openam.deserialisation.whitelist`） |
| 在野情况 | 截至披露日未见确认在野利用，未列入 CISA KEV；EPSS 约 1.2%（68.5 分位） |
| 公开 PoC | 未见可信完整利用代码；GitHub Advisory 给出受影响端点与参数名 |
| 前置条件 | 网络可达 Wren:AM 的旧版 JATO 页面（尤其 `/ui/` 密码重置路径），且服务端 classpath 有可用 gadget |
| 主要参考 | GitHub Advisory GHSA-qqrh-c575-4356（WrenSecurity/wrenam，2026-12-02）、NVD、CVE Program |

> 边界提示：`jato.pageSession` 参数**不受影响**，它已在反序列化白名单内；大写路径 `/UI/`（旧版登录）是另一个 servlet，也不受影响。不要因为“有个类似参数”就误判。

## 0x01 成因：一个“渲染表单就会触发”的反序列化点

JATO 是 OpenAM 时代遗留的一套 UI 框架。Wren:AM 继承了它，并保留了若干旧版页面。这些页面在渲染表单时会处理一个名为 `jato.clientSession` 的请求参数——服务端把它的值反序列化成 Java 对象。问题在于：**反序列化没有类白名单**。

漏洞链条可以概括为三步：

1. **入口无需认证**。旧版密码重置页面位于 `/ui/` 下（如 `/ui/PWResetUserValidation`、`/ui/PWResetQuestion`），设计上就是给未登录用户用的，因此任何人都可访问。
2. **参数被无条件反序列化**。每次这类 JATO 页面渲染表单，`jato.clientSession` 都会被处理。攻击者无需账号即可把可控的序列化数据送进反序列化入口。
3. **gadget 决定后果**。反序列化本身不必然等于 RCE；能执行到什么程度，取决于服务器 classpath 上是否存在可被利用的类链。CWE-502 的危害正是“反序列化任意对象，后果由可用类决定”。

这里有三个典型的工程教训：

- **旧代码路径是低估的攻击面**。主流程做过安全加固，遗留的兼容页面往往没人再审查，却保留了最危险的原语。
- **白名单不是可选项**。对不可信数据做 Java 反序列化，必须使用严格的类白名单（本例修复正是引入 `deserialisation.whitelist`）；更稳妥的做法是改用 JSON 等数据格式。
- **认证边界要按“页面能力”划分**。“密码重置页无需认证”是业务需求，但不应因此让它承载任意反序列化能力。

## 0x02 可执行自查命令

以下命令均为只读盘点，针对你自己负责的 Wren:AM 实例。

```bash
# 1) 确认版本：Maven 依赖或发行包版本是否 <= 15.3.0
#    a) 若从源码/制品构建，查 openam-console 依赖版本
grep -rniE 'openam-console|wrenam|openam' pom.xml build.gradle 2>/dev/null | head -20
#    b) 查看运行时发行包版本文件
find /opt /usr/local -maxdepth 4 -type f \( -iname '*version*' -o -iname 'MANIFEST.MF' \) 2>/dev/null \
  | grep -iE 'wren|openam' | head -20

# 2) 确认旧版 JATO servlet 是否被暴露（从访问日志看是否有 /ui/ 请求）
#    Nginx / Apache access log 示例
grep -riE '/(ui|base|idm|realm|policy|service|session|task|user|federation)/' \
  /var/log/nginx/access.log* /var/log/apache2/access.log* 2>/dev/null | tail -30

# 3) 只读探测本实例的旧页面是否可达（仅对自己的资产，观察 HTTP 状态码）
for p in /ui/PWResetUserValidation /ui/PWResetQuestion /UI/Login; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "https://<你的WrenAM主机>/openam$p")
  echo "$p -> $code"
done

# 4) 检查前置反代/WAF 是否已有对旧 JATO 路径的拦截规则
grep -rniE 'location\s+/(ui|base|idm|realm)/|PWReset|jato\.clientSession' \
  /etc/nginx/ /etc/httpd/ 2>/dev/null | head -30
```

判定要点：

- 版本 `<= 15.3.0` 且 `/ui/` 旧密码重置页对外可达 → 高风险，立即按第 0x04 节拦截或升级；
- 访问日志中出现大量对 `/ui/PWReset*` 的 POST、或请求体含 `jato.clientSession` → 按可疑利用排查；
- 已升级到 15.3.1 但仍对外开放旧控制台路径 → 属于纵深加固可收敛项，并非漏洞本身。

## 0x03 检测规则

**边界检测（Suricata 风格）**：对访问旧版 JATO 敏感路径、且请求体里出现 `jato.clientSession` 的请求告警。只检测特征，不构造任何请求。

```suricata
alert http any any -> $WRENAM_HOSTS any ( \
    msg:"LOCAL WrenAM legacy JATO jato.clientSession parameter seen"; \
    flow:established,to_server; \
    http.request_body; content:"jato.clientSession"; nocase; \
    http.uri; content:"/ui/"; nocase; \
    classtype:web-application-activity; \
    sid:1000050; rev:1;)
```

**应用日志检测（Sigma 风格）**：把反序列化告警与旧 JATO 路径访问关联。

```yaml
title: WrenAM 旧版 JATO 页面反序列化异常
logsource:
  product: wrenam
  service: openam-console
detection:
  sel_path:
    uri|startswith:
      - '/openam/ui/'
      - '/openam/base/'
      - '/openam/idm/'
      - '/openam/realm/'
  sel_deser:
    message|contains:
      - 'InvalidClassException'
      - 'deserialisation whitelist'
      - 'class not allowed'
  condition: sel_path and sel_deser
falsepositives:
  - 内部仍在用旧控制台的运维操作（应 migrations 到 XUI/REST）
level: high
```

**补充排查**：对 Wren:AM 所在主机做进程与外联基线核查——IAM 产品一旦被 RCE，常见后续是反弹 shell 或异常子进程。若发现 Java 进程派生 `sh`/`curl`/`wget` 等非预期子进程，应立即启动应急响应流程。

## 0x04 修复与加固

1. **根本修复：升级到 Wren:AM 15.3.1 及以上**。该版本让所有 JATO 反序列化走类白名单 `org.forgerock.openam.deserialisation.whitelist`，从根上限制可实例化的类。

2. **临时缓解（无法立即升级时）：在反向代理 / WAF 阻断旧版 JATO 页面**。官方给出的需拦截路径（相对 Wren:AM context path）：

```nginx
# Nginx 示例：阻断旧版 JATO 路径，强制改用 XUI 与 REST API
location ~ ^/openam/(ui|base|idm|realm|policy|service|session|task|user|federation|agentconfig|authentication|delegation|audit|sts|webservices)/ {
    deny all;
    # 或 return 404; 避免暴露“这里有个被禁止的入口”
    # 注意：/UI/（大写，旧登录）是不同 servlet，不在受影响列表内
}
```

> 代价：旧密码重置页面与旧管理控制台会停止工作，须改用 XUI 和 REST API。上线前先确认业务与运维流程已迁移。

3. **WAF 侧补充**：对请求参数名 `jato.clientSession` 做检测/拦截规则，尤其针对 `/ui/` 路径。可在规则中匹配 Java 序列化魔数 `rO0AB` 的 Base64 形式作为辅助特征（注意误报，仅作纵深信号）。

4. **收敛暴露面**：不要把 Wren:AM 管理控制台直接暴露公网；通过 VPN / 跳板机 / 零信任网关访问；对 `/ui/` 路径的访问做来源 IP 白名单。

5. **纵深防御**：JVM 以最小权限运行；开启 Java 安全管理或限制 classpath；监控 IAM 主机的异常子进程与外联；把 Wren:AM 纳入版本跟踪，修复发布后立即升级。

## 0x05 官方与 GitHub 参考

- GitHub Advisory GHSA-qqrh-c575-4356（WrenSecurity/wrenam，2026-12-02）：<https://github.com/WrenSecurity/wrenam/security/advisories/GHSA-qqrh-c575-4356>
- NVD 详情：<https://nvd.nist.gov/vuln/detail/CVE-2026-142005>
- CVE Program 记录：<https://www.cve.org/CVERecord?id=CVE-2026-142005>
- cvelistV5 数据文件：<https://github.com/CVEProject/cvelistV5/tree/main/cves/2026/142xxx/CVE-2026-142005.json>
- Wren:AM 项目仓库：<https://github.com/WrenSecurity/wrenam>

## 0x06 授权声明

本文所有自查命令、检测规则与加固建议，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、资产审计与安全加固。请勿对未授权的 Wren:AM 实例发送含序列化对象的请求、尝试触发反序列化或执行任何形式的利用链。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
