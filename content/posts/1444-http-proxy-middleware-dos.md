---
id: 1444
title: CVE-2026-140102：http-proxy-middleware 未处理 Upgrade 异常导致网关进程崩溃（CVSS 7.5）
date: 2026-12-10
tags: [CVE分析, http-proxy-middleware, 拒绝服务, 2026]
status: published
author: K4
cover: null
---

`http-proxy-middleware` 是 Node.js 生态里 extremely 常用的 HTTP 代理中间件，被大量开发服务器、API 网关与前端工具链（webpack-dev-server、Vite 插件、各类 BFF 层）间接依赖。2026-11-22，GitHub Advisory GHSA-hvp5-3mrg-q5hg 披露 CVE-2026-140102：当中间件以 `ws: true` 开启 WebSocket 代理时，攻击者通过一个发往 `pathFilter` 之外路径的 `Upgrade` 请求，紧接一个 TCP RST，就能触发一个未被捕获的 `error` 事件，**让整个网关进程崩溃**——即使应用已经处理了 `on.error`、server 的 `error` 和 `clientError` 事件也无济于事。CVSS v3.1 评为 7.5（仅可用性影响 High），EPSS 约 1%。本文从防守视角梳理成因、自查、检测与修复。相关技术仅用于**授权环境下的防御验证**。

## 0x00 漏洞速览

| 项目 | 内容 |
| --- | --- |
| CVE 编号 | CVE-2026-140102 |
| 漏洞类型 | CWE-248 Uncaught Exception（未捕获异常 → 远程拒绝服务） |
| CVSS | v3.1 7.5 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`；GitHub 定为 High |
| 影响版本 | `>= 0.8.0, < 2.0.12`；`>= 3.0.0-beta.0, < 3.0.11`；`>= 4.0.0-beta.0, < 4.2.2` |
| 修复版本 | 2.0.12 / 3.0.11 / 4.2.2（三个主线分别修复） |
| 在野情况 | 未见确认在野利用；EPSS 约 1.018%（65 分位）；未入 KEV |
| 公开 PoC | Advisory 内含最小复现（gateway.js + client.js），依赖本地 Node 环境 |
| 前置条件 | `ws: true` 且存在 `pathFilter`；网关端口对攻击者可达；无需认证 |
| 主要参考 | GitHub Advisory GHSA-hvp5-3mrg-q5hg、NVD、上游 PR #1328/1329/1330 与修复提交 |
| 发现者 | samuel871211 |

> 这是一个"低危外观、高危场景"的漏洞：CVSS 只打可用性，但如果你的 API 网关是单点、又没有进程守护，一次请求就能让整站不可用，实际业务影响远超分数。

## 0x01 成因：一条绕过 pathFilter 的 Upgrade 路径

`http-proxy-middleware` 在 `ws: true` 时会接管 HTTP server 的 `upgrade` 事件，用 `proxy.upgrade` 处理 WebSocket 握手。漏洞链条有三段：

1. **`pathFilter` 只过滤普通 HTTP 请求路径**，但攻击者发的是 `Upgrade: websocket` 握手，请求路径（`GET /`）落在 `pathFilter`（如 `/ws`）之外，中间件却仍在 `upgrade` 监听器里处理它；
2. 中间件把这条连接代理出去后，攻击者在极短时间内（Advisory 示例为 100ms）对 socket 执行 TCP RST；
3. RST 在内部 socket 上触发 `ECONNRESET` 的 `error` 事件，**这个错误没有被正确捕获**——即便用户给 `on.error`、`server.on('error')`、`server.on('clientError')` 都挂了处理函数，异常仍会冒泡到顶层，导致 Node 进程以未捕获异常退出。

工程教训三条：

1. **网络库的 `error` 事件必须全覆盖**：`upgrade`/WebSocket 路径往往与主请求路径走不同代码分支，容易被遗漏；
2. **异常边界要放在进程级**：关键网关应配置 `process.on('uncaughtException')` + 进程守护（systemd/PM2/k8s 重启策略）兜底；
3. **`pathFilter` 不能当作安全边界**：它是路由规则，不是访问控制；鉴权要在代理前后独立实现。

## 0x02 可执行自查命令

以下命令为只读盘点与版本核对，针对你自己授权的部署。

```bash
# 1) 盘点项目里安装的版本（npm / pnpm / yarn）
npm ls http-proxy-middleware 2>/dev/null
pnpm why http-proxy-middleware 2>/dev/null
# 全局或 monorepo：
find /path/to/repos -name package.json -not -path '*/node_modules/*' \
  -exec grep -l 'http-proxy-middleware' {} \; 2>/dev/null | head -20

# 2) 直接读取已安装包的版本
node -e "console.log(require('http-proxy-middleware/package.json').version)" 2>/dev/null

# 3) 判断是否在影响范围
#    <2.0.12 / 3.0.0-beta.0~<3.0.11 / 4.0.0-beta.0~<4.2.2 需升级

# 4) 静态检查是否以 ws:true + pathFilter 组合使用（高风险配置）
grep -RInE 'ws\s*:\s*true|createProxyMiddleware|pathFilter' /path/to/app/src 2>/dev/null | head -40

# 5) 确认网关进程是否有守护/自动重启（决定 DoS 的实际影响）
systemctl status <your-gateway-service> 2>/dev/null | grep -iE 'Active|Restart'
ps -ef | grep -iE '[p]m2|[n]ode.*gateway' | head

# 6) 确认网关端口暴露面（只读）
ss -tlnp 2>/dev/null | grep -E ':3000|:8080|:5056'   # 按实际端口调整
```

判定要点：

- 版本落在上述三个受影响区间，且使用了 `ws: true` → 在影响范围；
- 网关无进程守护、端口对公网可达 → 一次 RST 即可造成持续 outage，优先级最高；
- 即便版本已修复，也建议补上进程级异常兜底（见修复章节）。

## 0x03 检测规则

**日志与进程监控**：本漏洞的可观测信号是"网关进程意外重启/退出"与"`ECONNRESET` 异常"。

```bash
# 检索 Node 进程日志里的未捕获异常与 ECONNRESET
grep -iE 'Unhandled|uncaughtException|ECONNRESET|read ECONNRESET' /var/log/<gateway>/*.log 2>/dev/null | tail -30

# 观察进程是否频繁重启（systemd）
journalctl -u <your-gateway-service> --since '1 hour ago' 2>/dev/null \
  | grep -iE 'Stopped|Started|Scheduled restart|Main process exited' | tail -30

# 统计 WebSocket Upgrade 请求中 pathFilter 之外路径的来源
grep -iE 'Upgrade: websocket' /var/log/nginx/access.log 2>/dev/null \
  | grep -vE ' /ws ' | awk '{print $1}' | sort | uniq -c | sort -rn | head
```

**Suricata 风格（边界侧，只告警）**：检测指向网关端口、带 `Upgrade: websocket` 但路径不在白名单的握手。

```suricata
# $GW_HOSTS 为你的网关服务器组；/ws 为示例白名单路径，按实际调整
alert http any any -> $GW_HOSTS any ( \
    msg:"LOCAL WebSocket Upgrade to non-allowlisted path on proxy gateway"; \
    http.header; content:"Upgrade|3a| websocket"; nocase; \
    http.uri; content:!"/ws"; \
    flow:established,to_server; \
    sid:1000072; rev:1; \
    classtype:attempted-dos;)
```

**SIEM 检测思路（Sigma 风格）**：把"网关进程非计划重启"与"短时间内多个不同来源的 WebSocket 握手失败/RST"关联起来；若在窗口内同时出现，按 DoS 事件升级。

## 0x04 修复与加固

1. **升级到修复版本**（首选）。三个主线分别升级：

```bash
# 选择与你当前主版本对应的修复版本
npm install http-proxy-middleware@2.0.12    # 2.x 线
# 或
npm install http-proxy-middleware@3.0.11    # 3.x 线
# 或
npm install http-proxy-middleware@4.2.2     # 4.x 线

npm ls http-proxy-middleware   # 复核
```

2. **进程级异常兜底（纵深防御）**：即使升级后，也建议让网关在异常时不直接退出。

```javascript
// 防御性兜底示例：记录异常并让进程受守护重启，而不是裸崩
process.on('uncaughtException', (err) => {
  console.error('[gateway] uncaught exception:', err && err.stack);
  // 记录后交由进程守护（systemd/PM2）重启；避免在此处继续处理请求
});
process.on('unhandledRejection', (reason) => {
  console.error('[gateway] unhandled rejection:', reason);
});
```

> 注意：`uncaughtException` 只是兜底，不能替代修复；发生异常后进程状态可能已不一致，应配合守护进程重启。

3. **配置进程守护与重启策略**：

```ini
# /etc/systemd/system/gateway.service 关键片段
[Service]
Restart=always
RestartSec=2
ExecStart=/usr/bin/node /opt/gateway/index.js
```

k8s 环境确保配置了 liveness probe 与 `restartPolicy: Always`。

4. **网络收敛**：网关端口不对公网无差别开放，前置 WAF/负载均衡限制来源与连接速率，对异常 RST 模式做限速。

5. **`pathFilter` 不是安全边界**：若用它区分内外网，改为在代理前后显式做鉴权；WebSocket 握手路径单独校验。

## 0x05 官方与参考

- GitHub Advisory GHSA-hvp5-3mrg-q5hg（含 PoC、影响版本与修复版本）：<https://github.com/advisories/GHSA-hvp5-3mrg-q5hg>
- 上游安全公告：<https://github.com/chimurai/http-proxy-middleware/security/advisories/GHSA-hvp5-3mrg-q5hg>
- NVD 详情：<https://nvd.nist.gov/vuln/detail/CVE-2026-140102>
- 修复 PR：#1328 / #1329 / #1330（chimurai/http-proxy-middleware）
- 发布页：v2.0.12 / v3.0.11 / v4.2.2

## 0x06 授权声明

本文所有自查命令、检测规则与加固代码，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、可用性审计与安全加固。请勿对未授权的网关服务发送构造的 Upgrade/RST 请求或执行任何形式的利用行为；文中代码为防御性修复示意，不构成攻击指引。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
