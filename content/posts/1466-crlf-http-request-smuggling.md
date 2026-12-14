---
id: 1466
title: CRLF 注入与 HTTP 请求走私的原理差异：防守方的识别与加固
date: 2026-12-14
tags: [漏洞原理, 请求走私, HTTP, 2026]
status: published
author: K4
cover: null
---

CRLF 注入（`\r\n`，即回车换行）与 HTTP 请求走私（HTTP Request Smuggling）经常被混为一谈：前者是「往协议里塞换行」的**注入原语**，后者是「前后端对请求边界理解不一致」导致的**协议层攻击**。二者有交集（走私常借助 CRLF 构造畸形头），但成因、利用位置与防御手段并不相同。本文面向防守方，讲清两者的原理差异、给出可照做的自查与检测命令、并落到修复。所有操作仅用于**授权环境下的防御验证**。

## 0x00 引言：一个「换行」，两种问题

- **CRLF 注入**：用户输入被拼进 HTTP 头（如 `Set-Cookie`、重定向 `Location`）时未过滤 `\r\n`，攻击者注入换行即可**新增/篡改响应头**，甚至拆分出新的响应（HTTP 响应拆分）。
- **HTTP 请求走私**：前端（CDN/反向代理）与后端（源站）对**同一个 HTTP 流如何切分请求**理解不一致（尤其 `Content-Length` 与 `Transfer-Encoding` 同时存在时），攻击者让前端认为是一个请求、后端认为是两个，从而把「走私」的请求前缀注入到下一个正常请求之前。

一句话区分：**CRLF 注入改的是「头的内容」，请求走私改的是「请求的边界」。**

## 0x01 原理/背景

### 1. CRLF 注入

HTTP 头以 `\r\n` 分隔，空行（`\r\n\r\n`）标志头结束。若应用把用户输入直接拼进头：

```
Set-Cookie: lang=<用户输入>
```

输入中含 `\r\nSet-Cookie: admin=1`，就会在响应里多出一个头。若注入 `\r\n\r\n` 加 HTML/JS，则形成响应拆分，可导致缓存投毒、XSS、会话固定等。

成因：对进入响应头的用户输入未做 `\r`/`\n` 过滤或编码。

### 2. HTTP 请求走私

HTTP/1.1 支持两种定义消息体长度的方式：

- `Content-Length`（CL）：用字节数声明 Body 长度。
- `Transfer-Encoding: chunked`（TE）：用分块编码声明 Body 结束（以 `0\r\n\r\n` 结束）。

当请求同时出现 CL 与 TE 时，RFC 规定应 **TE 优先并拒绝可疑请求**，但许多前端/后端实现处理不一致，产生两类经典组合：

- **CL.TE**：前端按 CL 处理，后端按 TE 处理；
- **TE.CL**：前端按 TE 处理，后端按 CL 处理。

前端把整个流当成一个请求转发，后端按自己的理解切出「第一个请求 + 残留的第二个请求」。残留部分会被拼到下一个用户请求前面，造成：绕过前端 ACL、劫持他人请求、缓存投毒、泄露他人凭据。

成因：**前后端对消息边界的解析差异**，而不是单纯的输入过滤缺失。

### 3. 差异对比表

| 维度 | CRLF 注入 | HTTP 请求走私 |
| --- | --- | --- |
| 本质 | 头注入（注入原语） | 请求边界解析不一致（协议层） |
| 注入位置 | 响应头 / 请求头 | 请求行的长度字段与分块体 |
| 关键字符 | `\r\n` | `Content-Length` + `Transfer-Encoding` 组合 |
| 主要后果 | 响应拆分、头篡改、缓存投毒 | 请求劫持、ACL 绕过、缓存投毒 |
| 修复重点 | 过滤/编码换行，禁用用户控制头 | 前后端解析一致、规范化、拒绝歧义请求 |

## 0x02 环境与前置条件（靶场，勿用于生产）

- 隔离靶场：本地 Docker 起的代理 + 后端（如 Nginx + 后端服务），或使用专门的走私/CRLF 靶场镜像，**仅主机网络**。
- 工具：`curl`、`python3`（用原始 socket 精确控制字节）、`nc`。
- 前提：能观察到「前端如何转发」「后端如何解析」，且只针对自己的环境。

```bash
mkdir -p ~/http-lab && cd ~/http-lab
command -v curl && python3 --version
# 记录前端与后端软件版本（用于判断已知的 CL/TE 解析差异）
curl -sI http://127.0.0.1 2>/dev/null | grep -iE 'server|via|x-cache' | head
```

## 0x03 分步实操（防守方如何验证解析一致性）

> 目的是理解原理、验证自己的链路是否存在歧义解析，**不含对第三方的利用载荷**。

### 步骤一：确认是否对外暴露歧义头

用受控请求观察链路对 `Content-Length` 与 `Transfer-Encoding` 的处理（只发给自己的靶场）：

```bash
# 观察代理/后端返回的头，确认是否规范化了长度字段
curl -s -D - -o /dev/null \
  -H 'Content-Length: 6' \
  -H 'Transfer-Encoding: chunked' \
  http://127.0.0.1/ 2>/dev/null | head -20
```

判定要点：健康的链路应**拒绝**同时含 CL 与 TE 的请求，或统一规范化，而不是透传歧义。

### 步骤二：用原始 socket 观察边界处理（自己的靶机）

```python
#!/usr/bin/env python3
# boundary_probe.py —— 只连接你自己的靶机，打印原始响应，验证前后端解析是否一致
import socket, sys

host, port = sys.argv[1], int(sys.argv[2])
# 发送一个仅含标准 CL 的最小请求，观察响应是否符合预期（不含任何走私内容）
req = (
    "GET / HTTP/1.1\r\n"
    f"Host: {host}\r\n"
    "Content-Length: 0\r\n"
    "Connection: close\r\n"
    "\r\n"
)
s = socket.create_connection((host, port), timeout=5)
s.sendall(req.encode())
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
s.close()
print(data.decode("utf-8", "ignore")[:2000])
```

```bash
python3 boundary_probe.py 127.0.0.1 80
# 关注：响应状态、是否出现 400（拒绝）、响应体是否与预期一致
```

### 步骤三：验证 CRLF 过滤（自己的靶机）

在应用中把进入响应头的用户输入改为「过滤 `\r`/`\n` 或白名字符」后，重复请求，确认头中不再出现注入的换行——这是根治手段。

## 0x04 检测与防御

**检测（日志与流量）**：

```bash
# 访问日志中检索同时出现 CL 与 TE 的可疑请求（按日志格式调整）
grep -iE 'transfer-encoding|content-length' /var/log/nginx/access.log 2>/dev/null | tail -50

# 检索头值中的编码换行（%0d%0a / %0a / %0d）
grep -iE '%0d%0a|%0d|%0a|\\r\\n' /var/log/nginx/access.log 2>/dev/null | tail -50
```

**Suricata 规则示例（仅告警，需按实际调优）**：

```
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS ( \
  msg:"SUSPICIOUS request with both Content-Length and Transfer-Encoding"; \
  flow:established,to_server; \
  http.header; content:"Content-Length"; \
  http.header; content:"Transfer-Encoding"; \
  sid:2026100002; rev:1; )
```

**加固要点**：

1. **规范化并统一解析链**：在边缘（CDN/WAF/反向代理）拒绝同时含 `Content-Length` 与 `Transfer-Encoding` 的请求，或对二者做严格一致性校验；保持前后端使用同一 HTTP 解析实现/版本。
2. **禁用/校正 TE 处理**：如业务不需要分块上传，可在前端剥离或拒绝 `Transfer-Encoding: chunked`；确保后端对畸形分块（如非法结束块）返回 400。
3. **CRLF 过滤与白名单**：对进入任何 HTTP 头的用户输入，过滤或编码 `\r`/`\n`；尽量用框架提供的 `setHeader` API 而非字符串拼接；对重定向目标、Cookie 值做白名单校验。
4. **HTTP/2 下游化**：尽可能用 HTTP/2 与后端通信（无 CL/TE 歧义），降低走私面。
5. **及时更新**：保持代理、负载均衡、源站软件为最新稳定版，修复已知的 CL/TE 解析差异。
6. **缓存与会话防护**：对缓存键做严格校验，限制可被投毒的缓存内容；敏感操作二次校验，降低请求劫持后果。

**SIEM 检测思路**：关联「同一源 IP 发送 CL+TE 歧义请求或含 `%0d%0a` 的头」与「后端出现解析错误、异常 400、或缓存命中内容异常」，命中后检查是否存在缓存投毒或请求劫持迹象。

## 0x05 常见坑

- **把走私当普通 CRLF 处理**：只过滤头里的换行无法解决前后端边界解析差异，必须从链路一致性入手。
- **只防 CL.TE 忽视 TE.CL**：两种组合都要测，且不同代理/后端组合表现不同。
- **过度依赖 WAF**：WAF 自身的解析若与后端不一致，反而可能引入新的走私面。
- **忽视 HTTP/2/3 降级**：从 HTTP/2 降级到 HTTP/1.1 的边界处最容易出现解析差异，应重点验证。

## 0x06 参考

- OWASP：HTTP Request Smuggling <https://owasp.org/www-community/vulnerabilities/Request_Smuggling>
- PortSwigger Web Security Academy：HTTP request smuggling / CRLF injection <https://portswigger.net/web-security/request-smuggling>
- RFC 9112（HTTP/1.1 消息长度与 TE 优先级）：<https://www.rfc-editor.org/rfc/rfc9112>
- CWE-113（HTTP Response Splitting）/ CWE-444（Inconsistent Interpretation of HTTP Requests）<https://cwe.mitre.org/data/definitions/444.html>

## 0x07 授权声明

本文所有自查命令、探测脚本与加固步骤，仅用于**你自己拥有或已获得明确书面授权的系统**上的防御验证与安全加固。请勿对未授权的 Web 服务、代理或他人系统发送畸形/走私请求；文中内容为防守方识别与收敛风险之用途，不构成攻击指引。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
