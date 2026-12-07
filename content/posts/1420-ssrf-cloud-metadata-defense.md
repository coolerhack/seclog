---
id: 1420
title: SSRF 从原理到云元数据：把"服务器替你发请求"变成可控边界
date: 2026-12-07
tags: [漏洞原理, SSRF, 云安全, 2026]
status: published
author: K4
cover: null
---

SSRF（Server-Side Request Forgery，服务端请求伪造）的危险之处，在于攻击者不直接访问目标，而是让**位于内网、拥有内网身份的服务器替他发请求**。当这台服务器能访问云元数据服务时，一次"看起来只是个 URL 参数"的问题，就有可能演化为凭据泄露。本文讲清楚原理、给出在你自己环境里可执行的自查与加固命令，并落成检测规则；不提供用于获取或利用云凭据的完整请求链。相关技术仅用于授权环境下的防御验证。

## 0x00 引言：先建立一个心智模型

把应用里的"取 URL"功能想象成一个**代理**：

```
用户输入 URL → 应用服务器发起请求 → 返回响应内容给用户
```

如果这个代理不限制"能访问哪里"，攻击者就能让它访问：

- 本机回环地址（`127.0.0.1`）：绕过外网访问控制，摸到管理接口；
- 内网地址（`10.0.0.0/8`、`192.168.0.0/16`、`172.16.0.0/12`）：探测内网服务；
- 链路本地地址（`169.254.169.254`）：云主机元数据服务，**这里存着实例的临时凭据或启动信息**；
- 非 HTTP 协议（`file://`、`gopher://`、`dict://`）：在支持这些协议的组件里扩大影响面。

关键点：**问题不在"用户能填 URL"，而在"应用对用户指定的目标赋予了不该有的网络位置和身份"**。

## 0x01 原理/背景：三种形态与两类绕过

**三种形态**

| 形态 | 现象 | 排查难度 |
|------|------|---------|
| 回显型 | 响应直接包含目标返回内容 | 低：肉眼可见 |
| 盲 SSRF | 无回显，需靠时间差、DNS 查询或带外通道判断 | 高：要靠日志与流量 |
| 半盲 SSRF | 只返回状态码或错误信息差异 | 中：需结合报错特征 |

**常见注入点**

- 图片/头像抓取、URL 预览、网页转 PDF、Webhook 测试、导入远程文件、RSS 订阅；
- 请求头中的 `X-Forwarded-For` / `Host` 被后端用于拼接 URL；
- 文件包含或模板渲染中隐藏的远程加载能力。

**两类校验绕过**

1. **字符串黑名单绕过**：只过滤 `127.0.0.1` 或 `localhost`，没处理十进制整数、八进制、IPv6 形式、DNS 解析到内网、以及 302 跳转；
2. **校验与实际请求解耦**：先解析一次域名做校验，再把原始字符串交给 HTTP 客户端发起第二次请求（TOCTOU 式缺陷），攻击者让两次解析指向不同地址。

因此正确的防御不是"把关键字过滤全"，而是：**解析 → 规范化 → 校验 IP → 固定已校验的 IP 发起请求 → 禁止重定向到新目标**。

## 0x02 环境或前置条件

需要准备：

- 你自己拥有的一台云主机（AWS / Azure / GCP 任一）与对应 CLI；
- 一台你控制的测试服务器或域名，用于观察"应用是否按预期拒绝外部目标"（只指向自己的资产）；
- 权限：能查看与修改实例元数据选项、能读取应用访问日志、能在测试环境改代码。

```bash
aws --version 2>/dev/null; az version 2>/dev/null | head -5; gcloud --version 2>/dev/null | head -3
```

## 0x03 分步实操

### 步骤 1：盘点"会替用户发请求"的功能点

```bash
# 在应用源码根目录搜索常见的 HTTP 客户端与 URL 参数
rg -n --glob '*.py' --glob '*.js' --glob '*.ts' --glob '*.go' --glob '*.php' \
  '(requests\.(get|post)|httpx\.|fetch\(|axios\.|http\.Get|file_get_contents|urlopen|WebClient)' . \
  | head -80

# 搜索参数名线索
rg -niE '(url|uri|link|target|webhook|image_url|callback)' ./routes ./src ./app 2>/dev/null | head -80
```

把命中的每一处记录下来，回答三个问题：目标是否来自用户输入？能否访问内网？是否跟随重定向？

### 步骤 2：确认云元数据服务的暴露面

**AWS**：检查 IMDSv2 是否已强制（`-` 表示旧版 IMDSv1 仍可用）。

```bash
# 列出你账号下实例的元数据选项（只读）
aws ec2 describe-instances \
  --query 'Reservations[].Instances[].[InstanceId, MetadataOptions.HttpTokens, MetadataOptions.HttpEndpoint, MetadataOptions.HttpPutResponseHopLimit]' \
  --output table
```

**GCP**：检查实例是否开启了遗留端点、是否有过宽的默认服务账号权限。

```bash
gcloud compute instances list --format='table(name,zone,serviceAccounts.email)' | head -30
```

**Azure**：确认 NSG 规则与托管身份使用情况（Azure IMDS 依赖 `Metadata: true` 请求头，应由应用层阻断而非只靠网络层）。

```bash
az network nsg list --query '[].{Name:name, RG:resourceGroup}' -o table
```

### 步骤 3：在测试环境验证应用的边界（只指向你自己的资产）

```bash
# 用一个你控制的测试服务作为"外部目标"，观察应用是否正常拒绝或只允许白名单域名
# 仅做连通性验证，不构造针对云元数据的请求
curl -sS -o /dev/null -w 'test-target HTTP %{http_code}\n' https://your-owned-test.example.invalid/health
```

在应用日志里确认这次请求是否被允许、是否记录了目标地址。若你的应用把任意域名都照单全收，说明缺少白名单。

### 步骤 4：网络层兜底——拒绝链路本地目标

```bash
# Linux：阻止本机应用访问云元数据地址（先在测试机验证，再推广）
sudo iptables -A OUTPUT -d 169.254.169.254/32 -j REJECT
sudo iptables -A OUTPUT -d fd00:ec2::254/128 -j REJECT 2>/dev/null || true

# nftables 等价写法
sudo nft add rule inet filter output ip daddr 169.254.169.254 reject
```

注意：如果应用自身确实需要读取实例元数据（例如通过 IMDS 获取临时凭据），不要简单全局拒绝，而应改为只允许特定进程/用户访问，并在应用层使用 SDK 的 IMDSv2 流程。

**强制 IMDSv2（AWS）**：

```bash
# 对指定实例强制 IMDSv2，并把 hop limit 设为 1（按你的业务评估后执行）
aws ec2 modify-instance-metadata-options \
  --instance-id i-0123456789abcdef0 \
  --http-tokens required \
  --http-endpoint enabled \
  --http-put-response-hop-limit 1
```

### 步骤 5：应用层正确写法（示意）

```python
# 仅作防御性示例：解析 -> 规范化 -> 校验 -> 用已校验的 IP 发起请求
import ipaddress
import socket
from urllib.parse import urlparse

import requests

ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}  # 换成你的白名单

def is_public_ip(ip_text: str) -> bool:
    addr = ipaddress.ip_address(ip_text)
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
    )

def fetch_allowed(url: str, *, timeout: float = 3.0) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("only https is allowed")
    host = parsed.hostname or ""
    if host not in ALLOWED_HOSTS:
        raise ValueError("host not allow-listed")

    # 解析后逐个校验 IP，避免只校验域名字符串
    infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    for info in infos:
        if not is_public_ip(info[4][0]):
            raise ValueError("resolved address is not public")

    # 禁止重定向到未校验目标
    resp = requests.get(url, timeout=timeout, allow_redirects=False)
    resp.raise_for_status()
    return resp.text
```

这个示例的关键不是代码风格，而是四条原则：**协议白名单、域名白名单、解析后 IP 校验、禁止自动跟随重定向**。生产环境还应加上响应大小限制、超时、DNS 重绑定防护（把已校验 IP 绑定到 Host 头再请求）。

## 0x04 检测或防御

**日志检测规则（Nginx 访问日志示例）**：URL 参数里出现内网或链路本地地址。

```nginx
map $request_uri $ssrf_suspect {
    default 0;
    ~*(127\.0\.0\.1|localhost|169\.254\.169\.254|metadata\.google\.internal|10\.[0-9]+\.|192\.168\.) 1;
}
```

**Sigma 风格规则（DNS 侧）**：

```yaml
title: 应用主机解析云元数据域名
logsource:
  product: linux
  service: dns
detection:
  selection:
    query|contains: 'metadata.google.internal'
  condition: selection
level: high
```

**分层防御清单**

1. 应用层：协议与域名白名单，解析后校验 IP，禁止重定向，限制响应体大小；
2. 主机层：出站防火墙拒绝链路本地与内网段（为元数据 SDK 留例外）；
3. 云配置层：AWS 强制 IMDSv2、限制 hop limit；GCP 禁用遗留端点、使用最小权限服务账号；Azure 用 NSG + 应用层拒绝元数据请求头；
4. 身份层：为工作负载使用短期凭据与最小 IAM 策略，避免长期密钥落盘；
5. 运营层：把元数据地址请求纳入告警，定期审计"会发起外部请求"的功能点。

## 0x05 常见坑

- **只过滤 `169.254.169.254` 字符串**：IPv6 形式、十进制整数、DNS 指向内网的域名都能绕过；
- **校验一次、请求二次**：解析校验与实际连接之间目标可变（DNS 重绑定）；
- **跟随 302 重定向**：初始 URL 合法，跳转目标却指向内网；
- **只做入站防护**：SSRF 是出站问题，出站流量往往没有 ACL；
- **把 IMDSv2 当成万能解**：它提高门槛，但应用若把响应内容回显，仍可能泄露敏感信息；
- **WAF 只看 URL**：盲 SSRF 的触发参数可能在 POST body 或请求头里；
- **测试环境用真实云账号**：应优先在隔离的测试账号里验证，避免真实凭据出现在日志中。

## 0x06 参考

- AWS 关于 IMDSv2 的官方文档：<https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html>
- GCP 元数据服务文档：<https://cloud.google.com/compute/docs/metadata/overview>
- Azure IMDS 文档：<https://learn.microsoft.com/azure/virtual-machines/instance-metadata-service>
- OWASP SSRF 防护速查：<https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
- CWE-918（SSRF）：<https://cwe.mitre.org/data/definitions/918.html>

## 0x07 授权声明

本文所有命令、配置与检测规则，仅用于**你自己拥有或已获得书面授权的云账号、主机与应用**上的防御验证与加固。请勿对他人的服务发起构造请求，也不要尝试访问未授权的元数据服务或凭据。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
