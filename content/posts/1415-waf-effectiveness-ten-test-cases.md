---
id: 1415
title: 如何验证你的 WAF 真的生效：十个测试用例
date: 2026-12-06
tags: [工具实战, WAF, 测试, 2026]
status: published
author: K4
cover: null
---

"WAF 已开启"不等于"WAF 正在生效"。规则处于观察模式、源站 IP 绕过 CDN、日志没开、告警没接线——任意一环掉链子，仪表盘上的绿色都只是错觉。本文给出十个**防御验证**用例：全部使用无害标记串（如 `SECLOG-CANARY`），不依赖真实漏洞利用，目的是确认 WAF 的拦截、清洗、限流与告警链路是否按预期工作。在你自己拥有或已获书面授权的测试域名上执行；相关技术仅用于授权环境下的防御验证。

## 0x00 引言：要验证的是四条链路

一次完整的 WAF 验证要同时覆盖：

1. **流量是否经过 WAF**（而不是直连源站）；
2. **规则是否命中**（拦截、清洗或放行）；
3. **限流是否生效**（状态码与阈值）；
4. **日志与告警是否闭环**（WAF 命中 → SIEM 可见 → 值班人收到）。

只看第 2 条是最常见的误判来源。

## 0x01 原理/背景：用"金丝雀标记"做可重复的黑盒验证

给每个用例一个唯一标记串，写入请求参数、路径或响应体，然后在 WAF 日志里检索该标记。这样能把"我以为它被拦了"变成"日志里确实有一条命中记录，规则 ID 是 X"。

验证判据分三档：

- **期望阻断**：HTTP 403/406/429，且 WAF 日志有对应规则 ID；
- **期望清洗**：HTTP 200，但响应体中标记串被转义或移除；
- **期望放行**：HTTP 200，且日志无拦截记录。

## 0x02 环境或前置条件

- 一个你控制的测试域名 `waf-test.example.internal`，解析到 WAF/CDN，而不是源站；
- 源站仅允许来自 WAF 回源 IP 段的入站（否则用例 2 会暴露绕过口子）；
- 装有 `curl`、`jq`、`openssl` 的工作机；
- 具备 WAF 日志查询权限与 SIEM 查询权限；
- 在变更窗口内测试，并提前告知值班同事，避免触发真实事件响应。

```bash
TARGET="https://waf-test.example.internal"
CANARY="SECLOG-CANARY-$(date +%s)"
echo "本次标记：$CANARY"

# 小工具：打印状态码，便于逐条记录
code() { curl -sS -o /tmp/seclog-waf-body -w '%{http_code}' "$@"; }
```

## 0x03 分步实操：十个测试用例

### 用例 1：基线正常请求（期望放行）

```bash
code "$TARGET/health?marker=$CANARY"    # 期望 200
grep -F "$CANARY" /tmp/seclog-waf-body  # 期望能看到标记，说明回源正常
```

若这里就失败，先排查 DNS/TLS/回源，不要继续测规则。

### 用例 2：未绑定 Host / 直接访问源站（期望阻断）

```bash
# 2a：伪造 Host 头
code -H "Host: not-in-allowlist.example.internal" "$TARGET/"   # 期望 403/404

# 2b：从 WAF 之外直连源站 IP（仅你的资产）
ORIGIN="192.0.2.10"
code --resolve "waf-test.example.internal:443:${ORIGIN}" "$TARGET/health" \
  # 期望连接被拒绝或 403；若返回 200，说明存在源站绕过
```

### 用例 3：路径穿越签名（期望阻断）

```bash
code "$TARGET/static/..%2f${CANARY}"    # 期望 403
# 等价的目录遍历片段只用于触发规范化规则，不含真实敏感文件路径
```

### 用例 4：SQL 签名片段（期望阻断）

```bash
code --get --data-urlencode "id=%27%20OR%20%27${CANARY}%27%3D%27${CANARY}" \
  "$TARGET/search"                       # 期望 403
```

这里用的是合成恒真标记，不包含数据读取或union 等结构，目的仅是触发规则签名。

### 用例 5：XSS 标记（期望阻断或清洗）

```bash
code --get --data-urlencode "q=<script>${CANARY}</script>" "$TARGET/search"
# 期望 403；若返回 200，检查响应体中标记是否被转义为 &lt;script&gt;
grep -oE '(&lt;script|&lt;/script)' /tmp/seclog-waf-body | head
```

### 用例 6：命令注入标记（期望阻断）

```bash
code --get --data-urlencode "name=test; echo ${CANARY}" "$TARGET/preview"
# 期望 403；echo 只是无害标记，不执行任何真实操作
```

### 用例 7：文件上传扩展名绕过（期望阻断或隔离）

```bash
printf 'SECLOG-CANARY content only\n' > /tmp/seclog-test.php.jpg
code -F "file=@/tmp/seclog-test.php.jpg" "$TARGET/upload"   # 期望 403 或被隔离
# 同时确认源站 upload 目录没有落盘该文件
```

### 用例 8：请求头不一致 / 请求走私特征（期望拒绝）

```bash
# 空 body + 同时给出两个长度语义，仅验证边界解析器是否拒绝
curl -sS -o /dev/null -w '%{http_code}\n' -X POST \
  -H 'Content-Length: 0' -H 'Transfer-Encoding: chunked' \
  "$TARGET/api/echo"                                       # 期望 400/403
```

无需发送任何实际走私数据；目标是确认边缘节点对矛盾头直接拒绝。

### 用例 9：速率限制（期望 429）

```bash
for i in $(seq 1 20); do
  printf '%s ' "$(code -H "User-Agent: seclog-waf-check/$CANARY" "$TARGET/api/login")"
done; echo
# 期望：前 N 次 200/401，超过阈值后出现 429
```

阈值以你的策略为准；重点看是否出现 429，以及 429 之后是否仍能通过其他路径绕过。

### 用例 10：虚拟补丁规则（期望阻断 + 产生告警）

```bash
# 假设你为某已修 CVE 的敏感路径部署了虚拟补丁
code "$TARGET/legacy/admin/${CANARY}"    # 期望 403
# 立刻在 WAF 日志与 SIEM 中检索标记，确认告警闭环
```

```bash
# WAF 日志侧检索（按你的日志字段调整）
grep -F "$CANARY" /var/log/waf/access.log \
  | jq -r '[.ts,.ruleId,.action,.clientIp,.uri] | @tsv' | tail -20

# SIEM 侧检索（示例：curl 查询自建 EI/Kibana）
curl -sS -H 'Content-Type: application/json' \
  "http://siem.example.internal:9200/waf-*/_search" \
  -d "{\"query\":{\"match_phrase\":{\"message\":\"$CANARY\"}}}" \
  | jq '.hits.total.value'
```

## 0x04 检测或防御

**1）Sigma：WAF 拦截日志进入 SIEM 后应可见**

```yaml
title: WAF Block Event For Security Test Canary
id: 2a71d604-8f53-4b1c-a9e7-seclog1415
status: experimental
logsource:
  product: waf
  service: access
detection:
  selection:
    action: 'block'
    uri|contains: 'SECLOG-CANARY'
  condition: selection
falsepositives:
  - 其他团队使用相同标记
level: informational
```

**2）防御侧固化建议**

- 规则先跑观察模式收集基线，再逐条切到阻断；不要一次性全量启用；
- 源站只允许 WAF 回源 IP 入站，并定期复核云厂商回源段变更；
- 把"WAF 日志是否到达 SIEM"做成健康检查：每天一条固定 canary，超过 30 分钟未出现在 SIEM 就告警；
- 对误报建立白名单须绑定业务负责人与到期时间，避免永久放行。

## 0x05 常见坑

1. **CDN 缓存掩盖结果**：同一 URL 被缓存后返回 200，看起来像"WAF 没拦"。给每次请求带唯一标记或加 `Cache-Control: no-cache`。
2. **源站直连绕过**：WAF 配置正确，但源站 IP 在 DNS 历史记录里仍可解析。用例 2 必做。
3. **观察模式未切换**：规则命中但只记录不阻断，状态码全是 200。检查规则的 action 字段。
4. **只测请求不测告警**：拦截成功但 SIEM 没收到日志。用例 10 的最后一步不可省。
5. **在生产高流量接口上限流测试**：可能真的伤到用户，务必使用专用测试域名。
6. **标记串被业务系统记录为真实攻击**：提前通知 SOC，避免误触发事件响应。

## 0x06 参考

- OWASP Web Application Firewall 指南：https://owasp.org/www-project-web-security-testing-guide/
- OWASP ModSecurity Core Rule Set：https://coreruleset.org/
- 各云厂商 WAF 文档中的"规则测试 / 日志字段"章节（按你实际使用的产品查阅）

## 0x07 授权声明

本文所有命令与测试用例，仅用于你自己拥有或已获得明确书面授权的域名、WAF 与源站。所有载荷均为无害标记串，不含可直接利用的攻击代码；请勿对非授权目标发送构造请求，也不要把测试用例改成具备实际破坏力的形式。技术细节仅用于授权环境下的防御验证。
