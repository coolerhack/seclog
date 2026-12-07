---
id: 1426
title: OAuth2 授权码流程的三大经典漏洞：state 缺失、redirect_uri 失控与 PKCE 缺席
date: 2026-12-07
tags: [漏洞原理, OAuth2, 授权码流程, 2026]
status: published
author: K4
cover: null
---

OAuth2 授权码流程本身设计得相当稳健，但实现方常犯的三类错误——`state` 不与会话绑定、`redirect_uri` 用模糊匹配、公共客户端不做 PKCE——足以把"授权码"变成"账号接管入口"。本文按原理 → 前置条件 → 分步自查与修复 → 检测规则的顺序讲清这些问题；所有令牌与授权码示例都来自你自己的测试环境。相关技术仅用于**授权环境下的防御验证**。

## 0x00 引言：一次授权码流程的正确时序

```
客户端生成 state + code_verifier（PKCE）
  → 跳转到授权端点（带 state、code_challenge、精确 redirect_uri）
  → IdP 校验用户身份，把 code 回调到已注册的 redirect_uri
  → 客户端校验 state 与本地会话一致
  → 用 code + code_verifier + 同一 redirect_uri 换 token
  → code 一次性使用，token 按过期时间管理
```

下面三类问题，分别破坏上面的一到两个环节。

## 0x01 原理/背景：三大经典漏洞

**1）`state` 缺失或未绑定会话（CSRF / 登录 CSRF）**

`state` 的作用是让客户端确认"这次回调是我自己发起的那次请求"。如果授权请求不带 `state`，或者 `state` 写在 URL/全局常量里而不与当前用户会话绑定，攻击者可以让受害者浏览器完成一次攻击者发起的授权，再把得到的 code 绑定到攻击者账号上——典型后果是账号绑定劫持或登录 CSRF。

**2）`redirect_uri` 失控（授权码泄露）**

授权端点会把 code 送到 `redirect_uri`。如果客户端允许攻击者控制该参数，或使用通配符/未锚定正则做"前缀匹配"，攻击者就能把 code 送到自己控制的域名，再用 code 换取 token。防御要点是**精确匹配预设白名单**，不接受任何动态传入的 URI，尤其不能做 `startswith` 或 `contains` 判断。

**3）公共客户端缺少 PKCE（授权码截获重放）**

原生应用、SPA 等公共客户端无法安全保存 client_secret。PKCE（RFC 7636）用 `code_verifier` / `code_challenge` 把授权请求与换 token 的请求绑定：即使授权码被截获，攻击者没有 verifier 也无法兑换。使用 `S256` 方法，不要使用已废弃的 `plain`。

## 0x02 环境或前置条件

- 你自己的 OAuth2 客户端测试应用与授权服务器（ staging 环境）；
- `curl`、`jq`、浏览器开发者工具；
- 服务端源码仓库可搜索；
- 测试用的账号与客户端 ID/Secret，均不来自生产系统。

## 0x03 分步实操：自查 → 修复 → 验证

### 步骤 1：在代码里定位授权与回调逻辑

```bash
# 找出授权请求构造点：检查是否带 state、code_challenge、精确 redirect_uri
rg -n 'authorize|redirect_uri|state|code_challenge|response_type' \
  -g '*.py' -g '*.js' -g '*.ts' -g '*.java' -g '*.go' . | head -100

# 找出不安全匹配：通配符、前缀判断、未锚定正则
rg -nE 'startswith\(|contains\(|StrContains|startsWith\(|redirect_uri.*(\*|\.\*|\?)' \
  -g '*.py' -g '*.js' -g '*.ts' -g '*.java' -g '*.go' . | head -80

# 找出回调中是否校验 state 与 code 一次性使用
rg -n 'callback|/oauth/|state|invalid_grant|code' -g '*.py' -g '*.js' -g '*.ts' . | head -100
```

### 步骤 2：抓一次自己应用的授权请求

在浏览器开发者工具 Network 面板中完成一次 staging 登录，复制授权请求 URL，只检查参数结构（不要复制 token/code 到日志或聊天工具）：

```bash
# 只看 Location 头的参数名结构，必要时先做脱敏
curl -sS -D - -o /dev/null "$STAGING_AUTH_URL" \
  | grep -i '^location:' \
  | grep -oE 'client_id|redirect_uri|response_type|scope|state|code_challenge|code_challenge_method'
```

期望出现的参数：`state`、`code_challenge`、`code_challenge_method=S256`、`redirect_uri` 与注册值完全一致。

### 步骤 3：写出正确的 state 与 PKCE 实现

```python
import base64
import hashlib
import secrets
from urllib.parse import urlencode

from flask import abort, request, session

CLIENT_ID = "staging-client"
AUTH_ENDPOINT = "https://idp.example.test/oauth/authorize"
ALLOWED_REDIRECT_URIS = {"https://app.example.test/oauth/callback"}


def build_authorize_url() -> str:
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)          # 43–128 字符
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")

    session["oauth_state"] = state
    session["oauth_verifier"] = verifier          # 留在服务端会话中，不下发

    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": next(iter(ALLOWED_REDIRECT_URIS)),
        "scope": "openid profile",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return AUTH_ENDPOINT + "?" + urlencode(params)


@app.get("/oauth/callback")
def callback():
    # state 必须与当前会话绑定，且只能使用一次
    expected = session.pop("oauth_state", None)
    if not expected or request.args.get("state") != expected:
        abort(400, "state mismatch")

    code = request.args.get("code", "")
    if not code:
        abort(400, "missing code")
    # 下一步：用 code + session.pop("oauth_verifier") 兑换 token
    return "ok"
```

要点：`state` 只有一次机会、与会话绑定；`code_verifier` 保存在服务端会话，绝不出现在授权 URL 里。

### 步骤 4：把 redirect_uri 改成精确白名单

```python
# 正例：集合内精确匹配；拒绝一切动态 URI
redirect_uri = request.args.get("redirect_uri", "")
if redirect_uri not in ALLOWED_REDIRECT_URIS:
    abort(400, "invalid redirect_uri")

# 反例（不要这样做）：前缀匹配会让攻击者域名有机会被接受
# if redirect_uri.startswith("https://app.example.test"): ...
```

在授权服务器上也要把客户端的 redirect URI 注册为精确值，不启用通配或 localhost 泛化；开发环境的 `http://localhost` 回调不要带到生产客户端配置里。

### 步骤 5：验证换 token 环节与 code 一次性

用 staging 环境自己产生的测试 code 做一次兑换（不要把真实 token 贴进日志）：

```bash
curl -sS -X POST "https://idp.example.test/oauth/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode 'code=TEST_CODE_FROM_STAGING' \
  --data-urlencode 'redirect_uri=https://app.example.test/oauth/callback' \
  --data-urlencode "code_verifier=${TEST_VERIFIER}" \
  -u "${STAGING_CLIENT_ID}:${STAGING_CLIENT_SECRET}" \
  | jq '{has_access_token: has("access_token"), token_type: .token_type}'
```

验证标准：

- 同一 `code` 再次兑换必须失败（返回 `invalid_grant`）；
- 修改 `redirect_uri` 后兑换必须失败；
- 去掉或替换 `code_verifier` 后兑换必须失败；
- `state` 不匹配的回调在客户端处直接 400，且不发起兑换请求。

## 0x04 检测或防御

**应用日志检测（Sigma 风格）**：

```yaml
title: OAuth2 回调出现 state 校验失败或授权码重放
logsource:
  product: application
  service: oauth-client
detection:
  selection_state:
    event: 'oauth_state_mismatch'
  selection_replay:
    event: 'oauth_code_reuse'
    error: 'invalid_grant'
  selection_redirect:
    event: 'oauth_redirect_uri_rejected'
  condition: selection_state or selection_replay or selection_redirect
falsepositives:
  - 用户同时打开多个登录标签页导致较早的 state 失效（需结合 IP/UA 判断）
level: medium
```

**Nginx 日志快速检索**：

```bash
# 关注回调路径上带外部域名的 redirect_uri 参数（只读）
grep -E '/oauth/callback' /var/log/nginx/access.log \
  | grep -iE 'redirect_uri=.*(https?%3A%2F%2F|//)' | head -30

# 关注回调返回 400 的集中出现，可能是批量 state 探测
grep -E '/oauth/callback' /var/log/nginx/access.log \
  | awk '$9 == 400 {print $1, $4}' | sort | uniq -c | sort -rn | head -30
```

**防御清单**：

1. `state`  CSPRNG 随机、与会话绑定、一次性消费；
2. `redirect_uri` 精确白名单，服务端与 IdP 配置双重校验；
3. 公共客户端强制 PKCE `S256`；机密客户端也建议开启；
4. 授权码短时效、一次性，兑换时校验 `client_id`、`redirect_uri`、`code_verifier` 一致；
5. 不在 URL、日志、Referer 中泄漏 code/token；回调页面设置 `Referrer-Policy: no-referrer`；
6. 对 state 失败与 code 重放告警做监控，作为账号接管尝试的早期信号。

## 0x05 常见坑

- **把 state 当随机数常量**：全局固定值或未绑定会话，等于没有 CSRF 防护。
- **校验顺序错误**：先兑换 code 再校验 state，会让攻击者绕过客户端的 CSRF 检查。
- **redirect_uri 前缀匹配**：`startswith`、未锚定正则、允许子域通配，都是授权码泄露的常见入口。
- **PKCE 用 plain**：`code_challenge_method=plain` 已不推荐；应始终使用 S256。
- **在开发配置里留 localhost 回调**：生产客户端配置里残留本地回调会让拦截本地流量的攻击变得可行。
- **code 被写进访问日志**：URL 查询串里的 code 会被 Nginx 默认记录，应脱敏或改用 POST 回调（若 IdP 支持）。
- **依赖隐式流程**：`response_type=token` 的隐式流程已过时，新应用应使用授权码 + PKCE。

## 0x06 参考

- RFC 6749（OAuth 2.0 Authorization Framework）：<https://www.rfc-editor.org/rfc/rfc6749>
- RFC 7636（PKCE）：<https://www.rfc-editor.org/rfc/rfc7636>
- RFC 9700（OAuth 2.0 Security Best Current Practice）：<https://www.rfc-editor.org/rfc/rfc9700>
- OWASP OAuth 2.0 安全速查：<https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html>

## 0x07 授权声明

本文所有自查命令、示例代码与检测规则，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、代码审计与安全加固。请勿对未授权应用构造授权请求、尝试重定向授权码或重放令牌。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
