---
id: 1435
title: Burp Suite 进阶一：宏与会话处理让授权测试不再被登录态打断
date: 2026-12-09
tags: [工具实战, 会话处理, Burp Suite, 2026]
status: published
author: K4
cover: null
---

做授权测试或自家应用的回归验证时，最耗时的往往不是找漏洞，而是“测着测着登录态掉了”：CSRF token 每次刷新、会话过期、请求里带一次性 nonce。Burp Suite 的**宏（Macro） + 会话处理规则（Session Handling Rule）**就是为了自动维持这些状态。本文用一台你自己搭建的靶场应用，完整走一遍“录制宏 → 定义会话规则 → 挂载到 Scanner/Repeater → 验证 token 自动更新”的流程，并给出检测与防御侧的对应思考。相关技术仅用于**授权环境下的防御验证**。

## 0x01 原理/背景：宏与会话处理解决什么问题

一次“带状态”的请求通常由三部分构成：

1. **会话标识**：Cookie / Authorization header，标识“你是谁”；
2. **一次性凭据**：CSRF token、nonce、防重放参数，每次请求或每页都不同；
3. **派生值**：从上一页响应里提取的隐藏字段、小写或编码后的变体。

如果这些值写死，请求发出去就会被服务端拒绝，测试工具会把“401/403/校验失败”误当成“没有漏洞”。宏与会话规则的分工是：

- **宏**：一段可回放的“子流程”，例如“GET /login → 提取 Set-Cookie 与隐藏 token”，它能从响应里抓取指定字段并保存为**宏参数**；
- **会话处理规则**：决定“什么时候运行哪个宏、把抓到的值更新到哪些请求位置（Cookie / header / body 参数）”。

于是每次发请求前，Burp 先跑宏拿到新鲜 token，再把它填进待测请求——登录态就不会掉。

> 合规前提：只对**你拥有或已获书面授权**的目标使用。本文所有示例都指向本地靶场（如 DVWA、OWASP Juice Shop），不针对任何第三方站点。

## 0x02 环境或前置条件

- Burp Suite Community 或 Pro（本文界面以 Pro 的 Session Handling 为主；Community 无 Scanner，但宏与会话规则可用）；
- 一台本地靶场：`docker run --rm -p 8080:80 vulnerables/web-dvwa` 或 `docker run --rm -p 3000:3000 bkimminich/juice-shop`；
- 浏览器配置代理指向 Burp（默认 `127.0.0.1:8080`），并安装 Burp 的 CA 证书以解密 HTTPS；
- Proxy 的 intercept 先关闭，避免录制宏时被手动拦截打断。

```bash
# 启动本地靶场（只在你的机器上）
docker run --rm -d --name dvwa -p 8080:80 vulnerables/web-dvwa
curl -sI http://127.0.0.1:8080/ | head -5      # 确认可访问
# 确认 Burp 监听
ss -lntp 2>/dev/null | grep 8080 || netstat -lntp 2>/dev/null | grep 8080
```

## 0x03 分步实操

### 步骤 1：先手工跑通一次登录，观察请求结构

在浏览器里登录靶场，到 Proxy → HTTP history 找到登录 POST，记录：

- Cookie 名（如 `PHPSESSID`）；
- CSRF token 参数名与它在页面里的位置（隐藏表单字段）；
- 登录成功后的跳转。

这一步的目的是明确“要抓什么、往哪填”，不要跳过。

### 步骤 2：录制宏

进入 **Project settings → Sessions → Macros → Add**：

1. 在宏编辑器里选择登录 GET/POST 请求序列（例如 `GET /login.php`），点 **Add** 加入宏；
2. 选中该请求，点 **Configure** 打开详细设置；
3. 在 **Parameters** 标签，点 **Add**：
   - 若 token 在 Set-Cookie 里：来源选 `Set-Cookie header`，输入 cookie 名；
   - 若 token 在响应 HTML 里：用 **Extract from response** 框选 token 值，Burp 会自动生成匹配前后缀；
4. 给抓取到的参数命名，如 `csrf` / `sid`，记住这些名字；
5. 点 **OK** 保存宏，命名为 `login-refresh`。

关键点是第 3 步：**提取规则要足够唯一**（用 token 前后的固定文本做锚点），否则抓错值会让你排查半天。

### 步骤 3：定义会话处理规则

进入 **Project settings → Sessions → Session Handling Rules → Add**：

1. Scope 里把规则挂到 **Scanner / Repeater / Intruder**（按你实际使用的模块）；
2. 在 **Rule actions** 里 **Add → Run a macro**，选择 `login-refresh`；
3. 在宏运行设置里勾选：
   - **Update current request's cookies**：把宏抓到的会话 cookie 更新到当前请求；
   - 或 **Update a parameter in the current request**：指定 CSRF token 参数名，用宏参数值替换；
4. 若 token 来自响应体而非 cookie，用 **Check session is valid** 子规则先判断当前会话是否还有效（例如检测响应里是否出现“Login”字样），无效才触发宏，避免每次都跑登录。

一个典型规则链：

```
IF 请求 URL 匹配登录后的路径
  → Check session is valid（检测响应中是否含 "Logout"）
      IF 无效 → Run macro "login-refresh"
                 → Update current request's cookies
                 → Update parameter "user_token"
```

### 步骤 4：验证宏确实生效

用 Repeater 发一个需要登录的请求，故意把 cookie/token 改成无效值，再看：

- Proxy → HTTP history 里，每次 Repeater 请求前是否多出一条宏的登录请求；
- 目标请求的 token 是否每次都不同；
- 响应是否保持 200 而非跳登录页。

```bash
# 在靶场侧观察访问日志，确认登录请求由 Burp 自动产生
docker logs dvwa 2>&1 | grep -iE 'login|POST' | tail -20
```

若响应仍是登录页，回到步骤 2 检查提取锚点，或到 **Sessions → Trace** 打开跟踪，查看宏每一步抓到的值。

### 步骤 5：导出配置做版本管理

把会话规则与宏纳入项目配置，便于团队复现与审计：

```bash
# Burp 项目文件是有状态的，建议在 UI 中另存为 .burp 项目文件后纳入私有仓库
# 注意：项目文件可能含凭据，务必存放在受控位置
ls -lh ~/burp-projects/dvwa-session.burp
```

## 0x04 检测或防御：换个视角看“自动化会话维持”

宏是测试者的效率工具，同样也是攻击自动化的一环。作为防守方，你应当假设对手能稳定维持会话、自动刷新 token，并据此设计检测：

- **不要把 CSRF token 当成“一次性即可阻挡自动化”的强机制**。它主要防跨站，不防能解析响应的自动化客户端；
- **对高频登录 + 高频业务请求的组合告警**。宏带来的典型特征是“每隔 N 个业务请求就出现一次登录请求”，可在 WAF/SIEM 里对单 IP 的登录频率设基线：

```yaml
title: 异常自动化会话特征：高频登录伴随业务请求
logsource:
  product: web
  service: access_log
detection:
  selection_login:
    uri: '/login*'
    status: 200
  timeframe: 5m
  condition: selection_login | count() > 20
falsepositives:
  - 压测/监控账号（应白名单化并限流）
level: medium
```

- **加固方向**：对登录做速率限制与验证码、对会话做设备指纹与异常地理位置检测、关键操作要求二次认证。这些都比“token 随机”更能对抗自动化。

## 0x05 常见坑

1. **宏里包含了多余请求**：把静态资源也录进宏，导致每次慢且易失败。宏只保留真正产生会话/ token 的请求。
2. **提取锚点太宽泛**：token 值附近的文本不唯一，抓到相邻字段。用更长的上下文做前后缀。
3. **HTTPS 未装 CA**：Burp 看不到明文，无法提取响应里的 token。先装 CA 证书并确认浏览器无告警。
4. **对所有请求都跑宏**：每次都登录既慢又容易被服务端风控。用 **Check session is valid** 只在失效时触发。
5. **把带凭据的项目文件随意提交**：`.burp` 文件可能含 token 与站点数据，必须放私有仓库并加密。
6. **忘记限定 Scope**：规则作用域设成全站，可能对第三方域名也发起登录请求。务必用 URL 范围限制。

## 0x06 参考

- PortSwigger 官方文档：Session handling rules — <https://portswigger.net/burp/documentation/desktop/settings/session-handling>
- PortSwigger 官方文档：Macros — <https://portswigger.net/burp/documentation/desktop/settings/session-handling/macros>
- OWASP CSRF 防护速查表：<https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html>
- DVWA 靶场：<https://github.com/digininja/DVWA>
- OWASP Juice Shop：<https://github.com/juice-shop/juice-shop>

## 0x07 授权声明

本文所有操作、命令与检测规则，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、安全测试与加固。请勿对未授权的第三方站点使用 Burp 宏、会话处理或任何自动化请求。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
