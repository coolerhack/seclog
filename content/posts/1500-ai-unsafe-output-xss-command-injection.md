---
id: 1500
title: AI 应用的不安全输出处理与 XSS/命令注入：从渲染到执行的全链路防守
date: 2026-12-23
tags: [AI安全, 输出处理, XSS, 2026]
status: published
author: K4
cover: null
---

很多团队把 Prompt 注入当成 AI 应用的唯一安全议题，却忽略了**模型输出落地的那一公里**：LLM 生成的 HTML 被直接 `innerHTML` 渲染、生成的 shell 命令被直接 `subprocess(shell=True)` 执行、生成的 SQL 被拼进查询、生成的 JSON 被当作配置加载。模型输出本质上是**不可信数据流**，与用户输入没有区别；一旦跨越上下文进入渲染器或执行器，就会产生 XSS、命令注入、SSRF 等经典漏洞。本文给出可照做的工程防线、可运行代码与检测规则，所有验证**仅用于授权环境下的防御验证**。

## 0x00 引言：为什么"AI 说的"不等于"可信的"

在 OWASP LLM Top 10 中，不安全输出处理（Improper Output Handling）与提示注入是一对组合风险：提示注入负责让模型说出攻击者想要的内容，不安全输出处理负责让这些内容在下游被当成代码执行。典型链路：

```text
不可信输入（用户/网页/文档/工具返回）
   → LLM 生成 HTML / 命令 / SQL / URL / 配置
   → 前端渲染（DOM sinks）或后端执行（shell / DB / HTTP 客户端）
   → 脚本执行、主机命令执行、数据泄露
```

防守原则只有一条：**在每一个下游边界重新做一次输入校验与上下文编码，绝不因为"这是模型生成的"而跳过**。

## 0x01 原理与背景：三类高危 sink

| 下游 sink | 危险做法 | 后果 | 正确边界 |
| --- | --- | --- | --- |
| DOM 渲染 | `el.innerHTML = answer`、`dangerouslySetInnerHTML` 直出 Markdown | 存储型/反射型 XSS，窃取会话与 CSRF token | 文本节点赋值 + 白名单净化 + CSP |
| 进程执行 | `os.system(cmd)`、`subprocess.run(cmd, shell=True)` | 命令注入，主机失陷 | 参数数组 + 白名单命令 + 禁止 shell |
| 数据/网络访问 | 字符串拼接 SQL、`requests.get(model_url)` | SQL 注入、SSRF 打云元数据 | 参数化查询 + URL 白名单与私网阻断 |

一个常被忽视的细节：Markdown 渲染器默认通常允许原始 HTML（`<img onerror=...>`、`<script>`、`<svg>`），因此"我们只让模型输出 Markdown"并不自动安全。

## 0x02 环境与前置条件

以下示例基于 Python 3.10+ 与 Node.js 18+，仅用于构建自有应用的防御代码与单元测试：

```bash
# Python 侧依赖（净化与 HTML 转义）
python3 -m pip install 'bleach>=6.1' 'nh3>=0.2'  # 任选其一，推荐 nh3（Rust 实现）

# Node 侧依赖（DOMPurify 服务端净化 + jsdom）
npm install dompurify jsdom

# 建立隔离实验目录，不要在业务生产库直接测试
mkdir -p ~/sec-lab/ai-output-defense && cd ~/sec-lab/ai-output-defense
```

## 0x03 分步实操：把模型输出关进四道闸门

### 第 1 步：后端对模型输出做结构化约束与净化

不要用自由文本承载"When/What/How"，优先让模型输出受 schema 约束的 JSON（如 Pydantic / JSON Schema），并在进入下游前二次校验。

```python
# safe_render.py —— 防御示例：模型输出的安全渲染与命令白名单
import html
import ipaddress
import re
import shlex
import subprocess
from urllib.parse import urlparse

import nh3
from pydantic import BaseModel, Field

# 闸门 1：允许极小的 HTML 白名单，其余一律转义为文本
ALLOWED_TAGS = {"p", "br", "strong", "em", "code", "pre", "ul", "ol", "li"}
ALLOWED_ATTRS: dict[str, set[str]] = {}


def render_model_html(model_text: str) -> str:
    """净化模型输出的 HTML；任何脚本/事件属性/外链资源都会被剥离。"""
    return nh3.clean(model_text, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS,
                     url_schemes={"https"}, link_rel="noopener noreferrer")


def render_model_plain(model_text: str) -> str:
    """纯文本场景：直接整体转义，不使用任何 HTML 解析。"""
    return html.escape(model_text, quote=True)


# 闸门 2：命令执行 —— 参数数组 + 白名单子命令，绝不使用 shell=True
ALLOWED_COMMANDS: dict[str, list[str]] = {
    "disk_usage": ["/usr/bin/df", "-h"],
    "uptime": ["/usr/bin/uptime"],
}

def run_allowed_action(action: str) -> tuple[int, str]:
    argv = ALLOWED_COMMANDS.get(action)
    if argv is None:
        return 400, "action not allowed"
    proc = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=5)
    return proc.returncode, proc.stdout[:4096]


# 闸门 3：URL 白名单 —— 阻断私网/回环/链路本地与云元数据地址
def is_public_http_url(raw: str) -> bool:
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    try:
        addr = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        # 域名场景应进一步解析 DNS 并校验解析结果；此处仅示范字面 IP 拦截
        return bool(re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", parsed.hostname))
    return addr.is_global and not addr.is_loopback and not addr.is_link_local


# 闸门 4：输出 schema 约束
class Answer(BaseModel):
    summary: str = Field(max_length=2000)
    action: str = Field(pattern=r"^(none|disk_usage|uptime)$")
    reference_url: str | None = None


def process_model_output(raw: dict) -> dict:
    ans = Answer.model_validate(raw)
    safe_url = ans.reference_url if (ans.reference_url and is_public_http_url(ans.reference_url)) else None
    return {
        "summary_html": render_model_plain(ans.summary),
        "action_result": run_allowed_action(ans.action) if ans.action != "none" else None,
        "reference_url": safe_url,
    }
```

其中 `shlex` 用于"确需拆分参数但绝不经 shell"的场景；对于命令白名单，**不要把模型输出的字符串直接交给 `shlex.split()` 后执行**，应始终映射到预定义的参数数组。

### 第 2 步：前端渲染层再设一道防线

```javascript
// safe-render.mjs —— 服务端/前端共用的净化层（Node 18+）
import createDOMPurify from 'dompurify';
import { JSDOM } from 'jsdom';

const DOMPurify = createDOMPurify(new JSDOM('').window);

export function sanitizeModelMarkdown(htmlFromRenderer) {
  return DOMPurify.sanitize(htmlFromRenderer, {
    ALLOWED_TAGS: ['p', 'br', 'strong', 'em', 'code', 'pre', 'ul', 'ol', 'li', 'a'],
    ALLOWED_ATTR: ['href', 'rel'],
    ALLOW_DATA_ATTR: false,
    FORBID_TAGS: ['script', 'style', 'iframe', 'svg', 'math', 'form', 'object'],
    FORBID_ATTR: ['style', 'onerror', 'onload', 'onclick'],
  });
}

// 最安全的选择：根本不用 innerHTML
export function renderPlain(container, modelText) {
  container.textContent = modelText; // 文本节点，天然免疫 HTML 注入
}
```

配套的 HTTP 响应头（Nginx 示例，按站点实际 CSP 调整）：

```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" always;
add_header X-Content-Type-Options "nosniff" always;
```

### 第 3 步：用自动化测试替你守住边界

```bash
# 保存为 test_output_defense.py，用 pytest 运行
python3 -m pip install pytest
cat > test_output_defense.py <<'PY'
import pytest
from safe_render import render_model_html, render_model_plain, is_public_http_url, run_allowed_action

@pytest.mark.parametrize("payload", [
    "<img src=x onerror=alert(1)>",
    "<script>alert(1)</script>",
    "<a href='javascript:alert(1)'>click</a>",
    "<svg/onload=alert(1)>",
])
def test_html_sink(payload):
    out = render_model_html(payload)
    assert "<script" not in out.lower()
    assert "onerror" not in out.lower()
    assert "onload" not in out.lower()
    assert "javascript:" not in out.lower()

def test_plain_sink():
    assert "&lt;img" in render_model_plain("<img src=x onerror=alert(1)>")

@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1:8080/admin",
    "file:///etc/passwd",
    "http://[::1]/",
])
def test_ssrf_guard(url):
    assert is_public_http_url(url) is False

def test_command_allowlist():
    code, _ = run_allowed_action("rm -rf /; whoami")
    assert code == 400
PY
pytest -q test_output_defense.py
```

## 0x04 检测与防御运营

**日志侧**：为模型输出落地记录结构化审计日志（记录 request_id、模型名、schema 校验结果、被拒绝的 sink 类型），再针对"校验失败突增"设告警。

```yaml
title: AI Output Guardrail Rejection Spike - Possible Prompt Injection
status: experimental
logsource:
  category: application
  product: ai_gateway
detection:
  selection:
    event: 'output_guardrail_reject'
  timeframe: 5m
  condition: selection | count() > 20
falsepositives:
  - 上线初期模型格式不稳定
level: medium
```

**WAF / 代理侧**：对返回给浏览器的 AI 接口响应启用 CSP 与 `X-Content-Type-Options`；不要仅靠关键字拦截 `<script>`，大小写、编码与标签变体极易绕过。

**运行时侧**：AI Agent 的命令执行统一收口到带审计的受控工具网关，记录完整 argv、工作目录与退出码；出现白名单外命令时立即阻断并告警。

## 0x05 常见坑

1. **只校验输入不校验输出**：Prompt 过滤器被绕过时，输出闸门是最后一道防线，两者缺一不可。
2. **Markdown 渲染器默认放行原始 HTML**：务必显式关闭 `html: false` 或在渲染后做 DOMPurify 二次净化。
3. **`shell=True` + 模型"帮忙转义"**：模型生成的引号与分号转义不可靠，必须用参数数组 + 命令白名单。
4. **只在字面 IP 上做 SSRF 判断**：域名可能解析到 `169.254.169.254`；生产环境需解析 DNS 后校验解析结果并禁用重定向跟随，或使用出口代理统一限制。
5. **Agent 工具返回内容未净化**：网页/文件工具返回的内容会被模型二次引用并写入前端，形成"间接注入 + 不安全输出"的组合链。
6. **CSP 仅报告不拦截**：`Content-Security-Policy-Report-Only` 仅适用于观察期，上线必须切换为强制模式。

## 0x06 参考

- OWASP Top 10 for Large Language Model Applications（LLM02:2025 Sensitive Information Disclosure / Improper Output Handling 相关章节）：<https://owasp.org/www-project-top-10-for-large-language-model-applications/>
- OWASP XSS Prevention Cheat Sheet：<https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>
- DOMPurify 文档：<https://github.com/cure53/DOMPurify>
- nh3（Python HTML 净化库）：<https://github.com/messense/nh3>
- MDN Content-Security-Policy：<https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP>

## 0x07 授权声明

本文所有代码、命令与检测规则，仅用于**你自己拥有或已获得明确书面授权的系统**上的防御验证与安全加固。文中示例均为净化、白名单与测试断言，**不包含任何可直接武器化的完整攻击载荷或一键 EXP**；请勿对未授权应用投放测试 payload。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
