---
id: 1501
title: LLM 应用中的敏感信息泄露面：从提示词到日志的全链路收敛
date: 2026-12-23
tags: [AI安全, 信息泄露, LLM, 2026]
status: published
author: K4
cover: null
---

LLM 应用的敏感信息泄露往往不发生在"模型被攻破"的戏剧性瞬间，而是散落在最平庸的工程细节里：系统提示词里硬编码的 API Key、检索增强（RAG）把超出权限的文档塞进上下文、调试日志把完整请求与响应原样落盘、错误堆栈把向量库连接串返回给前端、模型缓存把 A 用户的回答复述给 B 用户。OWASP LLM Top 10 将「敏感信息泄露」（LLM02:2025）列为首要风险之一。本文给出一张可逐项核对的泄露面清单，以及可落地的脱敏、日志脱敏与检测代码，所有验证**仅用于授权环境下的防御验证**。

## 0x00 引言：敏感信息会在哪些地方"漏出来"

一条典型的 LLM 请求会经过：客户端 → API 网关 → Prompt 组装（含系统提示词、历史对话、RAG 检索片段、工具输出）→ 模型推理服务 → 后处理 → 响应与日志/缓存/遥测。**路径上每一处持久化或跨边界传递，都是一个潜在泄露点**。防守的关键不是"让模型别说"，而是让敏感数据根本不进入不该进入的地方，并在出口做确定性脱敏。

## 0x01 原理与背景：六个高频泄露面

| 泄露面 | 典型成因 | 后果 |
| --- | --- | --- |
| 系统提示词与Few-shot示例 | 提示词内嵌密钥、内部域名、客户样例数据；报错时回显完整 prompt | 凭据与业务机密外泄 |
| 对话历史与租户隔离 | 按 `user_id` 缺失校验直接按 `session_id` 取历史；共享缓存 key 冲突 | 跨用户/跨租户数据串读 |
| RAG 检索与工具输出 | 向量库未按 ACL 过滤；工具返回含数据库记录或内网响应头 | 越权读取文档与内部系统信息 |
| 日志与遥测 | 全量记录 request/response body，且长期留存、权限宽松 | 一次日志泄露等于全量对话与敏感字段泄露 |
| 模型输出与错误信息 | 将上游异常堆栈、连接串、调试 trace 直接返回客户端 | 信息暴露辅助后续攻击 |
| 第三方模型与插件 | 数据出境/留存策略不明；插件回传上下文 | 合规风险与供应链泄露 |

## 0x02 环境与前置条件

示例使用 Python 3.10+（标准库 + `presidio-analyzer`/`presidio-anonymizer` 可选，本文先用标准库实现零依赖基线），适用于自建 AI 网关或应用后端：

```bash
mkdir -p ~/sec-lab/llm-dlp && cd ~/sec-lab/llm-dlp
python3 -m pip install pytest  # 仅用于运行校验测试
# 生产环境可扩展：python3 -m pip install presidio-analyzer presidio-anonymizer
```

## 0x03 分步实操：可落地的五道收敛措施

### 第 1 步：建立确定性的脱敏器（进入模型前 + 落盘前）

```python
# llm_dlp.py —— 确定性的敏感信息识别与脱敏（防御基线）
import logging
import re
from typing import Any

# 按业务补充：手机号、身份证、邮箱、内网地址、令牌等
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("API_KEY", re.compile(r"(?i)\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
    ("BEARER", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("CN_MOBILE", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("PRIVATE_IP", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b")),
    ("CONNECTION_STR", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s\"']+")),
]


def redact(text: str) -> tuple[str, list[str]]:
    """返回脱敏后文本与命中的类型清单；同一类型可多次命中。"""
    hits: list[str] = []
    out = text
    for label, pattern in PATTERNS:
        if pattern.search(out):
            hits.append(label)
            out = pattern.sub(f"[[REDACTED_{label}]]", out)
    return out, hits


def redact_structure(obj: Any) -> tuple[Any, list[str]]:
    """递归处理 dict/list/str，用于日志与遥测结构。"""
    found: list[str] = []
    if isinstance(obj, str):
        clean, hits = redact(obj)
        return clean, hits
    if isinstance(obj, dict):
        result = {}
        for k, v in obj.items():
            cv, hv = redact_structure(v)
            found.extend(hv)
            result[k] = cv
        return result, found
    if isinstance(obj, list):
        result = []
        for item in obj:
            ci, hi = redact_structure(item)
            found.extend(hi)
            result.append(ci)
        return result, found
    return obj, found
```

### 第 2 步：日志处理器自动脱敏，禁止裸打 prompt/response

```python
# safe_logger.py —— 统一日志过滤与最小化留存
import json
import logging
from llm_dlp import redact_structure


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, (dict, list)):
            safe, _ = redact_structure(record.msg)
            record.msg = json.dumps(safe, ensure_ascii=False)
        elif isinstance(record.msg, str):
            safe, _ = redact_structure(record.msg)
            record.msg = safe
        if record.args:
            record.args = tuple(
                redact_structure(a)[0] if isinstance(a, (str, dict, list)) else a
                for a in record.args
            )
        return True


logger = logging.getLogger("ai_gateway")
logger.setLevel(logging.INFO)
handler = logging.StreamHandler()
handler.addFilter(RedactingFilter())
logger.addHandler(handler)

# 只记录元数据与命中类型，不记录完整正文
def audit_call(request_id: str, user_id: str, hits: list[str], tokens: int) -> None:
    logger.info({"event": "llm_call", "request_id": request_id,
                 "user_hash": user_id, "dlp_hits": hits, "tokens": tokens})
```

### 第 3 步：Prompt 组装与租户边界校验

```python
# context_guard.py —— 阻止跨租户上下文与敏感字段进入模型
from llm_dlp import redact

SENSITIVE_FIELD_NAMES = {"password", "secret", "token", "api_key", "id_card", "ssn"}


def strip_sensitive_fields(doc: dict) -> dict:
    return {k: v for k, v in doc.items()
            if k.lower() not in SENSITIVE_FIELD_NAMES and not k.lower().endswith("_secret")}


def build_context(tenant_id: str, user_id: str, docs: list[dict], question: str) -> str:
    # 1) RAG 结果必须按 tenant_id ACL 过滤后再传入（示意：校验每条文档的归属）
    allowed = [strip_sensitive_fields(d) for d in docs if d.get("tenant_id") == tenant_id]
    q_clean, _ = redact(question)
    chunks = [f"[DOC {i}] {redact(str(d.get('content', '')))[0]}" for i, d in enumerate(allowed)]
    return "\n\n".join([f"tenant={tenant_id} user={user_id}", *chunks, f"Q: {q_clean}"])
```

缓存键也必须绑定租户与用户，且缓存内容同样脱敏：

```python
import hashlib

def cache_key(tenant_id: str, user_id: str, prompt: str) -> str:
    clean, _ = redact(prompt)
    raw = f"{tenant_id}:{user_id}:{clean}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
```

### 第 4 步：对外响应只回脱敏结果与通用错误

```python
# response_guard.py
from llm_dlp import redact

def make_response(model_output: str, error: Exception | None = None) -> dict:
    if error is not None:
        # 严禁回显 str(error) / traceback / 上游连接串
        return {"ok": False, "error": "internal_error", "support_id": "REF-xxxx"}
    safe, hits = redact(model_output)
    return {"ok": True, "answer": safe, "redaction_applied": bool(hits)}
```

### 第 5 步：用单元测试验证脱敏与隔离

```bash
cat > test_llm_dlp.py <<'PY'
from llm_dlp import redact, redact_structure
from context_guard import build_context, cache_key

SAMPLES = [
    ("key", "token=sk-abcdefghijklmnopqrstuvwx", "REDACTED_API_KEY"),
    ("bearer", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload", "REDACTED_BEARER"),
    ("mobile", "联系我 13800138000", "REDACTED_CN_MOBILE"),
    ("ip", "metadata at 169.254.169.254", "REDACTED_PRIVATE_IP"),
    ("dsn", "postgres://u:p@db.internal:5432/app", "REDACTED_CONNECTION_STR"),
]

for label, text, marker in SAMPLES:
    out, _ = redact(text)
    assert marker in out, (label, out)
    assert "13800138000" not in out

def test_structure_redaction():
    out, hits = redact_structure({"prompt": "email a@b.com", "nested": ["10.0.0.1"]})
    assert "REDACTED_EMAIL" in out["prompt"]
    assert "REDACTED_PRIVATE_IP" in out["nested"][0]
    assert set(hits) == {"EMAIL", "PRIVATE_IP"}

def test_tenant_isolation():
    docs = [{"tenant_id": "T1", "content": "T1 内部文档"}, {"tenant_id": "T2", "content": "T2 机密"}]
    ctx = build_context("T1", "u1", docs, "总结文档")
    assert "T2 机密" not in ctx
    assert "T1 内部文档" in ctx

def test_cache_key_is_tenant_bound():
    assert cache_key("T1", "u1", "hello") != cache_key("T2", "u1", "hello")
PY
pytest -q test_llm_dlp.py
```

## 0x04 检测规则与运营落地

**审计侧 Sigma 骨架（脱敏命中异常，提示有人试图套取敏感数据）**：

```yaml
title: LLM DLP Redaction Spike - Possible Data Exfiltration Attempt
status: experimental
logsource:
  category: application
  product: ai_gateway
detection:
  selection:
    event: 'llm_call'
    dlp_hits|contains:
      - 'API_KEY'
      - 'BEARER'
      - 'CONNECTION_STR'
  timeframe: 10m
  condition: selection | count() > 10
falsepositives:
  - 批量导入历史数据的运维任务
level: high
```

**配置基线与巡检命令**：

```bash
# 1) 检查代码仓库中是否硬编码疑似密钥与连接串（仅在本授权仓库运行）
git grep -nE 'sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|postgres(ql)?://[^[:space:]]+@' -- ':!*.md' || true

# 2) 检查日志目录权限与留存策略（避免敏感日志被过宽读取）
find /var/log/ai-gateway -maxdepth 2 -printf '%m %u %g %p\n' 2>/dev/null | head -30
grep -RInE 'request\.body|response\.body|prompt|messages' /etc/ai-gateway/logging* 2>/dev/null | head -30

# 3) 若使用 Redis 做对话缓存，核对是否存在按租户隔离的 key 前缀与 TTL
redis-cli --scan --pattern '*llm*' 2>/dev/null | head -20
```

## 0x05 常见坑

1. **脱敏只做在前端**：前端脱敏挡不住日志、遥测与模型缓存；必须在网关统一处理后，再分发给所有下游。
2. **正则不是万能的**：自然语言的身份证号变体、拆分书写的密钥会被绕过；高敏场景应叠加 NER/Presidio 与字段级 ACL，并保留"命中即拒答"策略。
3. **脱敏破坏上下文**：把 `[[REDACTED_PRIVATE_IP]]` 原样送进模型求解可能降低回答质量；可采用"占位符映射 + 响应侧还原"的令牌化方案，但映射表必须限定单次请求生命周期且不落盘。
4. **日志里保留 request_id 与原文关联**：脱敏后仍可通过外部系统回查原文，等于没有脱敏；要同步收紧原始日志访问权限与留存期。
5. **遗漏第三方与多模态**：图片附件的 EXIF、音频中的背景人声、PDF 元数据同样含敏感信息，需要单独的处理策略。
6. **把"模型没输出"当成"没泄露"**：RAG 越权或缓存串读时，敏感数据可能已进入模型上下文并被计费/留存，需在入口做 ACL 与脱敏。

## 0x06 参考

- OWASP Top 10 for LLM Applications（LLM02:2025 Sensitive Information Disclosure）：<https://owasp.org/www-project-top-10-for-large-language-model-applications/>
- Microsoft Presidio（PII 检测与匿名化）：<https://github.com/microsoft/presidio>
- OWASP Logging Cheat Sheet：<https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html>
- NIST SP 800-53（隐私与日志控制族）：<https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final>

## 0x07 授权声明

本文所有代码、命令与检测规则，仅用于**你自己拥有或已获得明确书面授权的系统**上的防御验证与安全加固。文中示例均为脱敏、访问控制与测试断言，**不包含任何可直接武器化的完整攻击载荷或一键 EXP**；请勿对未授权服务进行越权读取或数据套取测试。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
