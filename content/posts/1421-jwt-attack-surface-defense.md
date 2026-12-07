---
id: 1421
title: JWT 常见攻击面：none 算法、密钥混淆与弱密钥的防御视角
date: 2026-12-07
tags: [漏洞原理, JWT, 认证, 2026]
status: published
author: K4
cover: null
---

JWT 本身不是漏洞，"信任了不该信任的头部字段"才是。把 `alg` 当成协商参数而不是固定配置、把 `kid` 当成无害的提示、把签名密钥当成可以随便挑的口令——这三类问题几乎每年都会以不同形式重现。本文按 none 算法、RS256→HS256 混淆、弱密钥、头部参数滥用、声明校验缺失五条线讲原理，并给出在你自己环境里能跑的审计命令与检测规则。不提供构造伪造令牌的步骤。相关技术仅用于授权环境下的防御验证。

## 0x00 引言：JWT 验证的正确顺序

一个可靠的验证流程应该是：

```
解析头部 → 确认 alg 在服务端白名单内 → 选择对应密钥 → 验签
  → 校验 exp / nbf / iss / aud / sub → 查撤销状态 → 才允许使用声明
```

任何"先看 token 里写了什么，再决定怎么验"的逻辑，都值得重点审计——**头部是攻击者可控输入，不是配置来源**。

## 0x01 原理/背景：五类常见攻击面

**1）`alg: none`**

JWS 规范允许无签名算法。若服务端接受头部声明的 `alg`，且没有显式限定算法集合，就可能把"未签名"当作"已验证"。防御要点：服务端硬编码算法白名单，根本不读取 token 里的 `alg` 作为决策依据。

**2）RS256 → HS256 算法混淆**

非对称算法的**公钥**有时会被当作对称算法的**密钥**使用：如果代码里写成"用配置中的 key 做 HMAC 验证"，而配置里的 key 恰好就是 RSA 公钥，攻击者可以用这把公开可得的公钥作为 HMAC 密钥签发 token。防御要点：不同算法使用类型不同的密钥对象，绝不把公钥字节串传给 HMAC 验证接口。

**3）弱 HMAC 密钥**

HS256 的安全性完全取决于密钥熵。使用字典词、项目名、默认口令、短随机串，都可能被离线爆破。防御要点：至少 32 字节 CSPRNG 随机值，集中托管，定期轮换。

**4）`kid` / `jku` / `x5u` 头部参数滥用**

`kid` 本意是"用哪把密钥"。若服务端直接用它拼文件路径或数据库查询，就可能变成路径穿越或注入点；若服务端从 `jku` 指定的 URL 拉取 JWK，就等于让攻击者决定信任哪套密钥。防御要点：`kid` 只用作受控映射表的键，忽略 `jku`/`x5u`，或静态配置可信 JWKS 地址。

**5）声明校验缺失**

签名正确不代表可以无限使用。缺少 `exp` 校验会导致长期有效；缺少 `iss`/`aud` 校验会导致令牌跨系统复用；缺少 `nbf` 校验会导致"未来生效"的令牌提前使用。防御要点：全部显式校验，且拒绝缺少必要声明的令牌。

## 0x02 环境或前置条件

- Python 3.9+、PyJWT 2.x（`pip install 'PyJWT>=2.8'`）；
- 你自己的应用源码仓库与一份**自行生成**的测试 token；
- 应用访问日志 / SIEM 查询权限；
- 所有操作在测试环境进行。

```bash
python3 -V
python3 -c "import jwt; print('PyJWT', jwt.__version__)"
```

## 0x03 分步实操

### 步骤 1：本地安全地查看 token 头部（只解 base64，不验签）

```python
import base64
import json

def peek_header(token: str) -> dict:
    part = token.split(".")[0]
    part += "=" * (-len(part) % 4)  # 补齐 URL-safe base64 padding
    return json.loads(base64.urlsafe_b64decode(part))

# 用法：把你自己生成的测试 token 传给函数
# print(json.dumps(peek_header(MY_TEST_TOKEN), indent=2, ensure_ascii=False))
```

这段代码的用途是**审计自己的令牌是否符合预期**：确认 `alg` 是否为预期值、`kid` 是否在允许集合中、是否存在不该出现的 `jku`/`x5u` 字段。

### 步骤 2：代码审计——找出"没限定算法"的验证调用

```bash
# 找出所有 jwt.decode 调用，重点看是否显式传入 algorithms
rg -n 'jwt\.decode|jwt\.decode_complete' --glob '*.py' . | head -60

# 找出关闭验证或写死 none 的历史遗留代码
rg -niE 'verify\s*=\s*False|algorithms\s*=\s*\[.*none|options\s*=\s*\{[^}]*verify' \
  --glob '*.py' . | head -60

# Node.js 项目：jsonwebtoken 的验证调用
rg -n 'jwt\.verify|jsonwebtoken' --glob '*.js' --glob '*.ts' . | head -60
```

判定标准：`jwt.decode` 必须显式传 `algorithms=[...]`；`verify=False` 在生产代码中应视为缺陷；`algorithms` 中不应出现 `none`。

### 步骤 3：写出正确的验证封装

```python
from typing import Any

import jwt

ALLOWED_ALGS = ["RS256"]  # 服务端固定，绝不来自 token 头部
ISSUER = "https://issuer.example.com"
AUDIENCE = "my-api"

def verify_token(token: str, public_key: Any) -> dict:
    claims = jwt.decode(
        token,
        public_key,
        algorithms=ALLOWED_ALGS,      # 关键：算法白名单固定
        issuer=ISSUER,
        audience=AUDIENCE,
        options={"require": ["exp", "iss", "aud", "sub"]},
    )
    return claims
```

如果使用 HMAC，密钥必须是字节级随机值，而不是可读字符串：

```python
import secrets

# 生成一次，存入密钥管理系统；不要写进源码或日志
hmac_secret = secrets.token_bytes(32)
print(len(hmac_secret))  # 32
```

### 步骤 4：`kid` 只做映射，不做路径

```python
# 反例思路（不要在代码里这么做）：把 kid 直接拼进文件路径
# key_path = "/etc/keys/" + header["kid"]

# 正例：从静态映射中查找
KEY_MAP = {
    "key-2026-11": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
}

def select_key(kid: str) -> str:
    if kid not in KEY_MAP:
        raise ValueError("unknown kid")
    return KEY_MAP[kid]
```

### 步骤 5：在测试环境确认校验生效

```python
# 只使用你自己签发的测试 token，验证错误算法/过期令牌是否被拒绝
try:
    verify_token(MY_EXPIRED_TEST_TOKEN, PUBLIC_KEY)
except jwt.ExpiredSignatureError:
    print("expired token rejected: OK")
except jwt.InvalidAlgorithmError:
    print("unexpected algorithm rejected: OK")
```

## 0x04 检测或防御

**日志检测：头部出现 `alg:none` 或异常头部字段**

```
# 在认证服务日志中检索（只读）
grep -iE '"alg"[[:space:]]*:[[:space:]]*"none"|jku|x5u' auth.log | head -50
```

**Sigma 风格规则**：

```yaml
title: JWT 头部出现非预期算法或外部密钥引用
logsource:
  product: application
  service: auth
detection:
  selection_alg:
    token_header|re: '"alg"\s*:\s*"(none|HS256)"'
  selection_keyref:
    token_header|re: '"(jku|x5u)"\s*:'
  condition: selection_alg or selection_keyref
falsepositives:
  - 明确使用 HS256 且已备案的内部服务
level: high
```

**分层防御清单**

1. 算法固定白名单，忽略 token 声明的算法；
2. 非对称与对称密钥使用不同类型对象，杜绝公钥当 HMAC 密钥；
3. HMAC 密钥至少 32 字节随机值，集中托管与轮换；
4. `kid` 只做受控映射；忽略 `jku`/`x5u`，或固定可信 JWKS 地址并校验签名；
5. 强制校验 `exp`/`nbf`/`iss`/`aud`/`sub`，并设置合理的时钟偏移（通常 30–60 秒）；
6. 登出/改密场景引入令牌撤销机制（黑名单或短时效 + refresh token 轮换）；
7. 升级 JWT 库到最新版本，关注官方安全公告。

## 0x05 常见坑

- **把 `alg` 当协商字段**：任何"按 token 头部选择算法"的实现都应重写；
- **公钥当 HMAC 密钥**：类型系统能防止这一类问题，尽量使用库提供的密钥对象而非裸字节；
- **只验签不验声明**：签名正确但 `exp` 过期的 token 仍应拒绝；
- **把 JWT 当会话存储**：payload 只是 base64 编码，不是加密，不要放敏感信息；
- **用 `kid` 拼接路径或 SQL**：这是把可控输入直接送进危险 sinks；
- **时钟偏移设置过大**：几百秒的宽容窗口会显著延长被盗令牌的可用期；
- **日志打印完整 token**：令牌等同于凭据，记录时应脱敏只保留前若干字符与 jti。

## 0x06 参考

- RFC 7519（JWT）：<https://www.rfc-editor.org/rfc/rfc7519>
- RFC 7517（JWK）：<https://www.rfc-editor.org/rfc/rfc7517>
- OWASP JWT 安全速查：<https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html>
- PyJWT 文档：<https://pyjwt.readthedocs.io/en/latest/>
- CWE-347（签名验证不当）：<https://cwe.mitre.org/data/definitions/347.html>

## 0x07 授权声明

本文所有审计命令、示例代码与检测规则，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、代码审计与安全加固。请勿对未授权系统提交构造的令牌或进行任何认证绕过测试。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
