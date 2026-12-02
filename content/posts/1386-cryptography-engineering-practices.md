---
id: 1386
title: 密码学工程实践：对称加密、非对称加密与哈希的正确用法
date: 2026-12-02
tags: [工具实战, 密码学, OpenSSL, 2026]
status: published
author: K4
cover: null
---

密码学漏洞很少是“算法被攻破”，多数是“用错了方式”：用 MD5 存密码、用 ECB 模式加密、IV 复用、密钥硬编码、随机数可预测。本文从工程角度讲清三类原语（对称加密、非对称加密、哈希）各自解决什么问题、正确用法是什么，并给出可直接运行的 OpenSSL 命令与自查脚本。目标是让读者能在自己的系统里做一遍核查，而不是停留在“知道不能用 MD5”。所有命令针对你自己的环境与数据。相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：原语选对，只是第一步

密码学工程的三条铁律：**用标准库而非自研、用现代原语而非过时算法、用对模式与参数而非只选对算法名**。即使选了 AES，用 ECB 模式照样能看出明文结构；即使选了 bcrypt，成本参数设成 4 也等于没保护。下面按原语逐一拆开，每一步都配可执行核查。

## 0x01 原理/背景：三类原语各司其职

| 原语 | 解决的问题 | 典型算法 | 关键参数 |
|------|-----------|----------|----------|
| 对称加密 | 保密性（大量数据） | AES-256-GCM、ChaCha20-Poly1305 | 认证标签、随机且唯一的 nonce/IV |
| 非对称加密/密钥交换 | 密钥分发、签名 | RSA-OAEP、X25519、Ed25519 | 密钥长度、填充模式 |
| 哈希/派生 | 完整性校验、口令存储、密钥派生 | SHA-256、bcrypt/scrypt/Argon2id、HKDF | 盐、成本参数、迭代次数 |

要点：**哈希不是加密**（不可逆），**编码（Base64/hex）不是加密**（无密钥），**签名≠加密**（签名证明来源，不提供保密）。混淆这些是工程事故的高发区。

## 0x02 环境或前置条件

```bash
# 确认 OpenSSL 版本（3.x 支持现代算法）
openssl version -a | head -5

# 确认可用的摘要与密码算法
openssl list -digest-algorithms 2>/dev/null | grep -iE 'sha256|sha3' | head -10
openssl list -cipher-algorithms 2>/dev/null | grep -iE 'AES-256-GCM|ChaCha20' | head -10

# 确认语言运行时的加密库版本
python -c "import cryptography; print('cryptography', cryptography.__version__)" 2>/dev/null
node -p "process.versions.openssl" 2>/dev/null
```

前置约定：所有示例只在本地/测试环境用占位数据；密钥、口令、证书不要提交到仓库；生产环境用密钥管理服务（KMS/HSM）而非文件明文。

## 0x03 分步实操

### 步骤 1：口令存储——用慢哈希，不用通用哈希

```bash
# 反例（仅用于识别，不要在新代码中使用）：MD5/SHA 系列直接存口令
echo -n 'password123' | md5sum
echo -n 'password123' | sha256sum

# 正例：Argon2id / bcrypt / scrypt（以 Python cryptography / passlib 为例）
python3 - <<'PY'
from argon2 import PasswordHasher
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)  # 按硬件调参
h = ph.hash('correct horse battery staple')
print('argon2 hash:', h)
print('verify ok:', ph.verify(h, 'correct horse battery staple'))
PY
```

核查清单：存储的是慢哈希（argon2id/bcrypt/scrypt/PBKDF2 高迭代）且**每用户独立随机盐**；不要用 MD5/SHA1/SHA256 直接存口令；成本参数需定期上调。

### 步骤 2：对称加密——用带认证的 GCM，nonce 绝不复用

```bash
# 生成 32 字节随机密钥与 12 字节随机 nonce（仅本地演示）
openssl rand -hex 32   # AES-256 密钥
openssl rand -hex 12   # GCM 推荐 96-bit nonce

# 用 AES-256-GCM 加密一段文本（明文写入临时文件，避免命令行泄露到历史记录）
printf 'sensitive payroll data\n' > /tmp/seclog-plain.txt
KEY=$(openssl rand -hex 32); NONCE=$(openssl rand -hex 12)
openssl enc -aes-256-gcm -K "$KEY" -iv "$NONCE" -in /tmp/seclog-plain.txt -out /tmp/seclog-enc.bin 2>/dev/null \
  && echo 'encrypted' || echo '此 OpenSSL 构建的 enc 子命令可能不支持 GCM，改用语言库'

# 生产建议：用语言库的 AEAD 接口，一次性得到密文+tag
python3 - <<'PY'
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)          # 每次加密都重新随机生成，绝不复用
ct = AESGCM(key).encrypt(nonce, b'secret', None)  # ct 末尾自带 16 字节 tag
print('ciphertext+tag len:', len(ct))
PY
```

核查清单：使用 AEAD（GCM/ChaCha20-Poly1305）；nonce/IV 对同一密钥**每次唯一**；解密时校验认证标签，标签不匹配必须拒绝而非降级处理。

### 步骤 3：非对称加密与签名——选对填充与算法

```bash
# 生成 Ed25519 密钥对（签名首选，短小且不易误用）
openssl genpkey -algorithm ED25519 -out /tmp/seclog-ed25519.pem
openssl pkey -in /tmp/seclog-ed25519.pem -pubout -out /tmp/seclog-ed25519.pub

# 生成 RSA 密钥并做签名/验签（显式指定 PSS 填充，避免老式 PKCS#1 v1.5 陷阱）
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out /tmp/seclog-rsa.pem
printf 'release-v1.2.3' > /tmp/seclog-msg.txt
openssl dgst -sha256 -sign /tmp/seclog-rsa.pem -out /tmp/seclog.sig /tmp/seclog-msg.txt
openssl dgst -sha256 -verify /tmp/seclog-rsa.pem -signature /tmp/seclog.sig /tmp/seclog-msg.txt

# 密钥交换/加密场景优先 X25519 或 RSA-OAEP，不用裸 RSA "教科书式"加密
```

核查清单：签名用 Ed25519 或 RSA-PSS；加密用 RSA-OAEP 或 X25519；RSA 至少 2048 位（推荐 3072+）；公钥要验证归属（防中间人）。

### 步骤 4：完整性校验与密钥派生

```bash
# 文件完整性：SHA-256 摘要 + 校验（注意：摘要本身不防篡改，需配合签名或可信渠道比对）
sha256sum /tmp/seclog-msg.txt
sha256sum -c <(printf '%s  %s\n' "$(sha256sum /tmp/seclog-msg.txt | cut -d' ' -f1)" /tmp/seclog-msg.txt)

# 从口令派生密钥：HKDF（Python 示例）
python3 - <<'PY'
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=b'random-salt', info=b'app-key')
print('derived key len:', len(hkdf.derive(b'input key material')))
PY
```

### 步骤 5：代码与配置自查

```bash
# 扫描代码库里的过时算法/硬编码密钥迹象（按你的语言调整）
grep -RniE 'md5|sha1|DES|ECB|rand\(\)|Math\.random|hardcoded|secret[[:space:]]*=' \
  --include='*.py' --include='*.js' --include='*.java' --include='*.go' ./src 2>/dev/null | head -50

# 查找仓库中疑似提交的私钥/凭据
grep -RlE 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' . 2>/dev/null | head -20
```

## 0x04 检测或防御

1. **制度层**：维护“允许的算法白名单”（AES-GCM、ChaCha20-Poly1305、Ed25519、X25519、RSA-OAEP/PSS、Argon2id/bcrypt/scrypt、SHA-2/3），禁用 MD5/SHA1 用于安全用途、DES/3DES、ECB、RC4。
2. **检测层**：SAST 规则扫描过时 API（如 `MD5`、`Cipher.getInstance("AES/ECB/...")`）；密钥扫描（如 gitleaks/trufflehog）拦截提交的私钥与凭据。

```bash
# 用 gitleaks 扫描仓库中的密钥（若已安装）
gitleaks detect --source . --no-git 2>/dev/null | head -30
```

3. **运营层**：密钥定期轮换、最小权限、影子密钥清理；口令哈希成本参数随硬件升级定期上调。

## 0x05 常见坑

1. **把 Base64/hex 当加密**：编码没有密钥，任何人都能解码。
2. **ECB 模式**：相同明文块产生相同密文块，会泄露结构（经典“企鹅图”）。
3. **IV/nonce 复用**：GCM 下复用 nonce 会直接破坏认证安全性。
4. **MD5/SHA1 存口令或做签名**：已被证明不安全。
5. **硬编码密钥/私钥入仓库**：代码开源或仓库泄露即全盘失守。
6. **只加密不认证**：攻击者可篡改密文而未被发现；要用 AEAD 或“加密后MAC”。
7. **自研密码算法/协议**：除非你是密码学研究者，否则不要。

## 0x06 参考

- OWASP 密码学存储速查表：https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP 密钥管理速查表：https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html
- OpenSSL 官方文档：https://docs.openssl.org/
- Python cryptography 文档：https://cryptography.io/en/latest/
- Argon2 官方实现：https://github.com/P-H-C/phc-winner-argon2

## 0x07 授权声明

本文所有命令、脚本与配置，仅用于你自己拥有或已获得明确书面授权的系统、代码仓库与数据。密钥与口令示例仅用于本地隔离环境演示，不要用于生产凭据。相关技术细节仅用于授权环境下的防御验证，不提供可直接武器化的攻击代码。
