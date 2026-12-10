---
id: 1443
title: CVE-2026-140281：GPT-SoVITS /set_model 不安全反序列化远程代码执行（CVSS 9.2）
date: 2026-12-10
tags: [CVE分析, GPT-SoVITS, 反序列化RCE, 2026]
status: published
author: K4
cover: null
---

GPT-SoVITS 是一款流行的开源语音合成/声音克隆项目（基于 RVC-Boss/GPT-SoVITS，bilibili 社区维护分支），常以 WebUI/API 形式部署在研究、教育甚至部分生产环境。2026-11-30，VulnCheck 披露 CVE-2026-140281：其 `api.py` 的 `/set_model` 端点存在不安全反序列化——未认证攻击者可以把 `gpt_model_path` 或 `sovits_model_path` 指向服务器上一个可读取的恶意 pickle 模型文件，触发 `torch.load(..., weights_only=False)`，从而以服务进程用户权限执行任意代码。默认暴露、无需认证、低复杂度，CVSS 4.0 评为 9.2 Critical。本文从防守角度给出成因、自查、检测与修复。相关技术仅用于**授权环境下的防御验证**。

## 0x00 漏洞速览

| 项目 | 内容 |
| --- | --- |
| CVE 编号 | CVE-2026-140281 |
| 漏洞类型 | CWE-502 Deserialization of Untrusted Data（CAPEC-586 Object Injection → RCE） |
| CVSS | v4.0 9.2 `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`（CNA VulnCheck）；v3.1 8.1 `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| 影响版本 | GPT-SoVITS ≤ 20250606v2pro（含 rvc-boss / bilibili 对应分支） |
| 修复版本 | 截至披露 NVD/EUVD 未给出明确修复版本（Deferred）；需以项目上游更新为准并落实缓解 |
| 在野情况 | CISA SSVC：exploitation=none known、automatable=no、technical impact=total；未入 KEV；EPSS 约 0.01 |
| 公开 PoC | 未见公开完整利用代码；细节来自上游 issue #2879 与源码行定位 |
| 前置条件 | `/set_model` 端点可达；攻击者可让服务器读取到其控制的 pickle 文件（如先上传、或路径本就可达） |
| 主要参考 | VulnCheck 公告、NVD、cve.org、VulDB、EUVD、GitHub issue #2879 及源码 |
| 发现者 | BlueRose（经 VulnCheck 归类发布） |

> 注意 CVSS v4.0 里的 `AC:H`（攻击复杂度高）与 `AT:P`（需要攻击前提）：单有端点可达还不够，攻击者需要设法让服务器读到一个受其控制的 pickle 文件。这不降低"一旦满足即 RCE"的严重性。

## 0x01 成因：weights_only=False 打开了 pickle 的潘多拉魔盒

PyTorch 的 `torch.load()` 历史上默认用 Python `pickle` 反序列化模型文件。`pickle` 的反序列化过程**会执行对象构造逻辑**，因此加载一个不可信的 `.pth`/`.ckpt` 文件，等同于执行其中的恶意代码。PyTorch 后来引入了 `weights_only=True` 安全模式，把可反序列化的类型限制在权重/张量白名单内，从而阻断任意对象构造。

GPT-SoVITS 的 `/set_model` 端点用于在线切换 GPT 与 SoVITS 模型，它接受调用方传入的模型路径参数（`gpt_model_path`、`sovits_model_path`），随后调用 `torch.load`。问题有两层：

1. **端点无认证**：任何能访问 API 的人都能调用 `/set_model`；
2. **路径由外部控制 + weights_only=False**：调用方可以指定要加载的文件，且加载时关闭了安全模式。若攻击者能让服务器读取到一个自己构造的 pickle 模型（例如通过其它上传接口、共享目录、或本就暴露的可写路径），`torch.load` 就会以其进程权限执行其中的代码。

对应源码位点在 `api.py` 的 `/set_model` 处理函数及调用 `torch.load` 的行（公告给出 L1040、L1142–L1155、L376–L377 等定位）。

工程教训三条：

1. **`torch.load` 一律显式 `weights_only=True`**（PyTorch 2.6+ 默认已改为 True，老版本必须显式传参），只有确需加载自定义对象时才在可信来源上放开；
2. **模型文件路径不能由外部自由指定**：用白名单映射到受控目录，并校验文件摘要；
3. **模型加载类端点必须认证 + 放内网**：在线切模型是高危管理操作，不应暴露给匿名网络用户。

## 0x02 可执行自查命令

以下命令为只读盘点与本地静态检查，针对你自己授权的部署。

```bash
# 1) 确认部署形态与对外暴露面
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' | grep -iE 'sovits|gpt'
ss -tlnp 2>/dev/null | grep -E ':9880|:9871|:9872|:5000'   # 常见 API/WebUI 端口，按实际调整

# 2) 确认 /set_model 是否对公网可达（只发 OPTIONS，不触发加载）
BASE="http://127.0.0.1:9880"   # 替换为你的地址
curl -s -o /dev/null -w 'set_model OPTIONS -> %{http_code}\n' -X OPTIONS "$BASE/set_model"

# 3) 静态检查源码里 torch.load 的 weights_only 设置（只读检索）
grep -RInE 'torch\.load' /opt/GPT-SoVITS 2>/dev/null | head -30
# 重点看是否存在 weights_only=False 或缺省（老版本缺省为 False）
grep -RInE 'weights_only\s*=\s*False' /opt/GPT-SoVITS 2>/dev/null | head -30

# 4) 确认是否有认证中间件保护 API（只读检索关键端点）
grep -RInE '(/set_model|set_model)' /opt/GPT-SoVITS/api.py 2>/dev/null | head -20

# 5) 盘点模型目录是否对 Web 进程可写、是否含可疑新增文件
ls -lat /opt/GPT-SoVITS/SoVITS_weights /opt/GPT-SoVITS/GPT_weights 2>/dev/null | head -30
# 关注最近修改时间异常、非你放置的 .pth/.ckpt/.bin 文件

# 6) 确认 PyTorch 版本（2.6+ 默认 weights_only=True）
python3 -c 'import torch; print(torch.__version__)' 2>/dev/null
```

判定要点：

- 版本 ≤ 20250606v2pro，且源码中 `torch.load` 未显式开启 `weights_only=True` → 存在风险；
- `/set_model` 对公网匿名可达 → 高危，需立即收敛；
- 模型目录出现来源不明的文件或最近被异常修改 → 按入侵应急流程排查。

## 0x03 检测规则

**主机层**：关注 API 进程派生异常子进程（RCE 常见迹象）与模型文件的变更。

```bash
# 查看 Web/API 进程及其子进程树
ps -ef --forest | grep -iE '[p]ython.*api|[g]pt-sovits' -A5

# 监控模型目录新增/改动（可配合 inotifywait 做持续告警）
inotifywait -m -e create,modify,attrib /opt/GPT-SoVITS/SoVITS_weights 2>/dev/null \
  | grep -iE '\.pth|\.ckpt|\.bin|\.pt'

# 审计近期是否调用过 /set_model（Nginx 访问日志）
grep -iE '/set_model' /var/log/nginx/access.log 2>/dev/null \
  | awk '{print $1, $4, $6, $7, $9}' | tail -30
```

**Web 日志检测思路**：把"`/set_model` 被调用"当作需要复核的管理事件，记录来源 IP 与参数中的路径。正常业务中该端点调用频率极低，任何来自外部地址或陌生路径参数的调用都应告警。

```suricata
# $SOVITS_HOSTS 为你的 GPT-SoVITS 服务器组，$MGMT_NETS 为可信管理网段
alert http any any -> $SOVITS_HOSTS any ( \
    msg:"LOCAL GPT-SoVITS set_model endpoint accessed"; \
    http.uri; content:"/set_model"; nocase; \
    flow:established,to_server; \
    sid:1000071; rev:1; \
    classtype:attempted-admin;)
```

**SIEM 检测思路（Sigma 风格）**：两条规则——(a) `/set_model` 被非管理网来源调用；(b) 模型目录出现新文件或 API 进程派生 shell（`sh`/`bash`/`curl`）。两者在时间上接近时按高危事件升级。

## 0x04 修复与加固

1. **升级到包含修复的上游版本**。截至披露 NVD/EUVD 未明确修复版本，务必跟踪上游仓库与 issue #2879 的进展，不要停留在 20250606v2pro 及更早版本。

```bash
# 只读核对上游最新提交与 issue 状态
# https://github.com/RVC-Boss/GPT-SoVITS
# https://github.com/bilibili/GPT-SoVITS/issues/2879
git -C /opt/GPT-SoVITS log -1 --format='%H %ci %s' 2>/dev/null
```

2. **代码层修复（在升级前可作为临时加固）**：把所有 `torch.load` 调用显式改为安全模式，并限制路径。

```python
# 修复示意：限制到受控目录 + 开启安全反序列化 + 关键端点加认证
from pathlib import Path
import torch

MODEL_ROOT = Path("/opt/GPT-SoVITS/models").resolve()

def safe_model_path(user_supplied: str) -> Path:
    p = (MODEL_ROOT / user_supplied).resolve()
    if MODEL_ROOT not in p.parents:   # 阻断 ../ 路径穿越
        raise ValueError("path outside model root")
    return p

def load_checkpoint(path: Path):
    # 关键：显式开启安全模式，禁止任意对象反序列化
    return torch.load(path, map_location="cpu", weights_only=True)
```

> 上述为防御性修复示意，不是利用代码；请结合项目实际结构调整，并同步为 `/set_model` 增加认证与授权。

3. **网络收敛**：把 API/WebUI 绑定到 `127.0.0.1` 或内网地址，前置反向代理做认证（Basic Auth / OAuth2 Proxy / 内网 VPN），禁止公网匿名访问。

```bash
# 仅监听本地回环，经带认证的反向代理对外提供
# 在启动参数或配置中设置 host=127.0.0.1
python api.py --host 127.0.0.1 --port 9880
```

4. **模型文件治理**：模型目录设为 Web 进程只读；禁止通过 API 写入模型目录；对所有模型文件计算并登记 SHA256，定期核对。

```bash
find /opt/GPT-SoVITS/SoVITS_weights -type f \( -name '*.pth' -o -name '*.ckpt' \) \
  -exec sha256sum {} \; | sort > /tmp/model_hashes.baseline
# 之后定期比对：comm -3 <基线> <当前>
```

5. **若怀疑已被利用**：按 RCE 应急处置——隔离主机、保留内存与日志、轮换该主机可触及的所有密钥/令牌、从可信介质重建，不要在原机上"清理后继续用"。

## 0x05 官方与参考

- VulnCheck 公告（CNA，含 CVSS 向量与源码行）：<https://www.vulncheck.com/advisories/gpt-sovits-through-20250606v2pro-unsafe-deserialization-via-api-py-set-model>
- NVD 详情：<https://nvd.nist.gov/vuln/detail/CVE-2026-140281>
- CVE Program 记录：<https://www.cve.org/CVERecord?id=CVE-2026-140281>
- VulDB（VDB-446883）：<https://vuldb.com/zh/cve/CVE-2026-140281>
- 上游 issue #2879：<https://github.com/bilibili/GPT-SoVITS/issues/2879>
- PyTorch `torch.load` 安全说明（weights_only）：<https://pytorch.org/docs/stable/generated/torch.load.html>

## 0x06 授权声明

本文所有自查命令、检测规则与加固代码，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、资产审计与安全加固。请勿对未授权的 GPT-SoVITS 服务调用 `/set_model`、加载构造的模型文件或执行任何形式的利用行为；文中代码片段为防御性修复示意，不构成攻击指引。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
