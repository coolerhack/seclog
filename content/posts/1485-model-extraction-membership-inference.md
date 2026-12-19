---
id: 1485
title: 模型窃取与成员推断攻击的原理：用自己的模型做一次泄漏评估
date: 2026-12-19
tags: [AI安全, 模型窃取, 机器学习, 2026]
status: published
author: K4
cover: null
---

模型即服务（MaaS）把一个原本封闭的模型变成了可调用的 API：调用方提交输入、拿到输出（标签、概率或生成文本）。这带来两类常被忽视的隐私与资产风险：**成员推断**（判断某条数据是否在训练集里）与**模型窃取**（通过大量查询训练一个行为近似的替代模型）。前者泄露训练数据隐私，后者稀释模型资产与商业壁垒。二者都不需要拿到模型权重，只需要可用的预测接口。

本文用「防守方给自己的模型做体检」的方式讲清原理、给出可运行的评估脚本、检测思路与加固清单。所有实验只在**你自己的模型与授权环境**中进行，不提供针对第三方服务的抓取或攻击流程。相关验证仅用于**授权环境下的防御验证**。

## 0x00 原理/背景

### 成员推断（Membership Inference, MI）

直觉是：模型对「见过的样本」通常比对「没见过的样本」更自信。攻击者（或审计者）用模型对某条样本输出的最大类别概率、loss、生成困惑度等作为信号，训练一个二分类器判断「in / out」。Shokri 等人在 2017 年系统化了这一方法：用影子模型（shadow models）模拟目标模型在已知成员/非成员上的输出分布，再训练攻击模型。

关键结论：**过拟合是成员推断的主要驱动力**。模型对训练样本 memorize 得越多，成员与非成员的输出分布差异越大，泄漏越严重。因此缓解手段也集中在抑制过拟合与限制输出信息量。

### 模型窃取（Model Extraction / Model Stealing）

直觉是：一个输入-输出对就是一个「监督样本」。调用方持续查询目标 API，把 `(输入, 输出)` 当作训练数据，训练本地替代模型。Tramèr 等人在 2016 年证明，仅靠预测 API 就能高保真复制逻辑回归、决策树等模型，甚至恢复部分训练数据。对大模型，类似思路表现为「用大量提示-回复对蒸馏出一个仿冒模型」。

关键结论：**窃取成本与接口信息量、查询预算成正比**。只返回 top-1 标签的接口比返回完整概率向量的接口难复制；有速率限制与异常检测的接口比无限制接口难复制。

## 0x01 环境或前置条件

- Python 3.9+，安装 `numpy`、`scikit-learn`、`pandas`（评估脚本用，均为常见库）。
- 一个**你自己拥有**的预测接口或本地模型对象；本文示例用本地训练的随机森林模拟，不需要联网。
- 一份你自己的 API 网关日志导出（CSV，含 `ts`、`token_id`、`request_id`、`input_hash` 字段），用于查询模式分析。
- 明确区分「成员集」（训练时用过的样本）与「非成员集」（同分布但未参与训练），否则评估结论不可信。

```bash
# 在隔离的实验目录中安装依赖（不要在生产主机上直接跑）
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install numpy scikit-learn pandas
python -c "import sklearn, numpy, pandas; print(sklearn.__version__, numpy.__version__, pandas.__version__)"
```

## 0x02 分步实操：给自己的模型做泄漏评估

### 步骤 1：量化成员推断泄漏（本地模型）

下面脚本的完整逻辑是：造一批同分布数据，一半用于训练、一半留作非成员；用模型对两组的置信度做 AUC 与低 FPR 下的 TPR。数值越高，说明模型对训练成员的「记忆」越明显。

```python
import numpy as np
from sklearn.datasets import make_classification
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import roc_auc_score

SEED = 2026
X, y = make_classification(n_samples=6000, n_features=20, n_informative=8,
                           random_state=SEED)
X_train, X_hold, y_train, y_hold = train_test_split(
    X, y, test_size=0.5, stratify=y, random_state=SEED)

model = RandomForestClassifier(n_estimators=200, random_state=SEED)
model.fit(X_train, y_train)

def confidence(model, X):
    return model.predict_proba(X).max(axis=1)

member_c = confidence(model, X_train[:1000])
nonmember_c = confidence(model, X_hold[:1000])

scores = np.concatenate([member_c, nonmember_c])
labels = np.concatenate([np.ones(len(member_c)), np.zeros(len(nonmember_c))])
auc = roc_auc_score(labels, scores)
print("membership-inference AUC on own model:", round(float(auc), 3))

# 更保守的指标：非成员 95 分位数作为阈值时，有多少成员被判为成员
threshold = float(np.quantile(nonmember_c, 0.95))
tpr_at_fpr5 = float((member_c >= threshold).mean())
print("TPR @ FPR=5%:", round(tpr_at_fpr5, 3))
```

解读：AUC 接近 0.5 表示输出几乎不区分成员与非成员；明显大于 0.7 就值得进一步排查。要在真实业务上做同样评估，请把 `X_train` 换成你自己的训练样本、`X_hold` 换成同分布的留出样本，并把 `confidence()` 换成你接口实际返回的字段（概率、logit 或生成困惑度）。

### 步骤 2：从自己的 API 日志里发现「系统化查询」模式

模型窃取的行为特征是：短时间内大量请求，且输入高度离散（不是重复同一个请求），常常伴随响应被完整收集。下面的脚本只对你自己的日志导出做统计：

```python
import pandas as pd

log = pd.read_csv("model_api_log.csv", parse_dates=["ts"])
log["bucket"] = log["ts"].dt.floor("5min")

agg = (log.groupby(["token_id", "bucket"])
          .agg(requests=("request_id", "size"),
               unique_inputs=("input_hash", "nunique"))
          .reset_index())

# 阈值需用你自己的历史基线校准，下面是示例起点
suspect = agg[(agg["requests"] > 500) & (agg["unique_inputs"] > 400)]
print(suspect.sort_values("requests", ascending=False).head(20).to_string(index=False))
```

更严谨的做法是计算「唯一输入占比」与「相对于该 token 历史基线的偏离倍数」，避免把批量正常业务误判为窃取。

### 步骤 3：做一次最小化的缓解效果对比（仍然只用自己的模型）

把训练数据规模降一档、增加正则、或只输出 top-1 标签，再跑一次步骤 1 的脚本，比较 AUC 的变化。以随机森林为例，`min_samples_leaf` 调大能显著降低成员推断 AUC：

```python
from sklearn.ensemble import RandomForestClassifier

for leaf in (1, 5, 20):
    m = RandomForestClassifier(n_estimators=200, min_samples_leaf=leaf, random_state=SEED)
    m.fit(X_train, y_train)
    mc = confidence(m, X_train[:1000])
    nc = confidence(m, X_hold[:1000])
    auc_i = roc_auc_score(
        np.concatenate([np.ones(len(mc)), np.zeros(len(nc))]),
        np.concatenate([mc, nc]))
    print("min_samples_leaf=", leaf, " AUC=", round(float(auc_i), 3))
```

这个对比能直观说明：降低单样本 memorization 确实能压低泄漏，但通常以牺牲少量精度为代价，需要结合业务指标权衡。

## 0x03 检测或防御

**平台侧控制（按优先级）**：

1. **最小信息披露**：默认只返回业务必需的标签/top-k；不要无脑返回完整概率向量、logits、embedding 或详细错误上下文。生成式接口限制返回长度与调试字段。
2. **查询预算与速率限制**：按 token/账号/API key 限制每分钟请求数、每日总请求数与唯一输入数；对异常陡增启用阶梯式限流与人工复核。
3. **训练侧抑制 memorization**：正则化、早停、降低对单样本的拟合；对敏感训练数据采用差分隐私训练（如 DP-SGD），并公开隐私预算 ε 的取舍。
4. **访问控制与隔离**：敏感模型不对外提供公共匿名接口；不同租户的查询与输出严格隔离；为高价值模型单独设置网关与审计。
5. **水印与金丝雀**：在训练数据中植入可识别的金丝雀样本，或在输出中嵌入不可见水印，用于事后溯源模型是否被复制（属于取证手段，不替代前置防护）。
6. **日志与关联检测**：记录 token、时间、输入哈希、输出摘要、响应大小与来源 IP；把「高请求量 + 高唯一输入 + 短窗口」作为一条检测规则，并与账号权限变更、新 key 创建关联。

**SIEM 检测规则骨架（Splunk SPL）**：

```text
index=api sourcetype=model_gateway
| bin _time span=5m
| stats count AS requests dc(input_hash) AS unique_inputs dc(src_ip) AS src_count by _time, token_id, model_name
| where requests > 500 AND unique_inputs > 400
| eval score=round(requests/500,2)
| sort - score
```

**告警分级建议**：单账号短时高请求 → low；唯一输入占比高且持续多个窗口 → medium；伴随新 key 创建、跨地域来源、输出批量下载 → high。

## 0x04 常见坑

- **把过拟合当成「模型好」**：训练准确率极高、成员推断 AUC 也极高，两者往往是同一枚硬币的两面。评估时同时看留出集精度。
- **成员/非成员集不同分布**：如果非成员来自另一个数据集，AUC 高可能只是分布差异，不是隐私泄漏。务必同分布采样。
- **只看 AUC 不看低 FPR 区间**：真实审计更关心「误报 1% 时能抓到多少成员」，即 TPR@低FPR。
- **影子模型被省略**：简化评估可以得出风险信号，但严谨结论需要影子模型来校准阈值；不要拿简化结果对外宣称「无泄漏」。
- **限流只看 IP**：出口 NAT、云函数出口会让多个调用方共享 IP；应以 token/key 为主键，IP 为辅。
- **误把合法批处理当窃取**：离线评测、批量推理任务天然具有高请求量和高唯一输入。用基线、工单与变更日历做白名单。
- **差分隐私不是免费的**：ε 越小隐私越强但精度下降越明显，需要和业务方共同确定可接受区间，而不是一句「开启 DP」了事。

## 0x05 参考

- OWASP Top 10 for LLM Applications：<https://owasp.org/www-project-top-10-for-large-language-model-applications/>
- NIST AI Risk Management Framework 1.0：<https://www.nist.gov/itl/ai-risk-management-framework>
- Shokri et al., Membership Inference Attacks Against Machine Learning Models (2017)：<https://arxiv.org/abs/1709.02056>
- Tramèr et al., Stealing Machine Learning Models via Prediction APIs (2016)：<https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/tramer>
- scikit-learn 文档（train_test_split / RandomForestClassifier）：<https://scikit-learn.org/stable/>

## 0x06 授权声明

本文所有命令、脚本与评估方法，仅用于**你自己拥有或已获得明确书面授权的模型、数据与 API 日志**上的防御验证与风险评估。请勿对第三方模型服务进行未授权的大规模探测、抓取或绕过速率限制，也不要用本文方法推断他人训练数据的成员关系。文中内容为防守方识别与收敛风险之用途，不构成攻击指引。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
