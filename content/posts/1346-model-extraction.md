---
id: 1346
title: 模型窃取与提取攻击（Model Extraction）及防护
date: 2026-10-26
tags: [AI安全, 模型安全, 2026]
status: published
author: K4
cover: null
---

> 适用场景：MLaaS（Machine-Learning-as-a-Service）提供方、把模型以 API 形式对外开放的团队、以及担心自身依赖的第三方模型被"白嫖"复刻的安全/合规人员。

## 1. 概述

**模型提取/窃取攻击（Model Extraction / Model Stealing Attack, MEA）** 指攻击者通过反复与目标模型交互（主要是查询 API 拿到预测结果），在不知道模型架构、参数、训练数据的前提下，复刻出一个功能近似的"替代模型（surrogate / proxy model）"，从而窃取模型所有者的**知识产权、功能与潜在训练数据**。

这类攻击的根因在于：MLaaS 为了让用户方便集成，必须暴露"查询-响应"接口，而攻击者恰恰能利用这个接口系统性地探测模型的决策边界。Shokri 等（2017）、Tramèr 等（2016）最早系统性证明：仅用 API 预测就能重建模型功能。

> ⚠️ **经济不对称（security tax）**：训练一个前沿大模型可能耗资上亿美元，而高保真克隆往往只需几千美元 API 额度。这是 MLaaS 必须正视的风险。

## 2. 威胁模型与分类

### 2.1 按攻击者访问级别

| 类型 | 攻击者能力 | 典型手段 |
|------|-----------|----------|
| 白盒窃取（White-Box） | 可拿到模型参数（开源发布或内部越权访问） | 直接复制 / 在其基础上微调 |
| 黑盒窃取（Black-Box） | 只能查询，拿到标签 / 软标签（logits）/ token | 知识蒸馏训练替代模型 |

黑盒下再分两种数据条件：

- **有训练数据辅助**：用知识蒸馏（knowledge distillation）让替代模型模仿 victim 的 input-output 行为。
- **仅查询（Query-Only / Data-Free）**：无训练样本时，可用数据无关知识蒸馏（DFKD，借助生成模型造样本）、标签查询攻击（label-query）、logits 查询攻击（最小化替代模型与 victim 的 logits 距离）。

### 2.2 按攻击目标（LLM 视角）

Zhao 等（2025，KDD）在 LLM 综述中将提取攻击分为三大支柱：

1. **功能提取（Functionality Extraction）**：最常见。攻击者用目标模型输出作为训练数据，蒸馏出一个更小更便宜的替代模型，复刻原模型能力。
2. **训练数据提取（Training Data Extraction）**：利用 LLM 对罕见序列的"记忆"，提取 PII 或专有文本——既是隐私风险也是法律责任。
3. **提示词窃取（Prompt-targeted）**：逆向工程隐藏的 system prompt（定义 persona 与安全护栏），本质是窃取专有 IP。

### 2.3 按机制（通用分类）

- **基于查询**：构造查询 + 对应预测 → 训练替代模型（主流）。
- **数据驱动**：利用已知/相似数据辅助。
- **侧信道**：通过硬件/内存/计时推断参数。
- **梯度类**：联邦学习等场景下从梯度还原。
- **直接获取**：系统漏洞、内存直读、未授权访问。

## 3. 主要攻击技术

### 3.1 替代模型训练（核心手法）

```text
攻击者循环：
  1. 构造/采集输入样本 x（种子集逐步扩充）
  2. 调用 victim API 得到输出 y = f_victim(x)
  3. 得到查询对 (x, y) 构成蒸馏数据集
  4. 训练替代模型 g，使 g(x) ≈ f_victim(x)
  5. 收敛后 g 即"克隆体"，可独立部署/变现
```

Transformer 架构标准化降低了攻击门槛：攻击者常能猜到目标底层结构，使蒸馏更高效。在 LLM 时代，即使 API 只返回 token（硬输出），研究也已证明黑盒提取可行，甚至可通过无监督域适配、多 victim 集成**反超原模型**。

### 3.2 提示词窃取

通过策略性探测（role-play、追问、边界测试）反推 system prompt。由于 system prompt 定义模型行为与安全边界，其泄露等价于功能窃取。Zhuang（2025）指出 system prompt 提取已成为 GenAI 时代的新威胁，并提出用"优化后的代理 prompt"替换原 prompt 以保留效用、阻断语义还原。

### 3.3 侧信道与直接访问

针对部署在边缘/本地设备的模型，可用侧信道（计时、功耗、内存）或加密不足的内存直读拿到参数。防御靠安全硬件、加密存储（参数保持密文态）与侧信道信息混淆。

## 4. 危害

- **知识产权流失**：多年训练投入被廉价复刻。
- **数据隐私泄露**：训练数据提取带来 PII 泄露与合规风险（GDPR 等）。
- **竞争与滥用**：克隆模型可被用于绕过原模型的安全护栏、制造虚假信息或与原服务抢市场。
- **安全护栏被绕过**：提示窃取后，攻击者可在无护栏的克隆上复现专有行为。

## 5. 防御体系

防御需**多层叠加**，没有银弹。ETSI GR SAI 005 与 Zhao 等综述将防御归为几类：

### 5.1 实时防御（查询期）

| 手段 | 说明 | 代表 |
|------|------|------|
| 查询监控/异常检测 | 统计查询间的"距离分布"，发现系统性探测行为 | PRADA（基于查询距离统计）、SEAT（相似查询对检测） |
| 输出扰动 | 给 logits/概率加噪声、概率四舍五入，破坏蒸馏精度 | output perturbation |
| 限制输出形式 | 只返回 top-1 硬标签而非完整概率向量 | hard-label only |
| 误信息注入 | 检测到分布外查询时返回误导性样本 | misinformation on OOD |

> 局限性：扰动与降精度会**降低正常用户效用**；自适应攻击者会模仿合法行为逃避检测。

### 5.2 事后验证（IP 证明）

- **模型水印（Watermarking）**：在训练中嵌入特殊模式（后门式触发、无关类标记、特定噪声），权属争议时用水印查询验证"该模型是否由我方模型蒸馏而来"。
  - 优点：零参数知识即可 API 级验证，成本低的审计手段。
  - 缺点：**不阻止提取本身**；若攻击者私藏克隆则无从发现；可能引入可被移除的后门。
- **模型指纹（Fingerprinting）**：基于数据集特有特征（如 style-transfer 修改部分样本而不变标签）验证所有权，较后门式水印更"无害"。

### 5.3 数据隐私防护

- **差分隐私训练（DP-SGD）**：提供可证明的隐私上界，是对抗数据提取的基线手段，但有隐私-效用权衡。
- **推理期过滤**：检测并拦截含敏感信息的响应，是对抗数据泄露最强的防线（但对功能窃取收效有限）。

### 5.4 基础设施层

- 安全硬件（TEE）对抗侧信道与内存直读。
- 参数加密存储，仅在计算时解密。
- 严格访问控制与 API 限流/配额。

## 6. 效用-安全权衡（实践者必读）

几乎所有有效防御都会触碰"效用-安全"天平：

- 输出加噪 / 只回硬标签 → 精度下降、用户体验变差。
- 输出清洗 → 最强防数据泄露，但防不住功能窃取。
- 查询监控 → 灵活，但难防"伪装成正常用户"的自适应攻击者。

因此应按**模型价值与暴露面**分级部署：高价值闭源模型优先叠加水印+查询监控+输出扰动；低风险内部模型可只做基础限流与监控。

## 7. 实操清单

**如果你是模型提供方（MLaaS）：**
1. 部署查询模式监控（PRADA/SEAT 思路），对批量相似查询、种子集扩充行为告警。
2. 高价值模型引入输出扰动或限制软标签返回粒度。
3. 训练期嵌入水印/指纹，作为事后维权证据。
4. 对敏感领域做差分隐私训练与推理期 PII 过滤。
5. 边缘/本地部署用安全硬件 + 参数加密。

**如果你是模型使用方（依赖第三方 API）：**
1. 不要对单一高价值第三方模型做"反向蒸馏"——法律与合规风险高。
2. 评估供应商是否具备查询监控与输出清洗能力。
3. 对自有 system prompt 做保密设计，避免可被探针还原的明文规则。

## 参考来源

1. Zhao, K. et al. (2025). *A Systematic Survey of Model Extraction Attacks and Defenses: State-of-the-Art and Perspectives*. arXiv:2508.15031. https://arxiv.org/abs/2508.15031
2. Zhao, K. et al. (2025). *A Survey on Model Extraction Attacks and Defenses for Large Language Models*. ACM SIGKDD 2025. https://lacuna.tiptreesystems.com/work/a-survey-on-model-extraction-attacks-and-defenses
3. ETSI GR SAI 005 (2023). *Securing Artificial Intelligence (SAI); Mitigation Strategy Report*. https://www.etsi.org/deliver/etsi_gr/SAI/001_099/005/01.01.01_60/gr_SAI005v010101p.pdf
4. ModelShield: *Adaptive and Robust Watermark against Model Extraction Attack*. arXiv:2405.02365. https://arxiv.org/abs/2405.02365
5. Zhuang, Z. (2025). *AI model stealing under realistic threat models: Risks and countermeasures* (Dissertation, Saarland University). https://scidok.sulb.uni-saarland.de/handle/20.500.11880/41984


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
