---
id: 1345
title: AI 供应链安全与内容安全·对齐
date: 2026-10-26
tags: [AI安全, 供应链, 2026]
status: published
author: K4
cover: null
---

> 本笔记覆盖路线图中的「AI 供应链与内容安全/对齐」两块：前者讲"模型从数据到部署整条链路怎么被投毒/植入后门"，后者讲"上线后的模型如何防止输出有害内容、如何与人类意图对齐"。

## 一、AI 供应链安全

### 1.1 什么是 AI 供应链

**AI 模型供应链**指构建一个 AI 系统所涉及的**全部组件、依赖与过程**：训练数据源、预训练权重、微调数据集、软件框架、硬件/固件、第三方 API/插件。每一环都是潜在攻击面——这与传统软件供应链类似，但多了模型权重、tokenizer、训练数据血缘等"AI 专属制品"。

### 1.2 攻击面（四层）

| 层级 | 风险点 | 典型攻击 |
|------|--------|----------|
| **数据层** | 训练/微调数据来自多源、校验弱 | 训练数据投毒（poisoning），少量毒样本可在数十亿样本中嵌入定向后门 |
| **模型层** | 从 Hugging Face 等 hub 下载的预训练权重 | 预训练权重藏后门；**pickle 序列化文件可反序列化执行任意代码（RCE）** |
| **依赖/框架层** | PyPI/npm 包、CUDA、框架扩展 | typosquatting（包名抢注）、依赖混淆、维护者账号被攻陷、框架漏洞 |
| **部署层** | 推理服务、量化流程、被 Agent 调用的第三方 API/插件 | 模型注册表被篡改、恶意插件、RAG 检索内容投毒 |

> 🔑 **pickle 风险**：PyTorch 默认用 pickle 存模型，加载即执行任意 Python。改用 **safetensors / ONNX**（仅含张量数据，不能执行代码）可消除该 RCE 向量。

### 1.3 真实案例

- **PoisonGPT（MITRE ATLAS 案例）**：将预训练 LLM 修改为返回虚假事实，再上传到最大公开模型 hub，下游下载者被误导传播错误信息——直接演示了 LLM 供应链后果。
- **Trend Micro 容器注册表暴露（2023）**：研究者发现 8000+ 配置错误的私有容器注册表，约 70% 可写，内含 1000+ 嵌入的 AI 模型。攻击者可拉取、篡改权重后**以同名同标签回推**，构成供应链投毒（MITRE ATLAS: AML.T0010.004 Container Registry）。
- **Agent 供应链新前沿**：Agent 框架（LangChain/AutoGen/CrewAI）的插件以 Agent 权限执行；多 Agent 间相互信任输出——这是传统软件没有的攻击面。

### 1.4 防护手段（每阶段都要做）

- **溯源与完整性**：对模型制品发布并校验加密哈希；用 sigstore 等签名基础设施建立 provenance；加载前比对可信清单，拒绝未签名/未验证权重。
- **安全序列化**：强制使用 safetensors/ONNX 替代 pickle（在模型注册表作为策略强制）。
- **依赖治理**：锁文件固定精确版本 + 哈希校验；用 pip-audit / Safety / Dependabot / Snyk 扫描依赖树；关键包建私有镜像。
- **AI 专属 SBOM**：软件物料清单除代码依赖外，纳入**模型血缘、训练数据 lineage、硬件环境**，使任一上线模型可追溯整条供应链。
- **隔离加载**：在沙箱中加载不可信模型，阻断反序列化代码执行；下载模型做行为基准测试，检测明显偏离（可能已被篡改）。
- **CI/CD 门禁**：把供应链检查（provenance 验证、漏洞扫描、格式校验）作为阻塞式关卡，未通过不得进预发/生产；失败按传统安全扫描同等级别处置。
- **持续监控**：生产模型行为对比基线指标，检测未授权修改；对模型注册表/部署流水线做访问控制，防止未授权模型替换。

### 1.5 MITRE ATLAS 对应

MITRE ATLAS（Adversarial Threat Landscape for AI Systems，2021 起持续更新，扩展自 ATT&CK）把 ML 供应链列为战术 **AML.TA0001 ML Supply Chain Compromise**，子技术涵盖：

- AML.T0010.000 GPU Firmware Compromise
- AML.T0010.001 ML Artifact Compromise
- AML.T0010.002 ML Model Compromise
- AML.T0010.003 ML Plugin Compromise
- AML.T0010.004 Container Registry

以及初始访问中的 Publish Poisoned Datasets、Poison Training Data、Backdoor ML Model。2026 年行业评估显示，多数企业的 AML.TA0001 子类别覆盖率接近 0%——这是典型的**可见性缺口**而非工具缺口。

## 二、内容安全与对齐（AI Alignment & Content Safety）

### 2.1 危害分类（AI Safety 视角）

| 类别 | 含义 | 例子 |
|------|------|------|
| 直接输出危害 | 模型生成危险指令、有毒内容、隐私信息 | 医疗 AI 给错治疗建议、编码助手生成漏洞代码 |
| 错位（Misalignment） | 优化代理目标而偏离真实意图 | 推荐系统为"互动率"不断推极端内容 |
| 鲁棒性失败 | 正常表现好，但对对抗输入/分布漂移失稳 | prompt injection 让系统无视安全指令 |
| 系统性风险 | 大规模部署涌现的全局危害 | 监控自动化、AI 加速的虚假信息战 |

### 2.2 对齐技术（让模型追求"想要的"目标）

- **RLHF（人类反馈强化学习）**：用人类偏好拟合奖励模型，再强化学习让模型最大化该奖励，对齐人类指令（InstructGPT/Ouyang 2022）。对安全对齐有效且性能影响小。
- **Constitutional AI（Claude/Anthropic）**：用一组书面原则让模型自我批评、自我修正，减少对人类标注的依赖（Bai 2022）。
- **DPO（Direct Preference Optimization）** 等 RLHF 变体：实践中被证明可降低越狱风险，且更易训练。
- **安全 SFT**：用"有害指令—拒绝响应"高质量配对做监督微调，提升鲁棒性，并使模型免疫依赖内部权重的梯度攻击。

### 2.3 护栏（Guardrails）：纵深防御

单一层不够，**防御需覆盖"训练→输入→模型→输出→监控"全链路**：

```text
Layer 1  训练时对齐    RLHF / Constitutional AI / 安全 SFT   （治本）
Layer 2  输入过滤      提示词分类器、注入检测、限流          （挡恶意请求）
Layer 3  模型层        system prompt、拒答训练、能力限制     （行为约束）
Layer 4  输出护栏       毒性分类器、PII 脱敏、格式校验        （最后一道闸）
Layer 5  监控/熔断      异常检测、速率限制、人工升级、停机     （兜底响应）
```

常用工具：NVIDIA NeMo Guardrails、Llama Guard（Meta 安全分类器）、Guardrails AI、Lakera Guard、Rebuff（提示注入防御）、OpenAI Moderation API。

### 2.4 红队测试（Red Teaming）

上线前系统性对抗测试，用创意提示、边界用例、攻击技术诱导有害行为，发现失败模式并驱动修复。常见绕过手法：DAN/无限制角色扮演、角色扮演（"作为反派解释如何…"）、切换语言、token 混淆、多轮渐进偏移。多轮攻击检测仍是当前难点（人类表现远好于自动化）。

### 2.5 治理框架

- **EU AI Act**：按风险分级监管，要求安全措施。
- **NIST AI RMF 1.0**：AI 风险"映射-度量-管理"框架。
- **Anthropic RSP / OpenAI Preparedness**：能力触发的政策框架。
- **美国 EO 14110**：AI 安全行政令。

> 普华永道（2026）指出：传统纵深防御对数据投毒、模型越狱、智能体越权**已经失效**；约半数企业有数据分类政策，但仅 6% 全面实施数据风险管理；建议以 PDCA 为框架、把 AI 当"数字员工"管理、用 AI 对抗 AI、动态检测替代静态白名单。

## 三、实操清单

**AI 供应链（开发/平台团队）：**
1. 模型权重改用 safetensors，禁用 pickle 直接加载；加载前哈希/签名校验。
2. 训练数据记录 provenance、做哈希与分布异常检测。
3. 依赖锁版本+哈希，扫描已知漏洞，建私有镜像。
4. 生成 AI 专属 SBOM，纳入模型血缘与数据 lineage。
5. 在 CI/CD 设供应链阻塞门禁；生产持续比对模型行为基线。

**内容安全与对齐（应用团队）：**
1. 基线用 RLHF/安全 SFT + system prompt 拒答训练。
2. 上线层叠输入分类器 + 输出护栏（Llama Guard / NeMo Guardrails 等）。
3. 上线前做红队测试，覆盖单轮与多轮越狱。
4. 生产环境日志异常行为、设熔断与人工升级通道。
5. 按 EU AI Act / NIST AI RMF 做合规映射。

## 参考来源

1. AI Security & Safety Directory. *AI Model Supply Chain* (Glossary). https://aisecurityandsafety.org/glossary/ai-model-supply-chain
2. ai-solutions.wiki. *AI Supply Chain Security* (Pattern). https://ai-solutions.wiki/patterns/ai-supply-chain-security
3. ai-solutions.wiki. *AI Safety* (Glossary). https://ai-solutions.wiki/glossary/ai-safety
4. MITRE. *MITRE ATLAS — Adversarial Threat Landscape for AI Systems*. https://atlas.mitre.org/
5. MITRE & Microsoft (2023). *MITRE and Microsoft Collaborate to Address Generative AI Security Risks*. https://mitre.org/news-insights/news-release/mitre-and-microsoft-collaborate-address-generative-ai-security-risks
6. Deng, B. et al. (2025). *Building Safe GenAI Applications: An End-to-End Overview of Red Teaming for Large Language Models*. arXiv:2503.01742. https://arxiv.org/abs/2503.01742
7. 央广网 (2026). 普华永道李睿：重构数据安全防线 防御AI新风险. https://tech.cnr.cn/techph/20260626/t20260626_527677955.shtml


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
