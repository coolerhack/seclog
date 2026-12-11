---
id: 1450
title: 一次供应链投毒事件的应急响应：从可疑依赖到全线收口
date: 2026-12-11
tags: [应急响应, 供应链, 取证, 2026]
status: published
author: K4
cover: null
---

供应链投毒不同于单点入侵：恶意代码随着一次看似正常的 `npm install`、`pip install` 或容器镜像拉取进入你的构建流水线与生产环境，影响范围可能是所有引用了该依赖的服务。处置时最忌讳"删掉那个包就完事"——真正的难点在于**确认投毒入口、枚举全部受影响资产、判断是否已执行、并轮换可能泄露的全部凭据**。本文给出一套在授权环境内可照着执行的响应流程，配套可运行命令与检测规则。所有操作针对你自己拥有或已获书面授权的系统；相关技术仅用于**授权环境下的防御验证**。

## 0x00 引言：供应链事件的三个特殊之处

1. **污染面广**：一个被投毒的包可能被几十个内部项目、多台构建机、多个生产服务同时引用；
2. **信任链传导**：攻击发生在你信任的上游，常规"边界防护"几乎无效，因为恶意代码是"合法"进入的；
3. **凭据风险高**：CI/CD 环境常持有发布令牌、云凭证、注册表密码，是投毒者的首要目标。

因此处置顺序应为：**隔离与留证 → 定位恶意组件与版本 → 枚举受影响资产 → 判断是否执行与横向 → 清除并轮换凭据 → 加固供应链 → 验证复盘**。每一步都要留下可复核的输出物。

## 0x01 原理/背景：投毒的常见形态

- **依赖冒充/typosquatting**：发布与知名包名称相似的恶意包；
- **账号劫持**：攻陷维护者账号后发布带后门的新版本；
- **合法包被植入**：在构建或发布环节注入恶意代码（如安装脚本 `postinstall` 中的下载执行）；
- **镜像/制品污染**：在基础镜像、Docker Hub 私有制品或内部制品库中植入恶意层；
- **配置投毒**：篡改 lockfile、`.npmrc`、私有源配置，把依赖解析指向恶意源。

无论哪种形态，落点通常是**构建期**（偷凭据、埋后门）或**运行期**（外联 C2、挖矿、数据外泄）。响应要同时覆盖这两条线。

## 0x02 环境或前置条件

- 一套你负责的源码仓库、CI/CD 流水线与制品库（本文以 npm + GitHub Actions + 私有镜像仓库为例，其他生态思路一致）。
- 具备读取构建日志、制品库、仓库提交历史与生产主机 EDR/网络日志的权限。
- 已准备隔离的取证目录与可信基线（干净的 lockfile、已知良好的镜像摘要）。
- 变更窗口与业务负责人已确认；可回退的发布版本已就绪。

```bash
# 建立取证目录并固定当前状态（在授权环境执行）
mkdir -p /tmp/ir-supply-$(date +%F)
npm ls --all --json > /tmp/ir-supply-$(date +%F)/npm-tree.json 2>/dev/null
git -C /path/to/repo log -1 --format='%H %ci %an %s' > /tmp/ir-supply-$(date +%F)/head.txt
date -u > /tmp/ir-supply-$(date +%F)/utc.txt
```

## 0x03 分步实操

### 步骤 1：定位恶意组件与版本

```bash
# 在全仓搜索可疑依赖名/版本，以及可疑的安装脚本
grep -RInE '<恶意包名>|postinstall|preinstall|install:' \
  /path/to/repos --include='package.json' 2>/dev/null | head -50

# 检索 lockfile 中该包的解析来源与完整性哈希
grep -RInA3 '<恶意包名>' /path/to/repos --include='package-lock.json' --include='pnpm-lock.yaml' 2>/dev/null | head -60

# 检查是否配置了非官方/可疑 registry
cat /path/to/repo/.npmrc 2>/dev/null | grep -iE 'registry|token|_auth'

# pip 生态对应检查
grep -RInE '<恶意包名>|--extra-index-url|index-url' /path/to/repos --include='requirements*.txt' 2>/dev/null | head -40
```

### 步骤 2：枚举受影响资产（构建机 + 生产服务）

```bash
# 在所有 lockfile 中统计命中该包的仓库与版本（据此确定受影响项目清单）
grep -Rl '<恶意包名>' /path/to/repos --include='*lock*' 2>/dev/null | sort -u

# 检查已部署镜像是否包含该依赖层（以镜像扫描/摘要核对为例）
docker images --digests 2>/dev/null | grep -i '<镜像关键字>'
# 对制品库中的镜像做递归扫描（使用你信任的扫描器，只读）
trivy image --no-progress <your-image:tag> 2>/dev/null | grep -i '<恶意包名>'

# 在生产主机上确认相关进程/文件是否落地
grep -RIl '<恶意包名>' /opt /srv /usr/local/lib 2>/dev/null | head -30
```

### 步骤 3：判断是否已执行与横向

```bash
# 构建日志中定位安装阶段的可疑外联/下载执行
grep -riE '<恶意包名>|curl|wget|base64 -d|eval' /var/log/ci/ /path/to/actions-logs 2>/dev/null | head -50

# 生产主机：Web/Node 进程派生 shell 或下载工具（高危信号）
ps -eo pid,ppid,user,lstart,cmd --forest 2>/dev/null | grep -iE '[n]ode|[p]ython|[c]url|[w]get|[s]h -c' | head -50

# 异常外联与计划任务
sudo ss -tnp 2>/dev/null | grep -E 'node|python|curl|wget' | head -30
for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | sed "s/^/$u\t/"; done | head -60

# CI/CD 凭据是否被读取：审查密钥访问日志与最近的 secret 使用记录
```

### 步骤 4：清除、回滚与凭据轮换

```bash
# 用可信 lockfile 锁定版本并重新安装（不要只删 node_modules）
cd /path/to/repo
npm install --package-lock-only --ignore-scripts   # 先只更新锁文件，不执行安装脚本
grep -n '<恶意包名>' package-lock.json              # 确认已移除
npm ci --ignore-scripts                            # 从干净锁文件重装，禁用安装脚本

# 重新构建并推送干净镜像（使用新的、可追溯的摘要）
docker build --no-cache -t <your-image:clean-tag> .
docker push <your-registry>/<your-image:clean-tag>
```

清除后必须做的收口动作：

1. **轮换全部可能泄露的凭据**：CI/CD 发布令牌、云访问密钥、包仓库令牌、数据库口令、API key、SSH 密钥；
2. **回滚到已知良好版本**，或重新从可信基线构建并部署；
3. **清理持久化项**：可疑 cron、systemd unit、SSH 公钥、容器启动脚本；
4. **通知上游**：向包维护者/托管平台报告恶意版本，协助下架。

## 0x04 检测与防御规则

**YARA 风格（用于扫描制品与取证目录，命中后人工复核）**：针对供应链恶意代码常见的"安装脚本下载执行"特征。

```yara
rule Suspicious_Install_Script_DownloadExec {
  meta:
    description = "Defensive triage only: install-script download-and-execute patterns"
  strings:
    $a = "postinstall"
    $b = "curl"
    $c = "wget"
    $d = "base64 -d"
    $e = "eval("
  condition:
    filesize < 100KB and $a and (($b or $c) and ($d or $e))
}
```

**Sigma 风格（CI/CD 侧）**：检测构建流水线中出现安装脚本外联下载行为。

```yaml
title: Package Install Script Spawning Download Utility
id: 9a1b2c3d-4500-4e11-8a22-000000001450
status: experimental
logsource:
  product: linux
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith: '/npm'
  selection_child:
    Image|endswith:
      - '/curl'
      - '/wget'
      - '/sh'
  condition: selection_parent and selection_child
falsepositives:
  - 合法的自定义安装脚本（需白名单核实）
level: high
```

**长期加固**：

- 依赖锁定（commit lockfile）、`npm ci --ignore-scripts`、禁用不必要的生命周期脚本；
- 依赖来源白名单与私有代理仓库，阻断直连公网源；
- 引入依赖混淆防护（scope 校验）、SBOM 生成与制品签名/验签；
- 构建机最小化权限、 ephemeral 构建环境、密钥按需注入而非长期驻留。

## 0x05 常见坑

1. **只删包不留证**：没有恶意样本与构建日志，无法判断入口与影响面；
2. **只清生产不查构建机**：投毒多为构建期窃取凭据，构建机往往才是重灾区；
3. **忘记轮换凭据**：恶意代码可能已读取令牌，补丁/清理无法收回已泄露的密钥；
4. **忽略传递依赖**：直接依赖干净，但传递依赖被污染，需全树扫描；
5. **信任镜像标签**：标签可被覆盖，应以内容摘要（digest）为准核对；
6. **只处理一个仓库**：投毒包常被多个项目引用，必须跨仓库枚举；
7. **未通知上游与社区**：拖延下架会让更多组织受害，也延迟你自己的情报更新。

## 0x06 参考

- NIST SP 800-161r1（供应链风险管理）：<https://csrc.nist.gov/publications/detail/sp/800-161/rev-1/final>
- SLSA 供应链完整性框架：<https://slsa.dev/>
- OWASP Dependency-Check / Software Composition Analysis：<https://owasp.org/www-project-dependency-check/>
- CISA Supply Chain 资源：<https://www.cisa.gov/supply-chain>
- MITRE ATT&CK T1195（Supply Chain Compromise）：<https://attack.mitre.org/techniques/T1195/>

## 0x07 授权声明

本文所有排查命令、检测规则与清理步骤，仅用于你自己拥有或已获得明确书面授权的系统、仓库与流水线上的防御验证。请勿对未授权的环境执行扫描、清理或任何利用行为；所有验证请在隔离靶场使用无害样例完成。技术细节旨在帮助防守方发现并收敛风险，不构成攻击指引。发现安全问题应通过合法渠道报告，并遵守所在地区法律法规。
