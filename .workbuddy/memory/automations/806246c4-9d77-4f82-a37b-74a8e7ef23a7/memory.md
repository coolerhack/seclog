# 自动化执行记录：SecLog 每日 CVE 增稿

## 2026-11-24
- 检索并交叉验证了 5 个近两周披露的 CVE，覆盖 Web 服务器、Java 运行时、PaaS/容器、网络设备、数据库五个技术栈。
- 新增文章 id 1011–1015，全部为防御/教学导向，含自查命令、检测规则与修复建议；未包含可直接武器化的完整利用代码。
- 构建后 manifest 共 15 篇；冒烟测试 14 通过 / 0 失败。
- 已提交并推送 GitHub 与 Gitee 双远程。
- 去重台账已更新：`.workbuddy-ai/memory/automations/daily-cve-articles.md`，下次从 id 1016 开始。

## 2026-11-24（第二次运行）
- 检索并交叉验证了 5 个近期披露的真实 CVE，覆盖网络设备/VPN、数据库、前端框架/Node.js、开发工具链/CI、身份认证基础设施五个技术栈；均与前两批历史台账无重复。
- 新增文章 id 1016–1020，全部为防御/教学导向，含自查命令、检测规则与修复建议；未包含可直接武器化的完整利用代码。
- 情报来源含 GitHub Advisory（GHSA-xqc2-xf4c-x3h3、GHSA-vp2w-7xxj-jvxr）、厂商公告（SonicWall SNWLID-2026-0014、MITKRB5-SA-2026-001）、NVD 与研究仓库。
- 构建后 manifest 共 20 篇；冒烟测试 14 通过 / 0 失败。
- 已提交并推送 GitHub 与 Gitee 双远程。
- 去重台账已更新，下次从 id 1021 开始。

## 2026-11-28
- 检索并交叉验证了 5 个近期披露的真实 CVE，覆盖云基础设施/虚拟化、Web/GIS 中间件、数据库、Node.js 供应链、Windows 桌面终端五个技术栈；均与历史台账无重复。
- 新增文章 id 1021–1025，全部为防御/教学导向，含自查命令、检测规则与修复建议；未包含可直接武器化的完整利用代码。
- 情报来源含 GitHub Advisory（GHSA-vcq7-f2fm-h6hj、GHSA-rv5g-g2r9-58rj、GHSA-97h7-j68g-w3r2、GHSA-fh37-789x-x2mg）、Broadcom VMSA-2026-0011、GeoServer 官方通告、NVD、CNVD/CNCERT、VulnCheck，并核对了 GitHub 公开 PoC 仓库（Crypto-Cat/geoserver-unauth-rce-poc）。
- 构建后 manifest 共 25 篇（新增 5 篇）；冒烟测试 14 通过 / 0 失败。
- 已提交 137ebb9 并推送 GitHub 与 Gitee 双远程；工作区干净。
- 去重台账已更新，下次从 id 1026 开始。

## 2026-11-28（第二次运行）
- 检索并交叉验证了 5 个近期披露的真实 CVE，覆盖 Web/CMS、目录服务/身份认证、Ruby 模板运行时、AI 基础设施/Node.js、NAS/网络设备五个技术栈；均与历史台账无重复。
- 新增文章 id 1026–1030，全部为防御/教学导向，含自查命令、检测规则与修复建议；未包含可直接武器化的完整利用代码。
- 情报来源含 GitHub Advisory（GHSA-c4hm-4h84-2cf3、GHSA-5hrj-7fc3-cmx9、GHSA-fg44-xw4v-rvqr、GHSA-2rhh-vvcc-5p3j）、Drupal SA-CORE-2026-017/019、ASUSTOR AS-2026-029、Microsoft MSRC、NVD/CVE.org，并核对了公开 PoC 仓库存在性。
- 构建后 manifest 共 30 篇（新增 5 篇）；冒烟测试 14 通过 / 0 失败。
- 已提交并推送 GitHub 与 Gitee 双远程；工作区干净。
- 去重台账已更新，下次从 id 1031 开始。

## 2026-11-29
- 同日防重检查通过（今日此前未增稿）；manifest 实际最大 id 为 1300（共 300 篇，含历史批量文章），故新增 id 1301–1305，而非旧台账记录的 1031。
- 新增 5 篇经 NVD / GitHub Advisory Database / 厂商公告交叉验证的 CVE，覆盖 AI 医疗影像、Node.js 认证框架、Ruby/Rails、网络设备、数据库五个技术栈；均与历史台账无重复。
- 全部为防御/教学导向，含自查命令、检测规则与修复建议，未包含武器化 EXP；标签严格四段式 [CVE分析, 产品, 类型, 2026]。
- 构建后 manifest 共 305 篇，tagGroups 字段存在；冒烟测试 29 通过 / 0 失败（脚本已扩展断言，动态读取 manifest 数量 305，非提示词中的 14）。
- 已提交 92e3e2c，GitHub 与 Gitee 双远程均推送成功；工作区干净。
- 去重台账已更新，下次从 id 1306 开始。

## 2026-11-29（当日再次触发）
- 同日防重命中：去重台账 `.workbuddy-ai/memory/automations/daily-cve-articles.md` 已存在 `## 2026-11-29` 与 `## 2026-11-29（手工标杆文章）` 两条记录（id 1301–1308，5 CVE + 3 栏目）。
- 按任务规则「同日防重」直接跳过，未检索情报、未新增文章、未改 backlog、未构建、未提交推送。
- 仓库当前 HEAD 为 c6e0c77，工作区干净；台账记录的最大 id 为 1308。

## 2026-11-30
- 同日防重检查通过（台账无 2026-11-30 记录）；manifest 实际最大 id 为 1356（共 356 篇），新增 id 1357–1361。
- 周一栏目轮换：漏洞技术深度 / 标签「漏洞原理」；从 backlog ① 取「SQL 注入全解二（时间盲注与堆叠查询）」「SQL 注入全解三（WAF 绕过与等价变形）」，已标记 - [x]。
- 3 个 CVE 经 GitHub Advisory / NVD / MSRC / Wordfence / Chromium 公告交叉验证：CVE-2026-134401（Chrome 沙箱逃逸）、CVE-2026-109484（Azure App Service 提权）、CVE-2026-104736（LearnPress PHP 对象注入），覆盖浏览器/云 PaaS/Web CMS 三个技术栈，均与 287 个历史 CVE + 台账无重复。
- 全部为防御/教学导向，含自查命令、检测规则与修复建议，无武器化 EXP；标签严格四段式。
- 构建后 manifest 共 361 篇，tagGroups 含 CVE分析/漏洞原理；冒烟测试 36 通过 / 0 失败（脚本断言已扩展至 36 项，非提示词中的 29）。
- 去重台账已更新，下次从 id 1362 开始。

## 2026-12-01
- 同日防重通过（台账无 2026-12-01 记录）；manifest 实际最大 id 1361，新增 id 1362–1366。周二栏目轮换：检测与运营 / 标签「检测运营」。
- 3 个 CVE 经 GitHub Advisory（GHSA-cvg6-q922-q66p、GHSA-322v-xwfj-63cm）、CVE Program CNA 记录、NVD、VulnCheck 交叉验证：CVE-2026-99362（Linux nfsd 预认证堆溢出）、CVE-2026-137018（Enclave OS Mini 未验签 JWT）、CVE-2026-138444（CHGNet 不安全反序列化），覆盖内核网络存储、机密计算、AI/ML 运行时三个技术栈；与 290 个历史 CVE 无重复。
- 2 篇栏目取自 backlog ② 检测与运营：Nginx 访问日志分析、Windows Event ID 溯源，已标记 - [x]。全部为防御/教学导向，含自查命令、检测规则与修复建议，无武器化 EXP。
- 构建后 manifest 共 366 篇，tagGroups 含 CVE分析 / 检测运营；冒烟测试 36 通过 / 0 失败（脚本断言动态扩展至 36 项，非提示词中的 29）。
- 已提交 151dfca，GitHub 与 Gitee 双远程均推送成功，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 id 1367 开始。

## 2026-12-01（当日再次触发）
- 同日防重命中：去重台账 `.workbuddy-ai/memory/automations/daily-cve-articles.md` 已存在 `## 2026-12-01` 记录（id 1362–1366，3 CVE + 2 栏目）。
- 按任务规则「同日防重」直接跳过，未检索情报、未新增文章、未改 backlog、未构建、未提交推送。
- 仓库 HEAD 为 1aa6ef8，工作区干净；manifest 共 366 篇、最大 id 1366、tagGroups 存在；台账记录的最大 id 为 1366。

## 2026-12-01（当日再次触发·内容去重后增稿）
- 按本次任务规则不按日期跳过，仅做内容去重（3 CVE + 2 选题均与 manifest 293 个历史 CVE 及台账无重复）。
- 新增 id 1367–1371：3 篇 CVE（CVE-2026-133555 Elixir db_connection RCE / CVE-2026-138085 ThingsBoard 越权 / CVE-2026-138331 Gopeed SSRF，覆盖运行时库、IoT 平台、Go 工具三个技术栈）+ 2 篇周二检测运营栏目（Linux auth.log/journald 排查、Sigma 规则编写入门）。
- 情报经 GitHub Advisory/仓库提交、NVD、VulDB、GitHub issue/PR、Corgea Research、VulnCheck 交叉验证；全部防御导向，含自查命令/检测规则/修复，无武器化 EXP。
- 构建后 manifest 共 371 篇，tagGroups 内容类型含 CVE分析/检测运营；冒烟测试 36 通过 / 0 失败。
- backlog 两条检测运营选题已标记 - [x]；去重台账已更新，下次从 id 1372 开始。

## 2026-12-02
- 不按日期跳过，仅做内容去重；新增 id 1372–1376（3 CVE + 2 周三「工具实战」栏目）。
- CVE：CVE-2026-140097（Vite dev server RCE）、CVE-2026-129995（mcp-ssh-manager 备份命令注入）、CVE-2026-108122（FreeIPA 全零 NT hash 认证绕过）；经 GitHub Advisory / CVE Program / NVD / 厂商公告与多家安全媒体交叉验证。
- 栏目：WAF 规则调优（误报处理与虚拟补丁）、Suricata IDS 部署与规则管理入门；backlog 两条已标记 - [x]。
- 全部防御/教学导向，含自查命令、检测规则与修复建议，无武器化 EXP；标签四段式，首标签为枚举值。
- 构建后 manifest 共 376 篇、最大 id 1376，tagGroups 含 CVE分析/工具实战；冒烟测试 36 通过 / 0 失败。
- 已提交 be00627 并推送 GitHub 与 Gitee 双远程，三处 HEAD 一致，工作区干净。
- 去重台账 `.workbuddy-ai/memory/automations/daily-cve-articles.md` 已更新，下次从 id 1377 开始。

## 2026-12-02（当日再次触发·内容去重后增稿）
- 按规则不因当天已跑过而跳过，仅做内容去重；新增 id 1377–1381（3 CVE + 2 周三「工具实战」栏目），与 manifest 376 篇历史及台账无重复。
- CVE：CVE-2026-61500（Rejetto HFS 弱 PRNG 会话伪造，CISA KEV）、CVE-2026-98232（usb2shell Linux 内核 SCSI CDL 越界写）、CVE-2026-137199（cross-spawn Windows 批处理命令注入），覆盖 Web 文件服务器、内核/USB、Node.js 工具链三个技术栈。
- 栏目：EDR 告警调查：从一条可疑进程告警开始的溯源；OWASP ZAP 自动化扫描与 API 集成：从零跑通一次基线扫描。backlog 两条已标记 - [x]。
- 全部防御/教学导向，含自查命令、检测规则与修复建议，无武器化 EXP；标签四段式，首标签为枚举值。
- 情报来源含 GitHub Advisory（GHSA-ghv9-86vm-4v8m）、NVD、CISA KEV、VulnCheck、Drivesec 官方门户与上游内核修复提交。
- 构建后 manifest 共 381 篇、最大 id 1381，tagGroups 含 CVE分析/工具实战；冒烟测试 36 通过 / 0 失败。
- 已提交 5905cc4 并推送 GitHub 与 Gitee 双远程，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 id 1382 开始。

## 2026-12-02（第三次触发·内容去重后增稿）
- 按规则不因当天已跑过而跳过，仅做内容去重；新增 id 1382–1386（3 CVE + 2 周三「工具实战」栏目），与 manifest 381 篇历史及台账无重复。
- CVE：CVE-2026-140409（ZITADEL Login V2 未授权内部函数调用/账户接管）、CVE-2026-140348（PraisonAI aiui 认证中间件只守 /api/ 前缀绕过）、CVE-2026-139877（mysql2 NO_BACKSLASH_ESCAPES 下参数化查询 SQL 注入），覆盖身份认证/IAM、AI Agent 框架、Node.js 数据库驱动三个技术栈。
- 栏目：SIEM 告警调查标准流程（SOP）；密码学工程实践：对称加密、非对称加密与哈希的正确用法。backlog 两条已标记 - [x]。
- 情报来源含 GitHub Advisory（GHSA-mc75-f6mm-2949 / GHSA-vg5j-vf6h-586m、GHSA-2v5m-57pq-r9j3、GHSA-f763-mv98-7rv9）、NVD、CVE Program、VulnCheck、厂商公告与 mysql2 修复提交 ef0dfa4/PR #4684。
- 全部防御/教学导向，含自查命令、检测规则与修复建议，无武器化 EXP；标签四段式，首标签为枚举值。
- 构建后 manifest 共 386 篇、最大 id 1386，tagGroups 含 CVE分析/工具实战；冒烟测试 36 通过 / 0 失败。
- 已提交 d4107d6 并推送 GitHub 与 Gitee 双远程，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 id 1387 开始。

## 2026-12-04
- 按规则不因当天已触发而跳过，仅做内容去重；新增 id 1387–1391（3 CVE + 2 周五「应急响应案例」栏目），与 manifest 386 篇历史及台账无重复。
- CVE：CVE-2026-13136（Synology MailPlus Server 未授权任意文件读写，CVSS 3.1 10.0）、CVE-2026-115550（IBM Langflow OSS AST 过滤器绕过沙箱逃逸 RCE，CVSS 3.1 9.9）、CVE-2026-125160（TYPO3 CMS 表单上传路径泄露，CISA KEV，厂商确认在野），覆盖 NAS/网络设备、AI 编排平台、Web/CMS 三个技术栈。
- 栏目：Webshell 入侵的排查与清理 / 服务器异常外联的溯源与阻断（backlog ⑤ 两条已标记 - [x]）。
- 情报来源含 GitHub Advisory（GHSA-73mg-prh6-36jg、GHSA-8qpj-27x8-pwpq）、GitHub 公开情报仓库 cve-sentinel、Synology/IBM/TYPO3 厂商公告、CISA KEV、NVD 等；全部防御/教学导向，含自查命令、检测规则与授权声明，无武器化 EXP。
- 构建后 manifest 共 391 篇、最大 id 1391，tagGroups 含 CVE分析/应急响应；冒烟测试 36 通过 / 0 失败。
- 已提交 5a92a64（增稿）与 322f851（台账），GitHub 与 Gitee 双远程均推送成功，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 id 1392 开始。

## 2026-12-04（当日再次触发·内容去重后增稿）
- 按规则不因当天已触发而跳过，仅做内容去重；新增 id 1392–1396（3 CVE + 2 周五「应急响应案例」栏目），与 manifest 391 篇/308 个历史 CVE 及台账无重复。
- CVE：CVE-2026-125615（Movable Type mt-wizard.cgi 未授权命令注入 RCE，Web/CMS）、CVE-2026-127148（CODESYS Control 在线服务越界写未授权 RCE，工控/OT）、CVE-2026-119150（Elasticsearch phrase suggester 递归栈溢出 DoS，中间件）。
- 栏目：勒索病毒应急处置与解密可能性评估 / 钓鱼邮件导致账号失陷的处置（backlog ⑤ 两条已标记 - [x]）。
- 情报来源含 GitHub Advisory、GitHub 公开 PoC 索引仓库、厂商公告（Movable Type / Elastic / CERT@VDE）、JVN、JPCERT/CC、NVD 等；全部防御/教学导向，无武器化 EXP。
- 构建后 manifest 共 396 篇、最大 id 1396，tagGroups 含 CVE分析/应急响应；冒烟测试 36 通过 / 0 失败。
- 已提交 11b80d4（增稿）与 46801e6（台账），GitHub 与 Gitee 双远程均推送成功，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 id 1397 开始。

## 2026-12-04（第三次触发·内容去重后增稿）
- 按规则不因当天已触发而跳过，仅做内容去重；新增 id 1397–1401（3 CVE + 2 周五「应急响应案例」栏目），与 manifest 396 篇/311 个历史 CVE 及台账无重复。
- CVE：CVE-2026-144292（DOMPurify SAFE_FOR_TEMPLATES 绕过 XSS，前端库）、CVE-2026-128050（Mirth Connect 等默认凭据→通道脚本执行，医疗集成中间件）、CVE-2026-108044（Weidmueller u-link VPN-Client 提权路由服务未鉴权流量劫持，工业 VPN/网络设备）。
- 栏目：数据库被拖库的取证与加固 / 云服务器被植入后门的完整排查（backlog ⑤ 两条已标记 - [x]）。
- 情报来源含 GitHub Advisory（GHSA-hrxw-jjj6-2g2j）、CISA ICSMA-26-335-01、CERT@VDE VDE-2026-120、NVD/EUVD 等交叉验证；全部防御导向，无武器化 EXP。
- 构建后 manifest 共 401 篇、最大 id 1401，tagGroups「内容类型」含 CVE分析/应急响应；冒烟测试 36 通过 / 0 失败。
- 已提交 3d18495，GitHub 与 Gitee 双远程均推送成功，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 id 1402 开始。

## 2026-12-05
- 按规则不因当天已触发而跳过，仅做内容去重；新增 id 1402–1406（3 CVE + 2 周六自由选题栏目），与 manifest 401 篇/314 个历史 CVE 及台账无重复。
- CVE：CVE-2026-140406（Ghost 并发绕过暴力破解防护，Web/CMS）、CVE-2026-123910（ESXi I/O Filter 堆越界写 RCE，虚拟化）、CVE-2026-140422（ARTEX 首启接口未鉴权管理员接管，AI 工具链）。
- 栏目：「Prompt 注入全解二：间接注入（网页/文档藏指令）」标签 AI安全；「告警降噪二：告警聚合与攻击链合并」标签 检测运营；backlog 对应两条已标记 - [x]。
- 情报来源含 GitHub Advisory、厂商 GitHub 安全公告与修复 PR/提交、NVD、Broadcom VMSA-2026-0011、国家资通安全研究院预警；全部防御/教学导向，含自查命令、检测规则、修复与授权声明，无武器化 EXP。
- 构建后 manifest 共 406 篇、最大 id 1406，tagGroups 内容类型含 CVE分析/AI安全/检测运营；冒烟测试 36 通过 / 0 失败（Python 示例已做语法校验）。
- 已提交 3691245 并推送 GitHub 与 Gitee 双远程，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 id 1407 开始。

## 2026-12-05（当日再次触发·内容去重后增稿）
- 按规则不因当天已触发而跳过，仅做内容去重；新增 id 1407–1411（3 CVE + 2 周六自由选题栏目），与 manifest 406 篇/317 个历史 CVE 及台账无重复。
- CVE：CVE-2026-135458（GHES Git LFS 校验路径穿越 SSRF）、CVE-2026-65840（Fider 多租户验证密钥跨租户账户接管）、CVE-2026-65429（Nokia SR Linux SPIFFE-ID JSON-RPC 认证绕过），覆盖 DevOps 平台、Web/多租户应用、网络设备三个技术栈。
- 栏目：文件包含入门 LFI/RFI（漏洞原理）、告警降噪三风险打分模型（检测运营）；backlog 两条已标记 - [x]。
- 情报来源含 NVD、GitHub 官方发行说明、GitHub Advisory（GHSA-vxjw-gv4f-vq58）、Nokia 官方公告，并检索 GitHub 公开 PoC 索引仓库；全部防御/教学导向，无武器化 EXP。
- 构建后 manifest 共 411 篇、最大 id 1411，tagGroups 含 CVE分析/漏洞原理/检测运营；Python 示例语法校验通过；冒烟测试 36 通过 / 0 失败。
- 去重台账已更新，下次从 id 1412 开始。

## 2026-12-06
- 不按日期跳过，仅做内容去重；周日自由选题；新增 id 1412–1416（3 CVE + 2 栏目），与 manifest 411 篇/320 个历史 CVE 及台账无重复。
- CVE：CVE-2026-139934（Azure APIM Classic 未授权管理操作，CISA KEV）、CVE-2026-137289（HPE COP API 不安全反序列化认证绕过，GHSA-9mwf-jxpr-w34m）、CVE-2026-142650（Laravel PostgreSQL JSON 路径未转义 SQLi，GHSA-hmj2-jgmw-v4m4）。
- 栏目：如何验证你的 WAF 真的生效：十个测试用例（工具实战）；云上日志分析：AWS CloudTrail 与 Azure Activity Log（检测运营）。backlog 两条已标记 - [x]。
- 情报来源含 GitHub Advisory / laravel/framework 官方公告与修复 PR、NVD、HPE HPESBNW05189、MSRC/CISA KEV 转述与安全厂商分析。全部防御导向，含自查命令/检测规则/修复与授权声明，无武器化 EXP。
- 构建后 manifest 共 416 篇、最大 id 1416，tagGroups 含 CVE分析/工具实战/检测运营；冒烟测试 36 通过 / 0 失败。
- 已提交 b5aed7a 并推送 GitHub 与 Gitee 双远程，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 id 1417 开始。

## 2026-12-07
- 按规则不因当天已触发而跳过，仅做内容去重；周一栏目轮换（漏洞技术深度 / 漏洞原理）；新增 id 1417–1421（3 CVE + 2 栏目），与 manifest 416 篇/323 个历史 CVE 及台账无重复。
- CVE：CVE-2026-68548（Algernon 大小写不敏感授权绕过，9.4，GHSA-vm84-8c4p-64hx）、CVE-2026-77398（LabelU ORDER BY SQLi，6.5，GHSA-fr7r-f538-v56h）、CVE-2026-129107（METTLER TOLEDO pH 计硬编码凭据，9.8，VDE-2026-172），覆盖 Go Web 服务器、Python AI 数据标注平台、实验室/工控设备三个技术栈。
- 栏目：SSRF 从原理到云元数据（漏洞原理）/ JWT 常见攻击面：none 算法、密钥混淆与弱密钥（漏洞原理）；backlog 两条已标记 - [x]。
- 情报来源含 GitHub Advisory、厂商官方公告与修复提交、GitLab Advisory、NVD、CERT@VDE、Tenable 等；全部防御/教学导向，含自查命令、检测规则、修复与授权声明，无武器化 EXP。
- 构建后 manifest 共 421 篇、最大 id 1421，tagGroups 内容类型含 CVE分析/漏洞原理；冒烟测试 36 通过 / 0 失败。
- 已提交 c610a0c 并推送 GitHub 与 Gitee 双远程，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 id 1422 开始。

## 2026-12-07（当日再次触发·内容去重后增稿）
- 不按日期跳过，仅做内容去重；周一栏目轮换（漏洞技术深度 / 漏洞原理）；新增 id 1422–1426（3 CVE + 2 栏目），与 manifest 421 篇及台账无重复。
- CVE：CVE-2026-76092（Docker MCP Gateway 容器模式未认证，CVSS 4.0 9.2）、CVE-2026-59378（Spring Boot Actuator/Jersey 路径重叠认证绕过，CVSS 3.1 8.2）、CVE-2026-129715（phpMiniAdmin 隐式类型转换认证绕过，CVSS 4.0 9.5），覆盖 AI 工具链/容器、Java 框架、PHP 数据库管理工具三个技术栈。
- 栏目：XXE 漏洞：从任意文件读取到 SSRF 打内网的防御视角 / OAuth2 授权码流程的三大经典漏洞：state 缺失、redirect_uri 失控与 PKCE 缺席；backlog 两条已标记 - [x]。
- 情报经 CVE Program、GitHub Advisory（GHSA-g879-4j4f-6vj7、GHSA-9m37-9wc3-36wj、GHSA-cxfv-gxq5-fcqw）、厂商公告/仓库修复提交与 NVD 交叉验证；全部防御/教学导向，含自查命令、检测规则、修复与授权声明，无武器化 EXP。
- 构建后 manifest 共 426 篇、最大 id 1426，tagGroups 内容类型含 CVE分析/漏洞原理；冒烟测试 36 通过 / 0 失败。
- 已提交 9fc6af6 并推送 GitHub 与 Gitee 双远程，工作区干净；去重台账已更新，下次从 id 1427 开始。

## 2026-12-08
- 按规则不因当天已触发而跳过，仅做内容去重；周二栏目轮换（检测与运营 / 检测运营）；新增 id 1427–1431（3 CVE + 2 栏目），与 manifest 426 篇及台账无重复。
- CVE：CVE-2026-145650（pnpm GVS 路径穿越，CVSS 4.0 10.0）、CVE-2026-59398（Spring 参数化内容协商无界缓存 DoS，CVSS 3.1 5.3）、CVE-2026-145654（Obot anonymous 用户名跳过 MCP 授权，CVSS 4.0 9.3），覆盖 Node.js 包管理器、Java Web 框架、AI/MCP 平台三个技术栈；经 cve.org / NVD / GitHub Advisory / 厂商公告交叉验证。
- 栏目：告警降噪四：抑制规则与误报白名单的落地 / Suricata 规则实战：为一条 CVE 写出可上线的检测规则；backlog 两条已标记 - [x]。
- 全部防御/教学导向，含自查命令、检测规则与修复建议，无武器化 EXP；Python 示例语法校验通过。
- 构建后 manifest 共 431 篇、最大 id 1431，tagGroups 含 CVE分析/检测运营；冒烟测试 36 通过 / 0 失败。
- 去重台账已更新，下次从 id 1432 开始。

## 2026-12-09
- 按规则不因当天已触发而跳过，仅做内容去重；周三栏目轮换（工具与实战 / 工具实战）；新增 id 1432–1436（3 CVE + 2 栏目），与 manifest 431 篇及台账无重复。
- CVE：CVE-2026-145810（NebulaGraph metad 用户管理 RPC 缺少认证）、CVE-2026-147502（NFS-Ganesha SETACL 堆溢出）、CVE-2026-137187（mcp-gitlab 项目白名单 fail-open），覆盖图数据库、网络文件存储/中间件、AI/MCP 工具链三个技术栈。
- 栏目：Burp Suite 进阶一（宏与会话处理）/ 进阶二（Intruder payload 构造技巧），backlog ③ 两条已标记 - [x]。
- 情报来源含 GitHub Advisory（GHSA-5xhm-p3jx-2fmc）、cve.org/NVD、VulnCheck、NFS-Ganesha 上游 Gerrit/GitHub 源码，全部防御/教学导向，无武器化 EXP。
- 构建后 manifest 共 436 篇、最大 id 1436，tagGroups 内容类型含 CVE分析/工具实战；冒烟测试 36 通过 / 0 失败。
- 已提交 029a7e5，GitHub 与 Gitee 双远程均推送成功，三处 HEAD 一致，工作区干净；去重台账已更新，下次从 id 1437 开始。

## 2026-12-09（当日再次触发·内容去重后增稿）
- 不按日期跳过，仅内容去重；周三栏目轮换（工具与实战 / 工具实战）；新增 id 1437–1441（3 CVE + 2 栏目），与 manifest 436 篇及台账无重复。
- CVE：CVE-2026-126714（PHP phpAfterShell 文件型 session 非原子写反序列化 RCE，CVSS 4.0 9.2）、CVE-2026-142005（Wren:AM 旧版 JATO 未授权 Java 反序列化 RCE，CVSS 3.1 9.8）、CVE-2026-121835（IBM AIX/VIOS OS 命令注入 RCE，CVSS 3.1 9.8），覆盖 PHP 运行时、Java IAM、Unix 操作系统三个技术栈。
- 栏目：sqlmap 实战参数速查与误报规避 / 用 Docker 搭建漏洞靶场：vulhub 使用指南与网络隔离实践（backlog ③ 两条已标记 - [x]）。
- 情报经 GitHub Advisory、IBM 官方公告、NVD/CVE Program、PHP 官方安全更新、DepthFirst 研究交叉验证；全部防御/教学导向，无武器化 EXP。
- 构建后 manifest 共 441 篇，tagGroups 内容类型含 CVE分析/工具实战；冒烟测试 36 通过 / 0 失败。
- 已提交 312afc9，GitHub 与 Gitee 双远程均推送成功，三处 HEAD 一致，工作区干净；去重台账已更新，下次从 1442 开始。

## 2026-12-10
- 不按日期跳过，仅做内容去重；周四栏目轮换（AI 安全 / AI安全）；新增 id 1442–1446（3 CVE + 2 栏目），与 manifest 441 篇及台账无重复。
- CVE：CVE-2026-96784（MaxKey passkey 预认证管理员接管，GHSA-q2xr-792r-2r22）、CVE-2026-140281（GPT-SoVITS /set_model 不安全反序列化 RCE，VulnCheck）、CVE-2026-140102（http-proxy-middleware Upgrade+RST 网关崩溃 DoS，GHSA-hvp5-3mrg-q5hg）；覆盖 IAM/AI-ML/Node.js 中间件三个技术栈。
- 栏目：Prompt 注入全解三：多轮对话与编码绕过 / RAG 知识库投毒：让 AI 检索到恶意内容（backlog ④ 两条已标记 - [x]）。
- CubeCart 6.8.7 因无 CVE 编号被排除，避免编造编号。
- 全部防御/教学导向，含自查命令、检测规则、修复与授权声明，无武器化 EXP；Python/JS 示例语法校验通过。
- 构建后 manifest 共 446 篇、最大 id 1446，tagGroups 含 CVE分析(354)/AI安全(7)；冒烟测试 36 通过 / 0 失败。
- 去重台账已更新，下次从 1447 开始。

## 2026-12-11
- 不因当天已触发而跳过，仅做内容去重；周五栏目轮换（应急响应案例 / 应急响应）；新增 id 1447–1451（3 CVE + 2 栏目），与 manifest 446 篇历史及台账无重复。
- CVE：CVE-2026-142748（NemesIIS，.NET Framework 经典 ASP.NET 未授权 RCE，CISA KEV）、CVE-2026-135389（Pion DTLS 会话缓存认证绕过，GHSA-hhpj-h56m-9f2p）、CVE-2026-146998（MISP simdjson_plus 越界写 RCE），覆盖 Web 服务器运行时 / Go 网络加密库 / 威胁情报平台三个技术栈。
- 栏目：一次供应链投毒事件的应急响应 / 日志被清除后的痕迹恢复（backlog ⑤ 两条已标记 - [x]）。
- 情报经 GitHub Advisory、CISA/KEV、MSRC、CNVD、NVD、Tenable、CCB Belgium 等交叉验证；全部防御/教学导向，含自查命令/检测规则/修复与授权声明，无武器化 EXP。
- 构建后 manifest 共 451 篇、最大 id 1451，tagGroups 含 CVE分析(357)/应急响应(32)；冒烟测试 36 通过 / 0 失败。
- 去重台账已更新，下次从 1452 开始。

## 2026-12-13
- 按规则不因当天已触发而跳过，仅做内容去重；周日自由选题；新增 id 1452–1456（3 CVE + 2 栏目），与 manifest 451 篇/344 个历史 CVE 及台账无重复。
- CVE：CVE-2026-150682（Incus 受限 TLS 证书授权绕过，虚拟化）、CVE-2026-114771（Hitachi Advanced Database 认证绕过，数据库）、CVE-2026-133995（LM Studio MCP 工具 schema 代码注入 RCE，AI 工具链）；经 GitHub Advisory / 厂商公告 / ZDI / NVD 交叉验证。
- 栏目：YARA 规则在恶意样本识别中的应用（检测运营）、大模型越狱手法与防护机制的原理（AI安全）；backlog ② ④ 两条已标记 - [x]。自由选题轮换，栏目标签为 检测运营 / AI安全。
- 全部防御/教学导向，含自查命令、检测规则、修复建议与授权声明，无武器化 EXP；标签四段式，Python 示例语法校验通过。
- 构建后 manifest 共 456 篇、最大 id 1456，tagGroups 内容类型含 CVE分析/检测运营/AI安全；冒烟测试 36 通过 / 0 失败。
- 已提交 78f70d0（增稿）与 7eaa31f（台账），GitHub 与 Gitee 双远程均首次推送成功，三处 HEAD 一致，工作区干净。
- 去重台账已更新，下次从 1457 开始。

## 2026-12-13（当日再次触发·内容去重后增稿）
- 不因当天已触发而跳过，仅做内容去重；周日自由选题；新增 id 1457–1461（3 CVE + 2 栏目），与 manifest 456 篇/347 个历史 CVE 及台账无重复。
- CVE：CVE-2026-145359（MCPJungle `/init` 未授权初始化 RCE，CVSS 4.0 9.2，GHSA-cmc5-fj2v-47vr）、CVE-2026-139922（.NET MsQuic 接收路径 UAF，CVSS 3.1 8.1，GHSA-g8h8-gjm6-rcx9）、CVE-2026-141170（Magnolia CMS FreeMarker SSTI 未授权 RCE，CVSS 3.1 9.8，ENISA EUVD-2026-153848），覆盖 AI/MCP 工具链、运行时/QUIC 协议栈、Web/CMS 三个技术栈。
- 栏目：MCP 与 Agent 工具链安全：权限过大与工具投毒（AI安全）/ 威胁狩猎实战：用查询发现隐藏的横向移动（检测运营）；backlog ④ ② 两条已标记 - [x]。
- 情报含 GitHub Advisory（必需来源）、VulnCheck、NVD、MSRC、ENISA EUVD、厂商发行说明与公开 PoC 仓库；全部防御/教学导向，含自查命令、检测规则、修复与授权声明，无武器化 EXP。
- 构建后 manifest 共 461 篇、最大 id 1461，tagGroups 含 CVE分析/AI安全/检测运营；Python 示例语法校验通过；冒烟测试 36 通过 / 0 失败。
- 已提交 dc4a776（增稿），GitHub 与 Gitee 双远程首次推送即成功，三处 HEAD 一致，工作区干净；台账 `.workbuddy-ai/memory/automations/daily-cve-articles.md` 已更新，下次从 1462 开始。

## 2026-12-14
- 按规则不因当天已触发而跳过，仅做内容去重；周一栏目轮换（漏洞技术深度 / 漏洞原理）；新增 id 1462–1466（3 CVE + 2 栏目），与 manifest 461 篇/351 个历史 CVE 及台账无重复。
- CVE：CVE-2026-93415（HAProxy OpenManager 脚本模板越权投毒致节点 root RCE）、CVE-2026-141353（NASA Trick 仿真 variable server 未认证 RCE）、CVE-2026-144665（Supabase Studio 表编辑器过滤器 SQL 注入）；经 GitHub Advisory（GHSA-7rhv-c5pc-69r8 / GHSA-jqq7-cwx5-2gf9 / GHSA-q7jx-87x5-376f，必需来源）、NVD、厂商上游 PR/commit 交叉验证，覆盖负载均衡管理平台、科研仿真运行时、数据库开发工具三个技术栈。
- 栏目：文件包含进阶（日志投毒/Session 包含/截断绕过）、CRLF 注入与 HTTP 请求走私的原理差异，均取自 backlog ① 漏洞技术深度，两条已标记 - [x]。
- 全部防御/教学导向，含自查命令、检测规则、修复建议与授权声明，无武器化 EXP；Python 示例语法校验通过；标签四段式，首标签为枚举值。
- 构建后 manifest 共 466 篇、最大 id 1466，tagGroups 内容类型含 CVE分析(366)/漏洞原理(27)；冒烟测试 36 通过 / 0 失败。
- 已提交 9ab7a44，GitHub 与 Gitee 双远程首次推送即成功，三处 HEAD 一致，工作区干净。
- 去重台账 `.workbuddy-ai/memory/automations/daily-cve-articles.md` 已更新，下次从 1467 开始。

## 2026-12-15
- 按规则不因当天已触发而跳过，仅做内容去重；周二栏目轮换（检测与运营 / 检测运营）；新增 id 1467–1471（3 CVE + 2 栏目），与 manifest 466 篇/353 个历史 CVE 及台账无重复。
- CVE：CVE-2026-24224（NVIDIA CUDA-Quantum OS 命令注入，9.8，AI/量子开发平台）、CVE-2026-55756（Aerospike Lua UDF 沙箱逃逸 RCE，9.3，数据库）、CVE-2026-149213（Webmin/Usermin extauth CRLF 认证绕过，9.2，服务器管理面板）。
- 栏目：ATT&CK 战术映射：把告警翻译成攻击链 / ELK Stack 搭建安全日志分析平台（backlog ② 两条已标记 - [x]）。
- 情报来源含 GitHub Advisory（GHSA-4x7v-43rq-2jq6、GHSA-6xcw-p55g-prjw）、GitHub 公开研究仓库、厂商公告与 NVD；全部防御/教学导向，含自查命令、检测规则、修复与授权声明，无武器化 EXP；Python 示例语法校验通过。
- 构建后 manifest 共 471 篇、最大 id 1471，tagGroups 含 CVE分析(369)/检测运营(28)；冒烟测试 36 通过 / 0 失败。

## 2026-12-16
- 按规则不因当天已触发而跳过，仅做内容去重；周三栏目轮换（工具与实战 / 工具实战）；新增 id 1472–1476（3 CVE + 2 栏目），与 manifest 471 篇/357 个历史 CVE 及台账无重复。
- CVE：CVE-2026-126124（Ivanti ITSM 反序列化未授权 RCE，CVSS 3.1 10.0，GHSA-4c65-v2g7-669x，企业 ITSM）、CVE-2026-144879（Payara 管理控制台 gadget EL 注入 RCE，9.6，GHSA-782q-j36f-f24v，Java 应用服务器）、CVE-2026-149408（Dockhand ≤1.0.58 备份 helper 镜像越权致宿主机 RCE，CVSS 4.0 9.0，GHSA-v84w-wfwr-xv8p，容器管理面板）；三个技术栈互不相同。
- 栏目：Nmap 在授权测试中的高级用法 / 靶机网络隔离：用 VirtualBox-VMware 搭建安全实验环境（backlog ③ 两条已标记 - [x]）。
- 情报来源含 GitHub Advisory（GHSA-4c65-v2g7-669x、GHSA-782q-j36f-f24v、GHSA-xmf7-82qw-4rgv）、NVD、CVE Program、VulnCheck、Ivanti/Payara 厂商公告与修复清单；全部防御/教学导向，含自查命令、检测规则、修复与授权声明，无武器化 EXP。
- 构建后 manifest 共 476 篇、最大 id 1476，tagGroups 内容类型含 CVE分析(372)/工具实战(23)；冒烟测试 36 通过 / 0 失败。
- 已提交 f8461db（增稿）与 19ec442（台账），GitHub 与 Gitee 双远程均推送成功，三处 HEAD 一致，工作区干净。台账 `.workbuddy-ai/memory/automations/daily-cve-articles.md` 已更新，下次从 id 1477 开始。

## 2026-12-17
- 按规则不因当天已触发而跳过，仅做内容去重；周四栏目轮换（AI 安全 / AI安全）；新增 id 1477–1481（3 CVE + 2 栏目），与 manifest 476 篇/361 个历史 CVE 及台账无重复。
- CVE：CVE-2026-95858（CircleCI MCP Server 共享令牌模式 Host/Origin 绕过未认证远程调用，CVSS 4.0 9.0，GHSA-xv5j-cwgj-22r4）、CVE-2026-118158（Exchange Server UAF 未授权 RCE，CVSS 3.1 9.8）、CVE-2026-130175（Snipe-IT FMCS 租户隔离绕过，CVSS 3.1 8.5，GHSA-8hq6-r8cw-gqwh），覆盖 AI/CI 工具链、邮件中间件、PHP Web 应用三个技术栈。
- 栏目：恶意 MCP Server 的识别与隔离 / 模型供应链安全：模型投毒与后门触发词（backlog ④ 两条已标记 - [x]）。
- 情报来源含 GitHub Advisory（必需来源）、NVD、CVE Program、厂商 PR/commit、MSRC、研究博客；全部防御/教学导向，含自查命令/检测规则/修复/授权声明，无武器化 EXP；Python 示例语法校验 5 块通过。
- 构建后 manifest 共 481 篇、最大 id 1481，tagGroups 含 CVE分析(375)/AI安全(11)；冒烟测试 36 通过 / 0 失败。
- 已提交 5f1d2f5（增稿）与 76f263d（台账），GitHub 与 Gitee 双远程均首次推送成功，三处 HEAD 一致，工作区干净。台账已更新，下次从 id 1482 开始。

## 2026-12-19
- 按规则不因当天已触发而跳过，仅做内容去重；周六自由选题；新增 id 1482–1486（3 CVE + 2 栏目），与 manifest 481 篇基线历史及台账无重复，三 CVE 互不重复。
- 发现工作区遗留 5 篇本应今日交付的文章（1482–1486）已写好并构建但未记台账/未提交；经核验质量与去重后，作为本轮产出收尾。
- CVE：CVE-2026-75789（Pandora ITSM 文件上传任意写未认证 RCE，v4.0 9.2，GHSA-3gp9-cgx6-2g5h）、CVE-2026-131524（Cisco ASA/FTD VPN Web Server 堆溢出 root RCE，10.0，CISA KEV 在野，cisco-sa-asaftd-vpn-rce-r4rHZ4QV）、CVE-2026-130807（Apache httpd mod_ssl HTTP/2 UAF，9.8，GHSA-px78-mw3v-849r），覆盖 Web/ITSM、边界网络设备、Web 服务器三个技术栈。
- 栏目：模型窃取与成员推断攻击的原理（AI安全）/ Splunk SPL 安全分析常用语句速查（检测运营），backlog ④ ② 两条已标记 - [x]。
- 情报含 GitHub Advisory（必需来源）、Cisco 官方公告、CVE.org、NVD、CISA KEV、Apache oss-security 及多家安全厂商交叉验证；3 个 CVE 均经 WebSearch 实时核实为真实编号；全部防御/教学导向，无武器化 EXP。
- 构建后 manifest 共 486 篇、最大 id 1486，tagGroups 内容类型含 CVE分析/检测运营/AI安全；冒烟测试 36 通过 / 0 失败。
- 已提交并推送 GitHub 与 Gitee 双远程。台账已更新，下次从 id 1487 开始。

## 2026-12-21
- 按规则不因当天已触发而跳过，仅做内容去重；周一栏目轮换（漏洞技术深度 / 漏洞原理）；新增 id 1487–1491（3 CVE + 2 栏目），与 manifest 486 篇/366 个历史 CVE 及台账无重复，三 CVE 互不重复。
- CVE：CVE-2026-143945（Node.js 26.x V8 JSON.parse UAF，CVSS 3.0 9.8，GHSA-x786-6gw9-p85p，修复 26.15.1）、CVE-2026-130526（Adobe ColdFusion XXE 任意代码执行，CVSS 3.1 10.0，APSB26-192，修复 CF2025 U15/CF2023 U27）、CVE-2026-138348（Apache Pinot 时序反序列化/Groovy RCE，CVSS 3.1 8.8，修复 1.6.1），覆盖运行时/Web应用服务器/数据库三个技术栈。
- 栏目：反序列化一 PHP __wakeup 绕过与 POP 链 / 反序列化二 Java CommonsCollections gadget 链（均取自 backlog ① 漏洞技术深度，标签「漏洞原理」，两条已标记 - [x]）。
- 情报来源含 GitHub Advisory（必需来源）、NVD、cve.org、Adobe/Apache/Node.js 官方公告与修复提交，交叉验证；全部防御/教学导向，含自查命令、检测规则、修复与授权声明，无武器化 EXP。
- 构建后 manifest 共 491 篇、最大 id 1491，tagGroups 内容类型含 CVE分析(381)/漏洞原理(29)；冒烟测试 36 通过 / 0 失败。
- 已提交 68049f9，GitHub 与 Gitee 双远程首次推送即成功，三处 HEAD 一致，工作区干净。台账 `.workbuddy-ai/memory/automations/daily-cve-articles.md` 已更新，下次从 1492 开始。

## 2026-12-23
- 按规则不因当天已触发而跳过，仅做内容去重；周三栏目轮换（工具与实战 / 工具实战）；新增 id 1492–1496（3 CVE + 2 栏目），与 manifest 491 篇/372 个历史 CVE 及台账无重复，三 CVE 互不重复。
- CVE：CVE-2026-127507（Oracle Database XDB 预认证 RCE，CVSS 3.1 9.8，GHSA-vq44-xm2j-h6g2，Oracle24Shell，数据库）、CVE-2026-122002（Kong Mesh 全局控制面 KDS 授权缺失签发管理员令牌，CVSS 4.0 9.3，GHSA-87wf-9jvx-vgfp，云基础设施/服务网格）、CVE-2026-121844（Quarkus 路径规范化分歧授权绕过，CVSS 3.1 9.1，GHSA-35q5-8wj7-cjg7，Java 框架/中间件）。
- 栏目：自建 AD 域环境用于授权安全学习：隔离部署与防御基线核查 / Metasploit 基础：payload 与会话管理在授权测试中的规范与蓝队检测（backlog ③ 两条已标记 - [x]）。
- 情报来源含 GitHub Advisory（必需来源）、NVD、CVE Program、Oracle CSPUDEC2026、Kong Mesh Changelog、Red Hat RHSA/Bugzilla、Quarkus 官方博客、CERT Polska 233/2026 与公开 PoC 仓库索引；全部防御/教学导向，含自查命令、检测规则、修复与授权声明，无武器化 EXP。
- 构建后 manifest 共 496 篇、最大 id 1496，tagGroups 内容类型含 CVE分析(384)/工具实战(25)；冒烟测试 36 通过 / 0 失败。
- 已提交 d35d18e，GitHub 与 Gitee 双远程均首次推送成功，工作区干净。台账 `.workbuddy-ai/memory/automations/daily-cve-articles.md` 已更新，下次从 1497 开始。
