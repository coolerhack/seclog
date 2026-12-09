---
id: 1439
title: CVE-2026-121835：IBM AIX / PowerVM VIOS OS 命令注入远程执行（CVSS 9.8）
date: 2026-12-09
tags: [CVE分析, IBM AIX, 命令注入, 2026]
status: published
author: K4
cover: null
---

IBM 在 2026-11-30 发布的安全公告（node/7298611）中，一次性披露了影响 AIX 7.2/7.3 与 PowerVM VIOS 4.1 的 20 个漏洞。其中 CVE-2026-121835 最为严重：由于对 OS 命令中的特殊元素净化不当，远程攻击者可以在受影响系统上**执行任意命令**，CVSS v3.1 评为 9.8 Critical，且 IBM 明确表示没有变通方案（workaround: None）。这个漏洞落在 NIM（Network Install Manager）相关文件集 `bos.sysmgt.nim.client` / `bos.sysmgt.nim.master` 上——NIM 是企业批量部署/维护 AIX 的核心组件，暴露面值得认真对待。本文梳理成因、给出版本与 APAR 自查、检测规则以及修复路径。相关技术仅用于**授权环境下的防御验证**。

## 0x00 漏洞速览

| 项目 | 内容 |
| --- | --- |
| CVE 编号 | CVE-2026-121835 |
| 漏洞类型 | CWE-77 OS 命令注入（对命令特殊元素净化不当 → 任意命令执行） |
| CVSS | v3.1 9.8 Critical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`（IBM 评分） |
| 影响版本 | IBM AIX 7.2、7.3；PowerVM VIOS 4.1（需已应用公告列出的 SP/FP） |
| 修复版本 | 通过 APAR 修复：AIX 7.2.5 IJ60796（SP14，2026-12-04）；7.3.4 IJ60818（SP03，2027-02-17）；VIOS 4.1.2 IJ60818 等，详见正文 |
| 在野情况 | 截至披露日未见确认在野利用；CISA SSVC：exploitation=none known，technical impact=total；未入 KEV |
| 公开 PoC | 未见公开利用代码；漏洞细节来自 IBM 公告与 NVD/CVE.org |
| 前置条件 | 网络可达受影响 AIX/VIOS 上相关 NIM 服务；AV:N/PR:N，无需认证 |
| 主要参考 | IBM 安全公告 node/7298611、NVD、CVE Program、EUVD/BSI |

> 同一公告里还有第二个 9.8 的 CVE-2026-119106（NFS 客户端堆溢出，需重启），以及若干 7.x/8.x 的 NIM 相关漏洞。企业处置时建议整包升级，而不是只挑一个 CVE。

## 0x01 成因：把外部输入拼进 OS 命令

CWE-77 的本质是：程序把受外部影响的输入拼接进一条 shell 命令，却没有中和其中能改变命令语义的特殊字符（`;` `|` `&&` 反引号 `$()` 等）。当这条命令以应用/服务权限执行时，攻击者就能追加自己的命令。

在这个 CVE 里，IBM 的描述是“AIX could allow a remote attacker to execute arbitrary commands due to improper neutralization of special elements used in an OS command”，CVSS 向量 `AV:N/AC:L/PR:N/UI:N` 说明：可远程、无需认证、无需用户交互。受影响文件集是 `bos.sysmgt.nim.client` 与 `bos.sysmgt.nim.master`，指向 NIM 的主/客户端组件。NIM 承担远程安装、软件分发、维护级别升级等职责，本身涉及大量系统级操作与脚本调用——这类“管理面”组件一旦把网络输入拼进命令，后果就是 9.8。

由于 NIM 通常在可信管理网内运行，风险高低取决于你的网络分区：

- 若 NIM 服务只对隔离的管理网开放，实际暴露面受限，但仍应按公告修复；
- 若 NIM 相关端口对业务网甚至公网可达，属于高危，需立即收敛网络并排期修复。

工程教训有三条：

1. **管理组件也要防注入**。管理面往往权限更高，注入危害更大，不能因为“在内网”就放松输入校验。
2. **避免拼 shell 字符串**。用参数数组调用程序（`execve` 风格而非 `system`），并对输入做白名单校验。
3. **修复要以 APAR/SP 为准**。AIX 的修复不是“装个版本号”，而是按具体技术级别（TL/SP）匹配 APAR 与 interim fix。

## 0x02 可执行自查命令

以下命令均为只读盘点，针对你自己负责的 AIX/VIOS 系统（AIX 使用 ksh 与 AIX 专有命令）。

```bash
# 1) 确认系统版本与技术级别
oslevel -s                    # 如 7200-05-xx-xxxx 或 7300-0x-xx-xxxx
oslevel -r
instfix -i | grep AIX_ML      # 当前维护级别

# 2) 确认受影响文件集是否已安装及其级别
lslpp -l bos.sysmgt.nim.client bos.sysmgt.nim.master 2>/dev/null

# 3) 确认先决条件 SP/FP 是否已应用（修复要求先应用公告列出的 SP/FP）
#    AIX 7.2.5 需 SP13 → 修复后为 SP14；7.3.4 需 SP02 → 修复后 SP03
oslevel -s
lslpp -l bos.sysmgt.nim.client | tail -1

# 4) 检查是否已安装 CVE-2026-121835 对应 APAR（以实际 TL 为准）
#    7.2.5 → IJ60796；7.3.2 → IJ60797；7.3.3 → IJ60799；7.3.4 → IJ60818
#    VIOS 4.1.0 → IJ60797；4.1.1 → IJ60799；4.1.2 → IJ60818
instfix -i | grep -E 'IJ60796|IJ60797|IJ60799|IJ60818' || echo "未见对应 APAR"
# 已装 interim fix 列表
emgr -l 2>/dev/null | grep -iE 'IJ60796|IJ60797|IJ60799|IJ60818'

# 5) 盘点 NIM 相关网络监听（确认暴露面）
netstat -an | grep LISTEN | grep -E ':'(514|1058|1059|3569|3570)'|'
# 或从 /etc/services 查 NIM 端口
grep -iE 'nim|bootps|nimon' /etc/services | head -20

# 6) 确认 NIM 服务状态
lsitab -a 2>/dev/null | grep -iE 'nim|nimesis'
lssrc -a 2>/dev/null | grep -i nim
```

判定要点：

- 系统为 AIX 7.2/7.3 或 VIOS 4.1，且已安装 NIM 文件集 → 在影响范围；
- `instfix -i` / `emgr -l` 未见对应 APAR → 尚未修复；
- NIM 端口对非管理网开放 → 暴露面过大，先做网络收敛再排期修复。

## 0x03 检测规则

**主机层审计**：关注 NIM 服务进程派生异常子进程、以及 NIM 相关日志里的命令执行痕迹。

```bash
# 查看 NIM 主/客户端进程
ps -ef | grep -iE '[n]im|[n]imesis'

# 检索 NIM 日志中的异常命令串（分号/管道/反引号等 shell 元字符）
# 仅做字符串匹配，不执行
grep -rniE '(;|\|\||&&|`|\$\()' /var/log/nim* /var/adm/ras/nim* 2>/dev/null | head -30

# 审计近期的账户与计划任务变更（RCE 后常见持久化）
ls -lt /var/spool/cron/crontabs/ 2>/dev/null | head
grep -vE '^\s*#|^\s*$' /var/spool/cron/crontabs/root 2>/dev/null
```

**边界检测（Suricata 风格）**：对访问 NIM 相关端口的非管理网来源告警（只检测连接，不构造请求）。

```suricata
# $NIM_HOSTS 定义为你的 NIM 主机组，$MGMT_NETS 为管理网段
alert tcp any any -> $NIM_HOSTS any ( \
    msg:"LOCAL IBM AIX NIM port access from non-management source"; \
    flow:established,to_server; \
    sid:1000060; rev:1; \
    classtype:attempted-admin;)
```

在 `suricata.yaml` 里配合 `pass` 规则先放行 `$MGMT_NETS`，再让上面的 `alert` 命中其它来源。

**SIEM 检测思路（Sigma 风格）**：把“NIM 服务异常子进程”与“非管理网访问 NIM 端口”作为两条独立规则，任一条命中都值得人工复核。

## 0x04 修复与加固

1. **先做前置条件**：IBM 明确要求修复前必须已应用公告列出的 AIX Service Packs / VIOS Fix Packs。先确认当前 SP/FP，缺口先补齐。

2. **按技术级别匹配 APAR 与 interim fix**（以 CVE-2026-121835 对应的 OS Commands 组件为例）：

| 平台 | 级别 | APAR | 可用日期 | SP |
| --- | --- | --- | --- | --- |
| AIX | 7.2.5 | IJ60796 | 2026-12-04 | SP14 |
| AIX | 7.3.2 | IJ60797 | N/A | N/A |
| AIX | 7.3.3 | IJ60799 | N/A | N/A |
| AIX | 7.3.4 | IJ60818 | 2027-02-17 | SP03 |
| VIOS | 4.1.0 | IJ60797 | N/A | N/A |
| VIOS | 4.1.1 | IJ60799 | N/A | N/A |
| VIOS | 4.1.2 | IJ60818 | 2027-02-17 | 4.1.2.30 |

> 部分级别 APAR 尚在制作中（N/A），此类系统需依赖网络收敛作为过渡控制，并持续跟踪公告更新。

3. **下载并核验修复包**（IBM 官方 HTTPS 地址）：

```bash
# 下载总包（含签名与校验和）
# https://aix.software.ibm.com/aix/efixes/security/aix_vios_advisory2.tar
tar xvf aix_vios_advisory2.tar
cd aix_vios_advisory2
# OS Commands 组件修复包
tar xvf os-commands.tar
# 校验完整性（与公告中的 SHA256/SHA512 比对）
openssl dgst -sha256 IJ60796sdb.261109.epkg.Z
# 验证签名
openssl dgst -sha256 -verify pubkey_file -signature advisory_file.sig advisory_file
```

4. **预览并安装 interim fix**：

```bash
# 预览（不实际安装）
emgr -e ipkg_name -p
# 安装（os-commands 组件无需重启）
emgr -e IJ60796sdb.261109.epkg.Z -X
# 复核
emgr -l | grep -i IJ60796
```

> 注意公告 12-01 更新：OS Commands 的 `IJ60796sda.261109.epkg.Z` 已被 `IJ60796sdb.261109.epkg.Z` 替换（部分 LPAR 安装失败）。若原包安装失败，改用更新后的 ifix；已成功则无需操作。

5. **网络收敛（过渡控制）**：IBM 对此 CVE 无 workaround，但在补丁到位前，把 NIM 相关端口限制在管理网内、禁止公网/业务网访问，是降低实际风险的有效手段。

6. **整包升级建议**：由于同公告还有 CVE-2026-119106（9.8，NFS 客户端，需重启）等漏洞，建议按公告整体规划，而非只修单个 CVE。

## 0x05 官方与 GitHub 参考

- IBM 安全公告 node/7298611（含受影响版本、APAR、ifix 与校验和）：<https://www.ibm.com/support/pages/node/7298611>
- NVD 详情：<https://nvd.nist.gov/vuln/detail/CVE-2026-121835>
- CVE Program 记录：<https://www.cve.org/CVERecord?id=CVE-2026-121835>
- EUVD/BSI 关联条目与 CWE-77 说明：<https://intel.neosec.eu/en/cve/CVE-2026-121835>
- IBM 官方修复包下载：<https://aix.software.ibm.com/aix/efixes/security/aix_vios_advisory2.tar>

## 0x06 授权声明

本文所有自查命令、检测规则与加固建议，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、资产审计与安全加固。请勿对未授权的 AIX/VIOS 系统尝试命令注入、探测 NIM 服务或执行任何形式的利用行为。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
