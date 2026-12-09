---
id: 1437
title: CVE-2026-126714（phpAfterShell）：PHP 文件型会话写入被打断导致的反序列化 RCE
date: 2026-12-09
tags: [CVE分析, PHP, 反序列化, 2026]
status: published
author: K4
cover: null
---

PHP 的会话（session）默认是写进文件的：`session.save_handler=files`，数据落在 `session.save_path` 目录里。CVE-2026-126714（社区命名 phpAfterShell）正是出在这条最默认、最不被怀疑的路径上——更新会话时，PHP 先用 `pwrite()` 原地覆盖旧文件，再用 `ftruncate()` 截掉多余尾部，这两步不是原子的。如果写入中途被打断，session 文件里就会残留「新数据的开头 + 旧数据的尾巴」这种拼接内容；下一次 `session_start()` 反序列化这段混合数据时，原本只是普通字符串的字节可能被解释成序列化对象，若应用里恰好有可用的 gadget 链，就能走到远程代码执行。本文从成因讲起，给出版本自查、会话文件完整性检测与升级/缓解方案。相关技术仅用于**授权环境下的防御验证**。

## 0x00 漏洞速览

| 项目 | 内容 |
| --- | --- |
| CVE 编号 | CVE-2026-126714（phpAfterShell） |
| 漏洞类型 | CWE-367 TOCTOU 竞态 + CWE-662 同步不当，文件型 session 非原子写 → 反序列化 → RCE |
| CVSS | v4.0 9.2 Critical `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| 影响版本 | PHP 8.2 < 8.2.36；8.3.0–8.3.36；8.4.0–8.4.27；8.5.0–8.5.12（受影响代码可追溯至 4.1.0） |
| 修复版本 | 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13（8.6.0 已含修复）；8.1 及更早 EOL 分支无官方修复 |
| 在野情况 | 披露时未见确认在野利用；由 DepthFirst 于 2026-11-19 随 PHP 安全更新披露 |
| 公开 PoC | 完整「指定环境下 RCE 链」细节未公开；天融信等厂商已复现拼接文件导致的对象注入现象 |
| 前置条件 | 使用默认 `files` session 处理器 + 攻击者能影响 session 内容（如上传进度）+ 能打断写入时机 + 应用有合适 gadget 链 |
| 主要参考 | GitHub Advisory GHSA-fm2m-fjf5-v3cp（php/php-src）、PHP 官方安全公告、DepthFirst 研究 |

> 关键点：这不是“一个请求直接 RCE”。它需要攻击者可控 session 数据、精确的写入中断时机、以及应用层可用的反序列化 gadget 三者叠加，CVSS 才给了 9.2。但因为它落在 PHP 默认配置上，暴露面极广。

## 0x01 成因：一次“非原子”的会话写

### 正常写入流程

PHP 默认的 `files` 会话处理器把每个 session 存成一个文件（通常是 `sess_<SID>`）。请求结束时，PHP 把序列化后的会话数据写回这个文件：

1. `ps_files_write()` 拿到文件锁；
2. 用 `pwrite()` 把**新的序列化数据**从文件开头覆盖写入；
3. 用 `ftruncate()` 把文件末尾**旧的、更长的残留内容**截掉。

文件锁能保证没有并发的会话操作同时读写，但**锁不等于原子写**——它不保证步骤 2 和 3 之间不会被打断。

### 被打断时会发生什么

假设旧 session 数据是一段较长的字符串，新数据较短。如果在 `pwrite()` 覆盖了一部分新数据、但 `ftruncate()` 还没执行时进程被强制结束（例如线程模式下的内存限制失败、worker 被 `request_terminate_timeout` 杀掉），文件里就会留下：

```
[新数据的前 N 字节][旧数据的剩余尾部]
```

PHP 的 session 解码器会用反序列化机制恢复会话值。精心安排的新前缀长度字段，可以让旧数据里本来属于普通字符串的字节，被解析成**独立的 serialization 记录和一个对象**。下一次 `session_start()` 读到这个文件时，就会创建该对象并触发它的反序列化行为（如 `__wakeup` / `__destruct`）。

### 攻击者如何制造这两个条件

- **影响 session 内容**：默认开启的 `session.upload_progress.enabled` 提供了一条现成路径——multipart 上传时，PHP 会在目标脚本执行前就写入上传进度并重写 session 文件。此外，任何“把大段用户可控字符串存进 session”的应用代码也能做到。
- **打断写入时机**：线程化 PHP 构建中，另一线程的内存限制失败会终止进程；运维侧过于激进的 `pm.max_requests` / `request_terminate_timeout` 也会增加 worker 在写入中途被杀的概率。

DepthFirst 进一步指出，他们借由 PHP 原生类中一个尚未公开的内存破坏问题，在没有应用层 gadget 的情况下也做到了代码执行——这部分细节未公开，是否能被 11-19 的更新完整覆盖，Cloudflare 的分析表示无法完全确认。

### 工程教训

1. **文件覆盖写要先截断**：修复方式就是写之前先把文件截为 0，截断失败就中止写入——让“半新半旧”的文件不再可能出现。
2. **会话里少放不可信数据**：只存标量（字符串、数字），能显著降低出现可用 gadget 的概率。
3. **非文件后端更稳**：Redis / 数据库等“整条记录原子替换”的会话后端，从结构上规避了这类文件写入缺陷。

## 0x02 可执行自查命令

以下命令均为只读盘点，针对你自己负责的主机。

```bash
# 1) 确认 PHP 版本（是否在影响范围）
php -v 2>/dev/null | head -3
# 多个 SAPI / 多版本并存时逐个确认
ls -1 /usr/bin/php* /usr/local/bin/php* 2>/dev/null
for p in /usr/bin/php /usr/local/bin/php; do [ -x "$p" ] && echo "== $p" && "$p" -r 'echo PHP_VERSION,"\n";'; done

# 2) 核对会话关键配置
php -i 2>/dev/null | grep -iE 'session.save_handler|session.save_path|session.upload_progress.enabled|session.serialize_handler'
# 或者读取具体 ini
php --ini 2>/dev/null
grep -rniE 'session\.(save_handler|save_path|upload_progress\.enabled|serialize_handler)' /etc/php* 2>/dev/null

# 3) 查看 PHP-FPM 的进程终止策略（过于激进会增加中断写入概率）
grep -rniE 'pm\.max_requests|request_terminate_timeout' /etc/php*/fpm 2>/dev/null

# 4) 定位会话目录，检查权限与属主（不应可被 Web 用户之外写入）
SP=$(php -r 'echo ini_get("session.save_path");' 2>/dev/null)
echo "session.save_path=$SP"
ls -ld "$SP" 2>/dev/null
ls -lt "$SP" 2>/dev/null | head -20
```

判定要点：

- 版本落在 `< 8.2.36 / 8.3.x<8.3.37 / 8.4.x<8.4.28 / 8.5.x<8.5.13` → 受影响，尽快升级；
- `session.save_handler=files` 且 `session.upload_progress.enabled=On` → 攻击面成立，优先处理；
- 会话目录权限宽松、或存在体积异常/时间戳异常的 `sess_*` 文件 → 需进一步排查是否存在拼接文件。

### 发现可疑 session 文件的只读检查

```bash
# 找出大小或 mtime 异常的会话文件（仅观察，不要修改）
find "$SP" -maxdepth 1 -name 'sess_*' -size +8k -printf '%TY-%Tm-%Td %TH:%TM %s %p\n' 2>/dev/null | sort -nr | head -20

# 观察某个 session 文件的序列化开头是否为对象（O: / a: 是正常序列化标志，
# 但若混杂在非预期位置、或出现你业务从不使用的类名，应视为可疑）
# 注意：这里只做字符串匹配，不反序列化、不执行
grep -lE 'O:[0-9]+:' "$SP"/sess_* 2>/dev/null | head -20
```

## 0x03 检测规则

**主机层：会话文件完整性监控（AIDE 风格）**。核心思路是对 session 目录的文件大小突变与异常对象标记做基线告警。

```bash
# 用 cron 周期采样：记录 sess_* 文件大小，短周期内剧烈变化即告警
# （示例为只读采样，写入独立基线文件）
SP=$(php -r 'echo ini_get("session.save_path");' 2>/dev/null)
find "$SP" -maxdepth 1 -name 'sess_*' -printf '%f %s\n' 2>/dev/null \
  | sort > /var/tmp/sess.size.now
# 与上一轮基线比较（size 字段变化超过阈值时人工复核）
diff /var/tmp/sess.size.prev /var/tmp/sess.size.now 2>/dev/null | head -30
cp /var/tmp/sess.size.now /var/tmp/sess.size.prev
```

**Sigma 风格：PHP 错误日志中的Session警告与worker异常终止**。

```yaml
title: PHP 会话文件异常与 worker 强制终止信号
logsource:
  product: php
  service: fpm
detection:
  sel_session_warn:
    message|contains:
      - 'session_start(): Failed to read session data'
      - 'session_start(): Failed to decode session object'
  sel_worker_kill:
    message|contains:
      - 'request_terminate_timeout'
      - 'exceeded max_requests'
  condition: sel_session_warn or sel_worker_kill
falsepositives:
  - 发布变更期间的正常 worker 重启
  - 已知的应用 session 数据结构调整
level: medium
```

**网络层（Suricata 思路）**：bash 层检测到“同一 SID 短时间高频 multipart 上传”属于异常，务实做法是对会话 Cookie 固定、却持续发送大体积 multipart 的请求做频率告警（仅检测，不构造流量）：

```suricata
alert http any any -> $HTTP_SERVERS any ( \
    msg:"LOCAL PHP multipart upload high rate with session cookie"; \
    flow:established,to_server; http.method; content:"POST"; \
    http.header; content:"multipart/form-data"; \
    detection_filter:track by_src, count 50, seconds 60; \
    classtype:web-application-activity; \
    sid:1000040; rev:1;)
```

## 0x04 修复与加固

1. **根本修复：升级到已修复版本**（升级后重启 PHP worker）：

```bash
# 按发行版包管理器升级；确认目标版本 ≥ 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13
# Debian/Ubuntu 示例（具体以发行版安全源为准）
sudo apt-get update && sudo apt-get install --only-upgrade php8.2-common php-fpm
php -v | head -1
```

2. **临时缓解（不能替代升级）**：关闭上传进度输入路径，并收敛写入 session 的不可信数据。

```ini
; php.ini 或 FPM pool 配置
session.upload_progress.enabled = 0
```

```bash
# 改完重启 worker
sudo systemctl restart php8.2-fpm
php -i | grep upload_progress.enabled
```

> 注意：关闭 upload progress 只堵住“上传进度”这一条输入路径。应用若自行把大段用户可控字符串写入 session，仍可能触发同一底层问题，因此必须同时审计代码。

3. **改用原子替换的会话后端**（如 Redis），从结构上规避文件写入缺陷：

```ini
session.save_handler = redis
session.save_path = "tcp://127.0.0.1:6379"
```

4. **收敛 worker 终止策略**：把 `pm.max_requests` / `request_terminate_timeout` 调到合理值，避免高峰频繁强制杀进程而制造“写入中断”条件。

5. **纵深防御**：给 session 目录最小权限；对 PHP 做 WAF 侧畸形序列化数据检测（Cloudflare 已在付费托管规则中加相关规则）；把 PHP 8.1 及更早的 EOL 分支纳入升级计划。

## 0x05 官方与 GitHub 参考

- GitHub Advisory GHSA-fm2m-fjf5-v3cp（php/php-src）：<https://github.com/php/php-src/security/advisories/GHSA-fm2m-fjf5-v3cp>
- PHP 官方安全更新存档（2026-11-19）：<https://www.php.net/archive/2026.php#2026-11-18-1>
- NVD 详情：<https://nvd.nist.gov/vuln/detail/CVE-2026-126714>
- DepthFirst 研究 phpAfterShell：<https://depthfirst.com/research/phpaftershell>
- 天融信风险提示（含复现边界说明）：<https://cn-sec.com/archives/5600600.html>
- CISA/厂商关于影响 Cisco/Splunk 产品的关联公告：<https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-phpaftershell-nov-2026-kT9pL4Xe>

## 0x06 授权声明

本文所有自查命令、检测规则与加固建议，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、资产审计与安全加固。请勿对未授权目标构造序列化数据、尝试触发会话写入中断或执行任何形式的利用链。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
