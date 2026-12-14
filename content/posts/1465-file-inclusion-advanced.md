---
id: 1465
title: 文件包含进阶：日志投毒、Session 包含与截断绕过（防御视角）
date: 2026-12-14
tags: [漏洞原理, 文件包含, PHP, 2026]
status: published
author: K4
cover: null
---

文件包含（LFI/RFI）的入门篇文章通常止步于 `php://filter` 读源码、读取 `/etc/passwd`。但在真实攻防中，攻击者往往用三种「进阶手法」把只读的文件包含升级为代码执行：**日志投毒**（把 PHP 代码写进可被包含的日志）、**Session 包含**（控制 session 文件内容后包含它）、**截断绕过**（绕过固定后缀拼接）。本文面向防守方，讲清三者原理、给出可照做的自查与检测命令、并落到修复。所有操作仅用于**授权环境下的防御验证**。

## 0x00 引言：为什么「读文件」会变成「写代码」

文件包含漏洞的本质是：程序把用户输入拼进 `include`/`require` 的路径。若能包含任意文件，攻击者首先拿到的是**读取能力**；但要拿到**执行能力**，需要让被包含的文件里出现 PHP 代码。进阶手法的目标都是同一个——**制造一个「内容可控且能被 include 解析」的文件**：

- 日志投毒：让 Web 服务器把带 `<?php ... ?>` 的请求写进 access log，再包含该日志。
- Session 包含：让 session 文件里存进 PHP 代码，再包含该 session 文件。
- 截断绕过：当代码写死 `include($_GET['f'] . '.php')` 时，用空字节/长路径/问号截断掉后缀。

## 0x01 原理/背景

### 1. 日志投毒（Log Poisoning）

Web 服务器会把请求行（含 User-Agent、URL）写入访问日志。若攻击者把 PHP 标签放进 User-Agent，日志里就出现了 PHP 代码；随后通过 LFI 包含该日志文件（如 `/var/log/nginx/access.log`、`/var/log/apache2/access.log`），include 会**把日志当 PHP 解析**，标签内的代码被执行。

关键点：
- 需要知道日志的**绝对路径**；
- 需要日志对 Web 进程**可读**；
- 日志内容需包含完整 PHP 标签，且未被 HTML 编码破坏。

### 2. Session 包含

若应用把用户输入写入 `$_SESSION`，且 session 存储方式可控（典型如 `session.upload_progress` 场景），攻击者可让 session 文件中出现 PHP 代码，再通过 LFI 包含该 session 文件（路径常为 `/var/lib/php/sessions/sess_<id>`，位置由 `session.save_path` 决定）。

关键点：
- 需要能影响 session 文件内容；
- 需要知道 session 文件的保存路径与命名（含 session id）；
- 常用于「没有可控上传点，但 session 可控」的场景。

### 3. 截断绕过

当代码写死后缀，如 `include($_GET['page'] . '.php')`，攻击者需要让拼接后的 `.php` 失效：

- **空字节截断**（`%00`）：在 PHP 5.x / 未打补丁环境，`/etc/passwd%00.php` 会让底层 C 字符串在空字节处终止，从而只包含 `/etc/passwd`。PHP 5.3.4 起已修复，现代环境基本失效——但老系统仍存在。
- **长路径截断**：利用路径长度上限（如 4096 字节）让超长后缀被系统截断。
- **问号/井号截断**：在特定 wrapper 或远程包含场景下，`?`/`#` 之后的部分被当作查询/片段而不参与文件路径解析。

## 0x02 环境与前置条件（靶场，勿用于生产）

- 一台隔离的靶机（推荐 Docker 起的 LFI 靶场或本地虚拟机），**断网或仅主机网络**。
- 目标应用存在文件包含点，且你能读懂其包含逻辑（绝对路径/后缀拼接）。
- 基础工具：`curl`、`python3`、`grep`、`php`（用于本地确认配置）。

```bash
# 准备隔离实验目录（示例）
mkdir -p ~/lfi-lab && cd ~/lfi-lab
# 确认 PHP 关键配置（只读）
php -i 2>/dev/null | grep -iE 'allow_url_include|allow_url_fopen|session.save_path|open_basedir' | head
# 建议实验环境：allow_url_include=Off、设置 open_basedir，观察防护效果
```

## 0x03 分步实操（防守方如何复现与验证）

> 以下步骤目的是**在自己的靶机上理解原理并验证防御是否生效**，不涉及对第三方系统的利用。

### 步骤一：识别包含点与拼接方式

```bash
# 用受控的本地值观察返回差异，判断包含逻辑（仅对自己的靶机）
for v in page about index ../../etc/passwd; do
  echo "== $v"
  curl -s "http://127.0.0.1/vuln.php?page=$v" | head -5
done
```

判定要点：
- 若 `../../etc/passwd` 能回显系统文件内容 → 存在路径穿越型 LFI；
- 若输入被加上固定后缀（报错显示 `xxx.php` 找不到） → 存在后缀拼接，需关注截断。

### 步骤二：验证日志投毒的可行性（在自己的靶机）

```bash
# 观察日志是否记录 User-Agent，且内容是否被编码（只读查看）
tail -5 /var/log/nginx/access.log 2>/dev/null
# 防守方关注点：日志里是否原样保存了请求头，是否可被 include 解析
```

防守验证思路（概念级，不含武器化载荷）：在自己的靶机里确认「日志对 Web 进程是否可读」「日志是否位于 open_basedir 允许范围之外」。若两者都为是，则该手法在你的环境可行，应优先修复。

### 步骤三：验证 Session 与截断防护是否到位

```bash
# 查看 session 保存路径与权限（只读）
php -r 'echo ini_get("session.save_path"),"\n";' 2>/dev/null
ls -ld /var/lib/php/sessions 2>/dev/null

# 确认 PHP 版本（空字节截断在现代版本应已失效）
php -v 2>/dev/null | head -1
```

### 步骤四：验证「后缀拼接 + 白名单」防护

在靶机上把包含逻辑改成「白名单映射」后，重复步骤一，确认 `../../etc/passwd` 不再能读到系统文件——这是最有效的根治手段。

## 0x04 检测与防御

**检测（Web 日志与 WAF）**：

```bash
# 访问日志中检索包含点上的穿越/包装器/敏感路径特征
grep -iE '\.\./|%2e%2e|php://|data://|expect://|/etc/passwd|/proc/self|sess_|access\.log' \
  /var/log/nginx/access.log 2>/dev/null | tail -50

# 检索可疑 User-Agent（日志投毒往往把 PHP 标签塞进 UA）
grep -iE '<\?php|eval\(|system\(|passthru\(' /var/log/nginx/access.log 2>/dev/null | tail -30
```

**Suricata 规则示例（仅告警）**：

```
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS ( \
  msg:"SUSPICIOUS LFI pattern - traversal or wrapper in query"; \
  flow:established,to_server; \
  http.uri; content:"../"; \
  sid:2026100001; rev:1; )
```

** defenses /加固要点**：

1. **白名单映射（首选根治）**：把 `page=about` 映射到预设的文件数组，只允许包含白名单内的文件，绝不把用户输入直接拼进路径。
2. **关闭远程包含**：`allow_url_include=Off`、`allow_url_fopen=Off`（如业务允许）。
3. **设置 `open_basedir`**：把 PHP 限制在业务目录内，阻断对 `/var/log`、`/var/lib/php/sessions`、`/etc` 的访问。
4. **规范路径校验**：用 `realpath()` 归一化后校验必须落在允许的基目录内；拒绝绝对路径与 `..`。
5. **日志与会话隔离**：Web 进程用户对日志、session 目录最小化权限；日志不要放在可被 Web 访问的目录；session 文件名与内容避免用户可控。
6. **升级 PHP**：现代 PHP 版本已修复空字节截断等问题，及时升级可消除一大类截断手法。

**SIEM 检测思路**：关联「包含点参数出现穿越/包装器特征」与「Web 进程随后派生 shell、读取 `/etc/passwd`、或访问日志/session 文件」，命中即按 LFI→RCE 升级响应。

## 0x05 常见坑

- **只防 `../` 不防编码**：`%2e%2e%2f`、双重编码、Unicode 绕过很常见，校验应在解码归一化后做，并叠加白名单。
- **以为「读不到 /etc/shadow 就没事」**：日志投毒、session 包含的存在，意味着「任何可读文件」都可能变成执行入口。
- **空字节截断已失效就忽视截断**：长路径、`?`/`#` 截断在特定 wrapper/远程包含场景仍有效。
- **WAF 规则过宽导致误报**：`../` 在部分正常参数中出现，应结合具体包含点做精准规则。

## 0x06 参考

- OWASP：File Inclusion（Local/Remote File Inclusion）<https://owasp.org/www-community/vulnerabilities/File_Inclusion>
- PHP 官方手册：`include`、`open_basedir`、Session 配置 <https://www.php.net/manual/zh/function.include.php>
- CWE-22 Path Traversal / CWE-98 PHP Remote File Inclusion <https://cwe.mitre.org/data/definitions/22.html>

## 0x07 授权声明

本文所有自查命令、检测规则与实验步骤，仅用于**你自己拥有或已获得明确书面授权的环境**上的防御验证与安全加固。请勿对未授权的系统执行文件包含探测、日志投毒或任何利用行为；文中内容为防守方识别与收敛风险之用途，不构成攻击指引。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
