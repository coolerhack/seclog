---
id: 1390
title: Webshell 入侵的排查与清理：从可疑文件到入口收敛的完整流程
date: 2026-12-04
tags: [应急响应, Webshell, 取证, 2026]
status: published
author: K4
cover: null
---

Webshell 事件最忌讳“找到文件就删”。删除只能让告警消失，不能回答“怎么进来的、还留了什么、凭据有没有泄露”。本文给出一套在授权 Linux Web 服务器上可照着执行的排查流程：先保证据、再定范围、后找入口、最后清理与验证，配套可运行的命令与检测规则。所有操作针对你自己拥有或已获书面授权的主机；相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：先取证，再清理

一条“发现 webshell”的告警，通常有三种可能：站点程序自身的历史遗留文件、攻击者上传的一句话木马、以及被植入的持久化后门。三者的处置路径完全不同。处置顺序应为：**隔离与留证 → 识别可疑文件与进程 → 回溯入口与账号 → 清除并修复根因 → 验证与复盘**。每一步都要有输出物（文件清单、时间线、日志片段），否则事后无法复核。

## 0x01 原理/背景：Webshell 为什么难查

1. **形态多样**：单文件 PHP/ASP/JSP、藏在图片里的 PHP 代码、`.user.ini` / `.htaccess` 改写、只需一个参数的“一句话”变体，以及完全无文件的内存马。
2. **时间戳不可信**：攻击者可用 `touch -r` 把 mtime 对齐到正常文件，单纯按“最近修改”筛会漏。
3. **落在合法目录**：上传点往往就是业务目录，文件数量大，靠人眼翻目录不现实。
4. **只是落脚点**：Webshell 通常伴随命令执行、横向探测、定时任务与 SSH 公钥等持久化动作。只删 Webshell 等于给攻击者留下第二次机会。

因此排查要同时覆盖三条线：**文件系统异常、进程与网络连接异常、访问日志异常**。三者能互相印证时，结论才可靠。

## 0x02 环境或前置条件

- 一台你负责的 Linux Web 服务器（本文以 Nginx + PHP-FPM + `/var/www/html` 为例，路径按实际调整）。
- 具备 root 或 sudo 权限，能读取 `/var/log`、`/proc` 与 Web 根目录。
- 已准备一块空间足够的取证目录（不要放在 Web 根目录下）。
- 有可回退的备份/快照；清理前确认变更窗口与业务负责人。

```bash
# 建立取证目录并固定当前状态（在授权主机的 root 会话中）
sudo mkdir -p /tmp/ir-$(date +%F)
sudo ps auxf > /tmp/ir-$(date +%F)/ps-auxf.txt
sudo ss -lntup > /tmp/ir-$(date +%F)/ss-lntup.txt
sudo lsof -nP -iTCP > /tmp/ir-$(date +%F)/lsof-tcp.txt
sudo date -u > /tmp/ir-$(date +%F)/utc-time.txt
```

若怀疑仍在被 actively 操作，先在网络侧做隔离（安全组/防火墙），但**不要先关机**：内存中的进程链和连接表是重要证据。

## 0x03 分步实操

### 步骤 1：按时间与类型筛可疑脚本

```bash
# 近 30 天新增/改动的脚本文件（含常见 WebShell 后缀）
find /var/www /srv -type f -newermt '30 days ago' \
  \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.php5' -o -iname '*.jsp' -o -iname '*.asp' -o -iname '*.aspx' \) \
  -printf '%TY-%Tm-%Td %TH:%TM %u %m %p\n' 2>/dev/null | sort | tail -80

# 无扩展名但内容像脚本的文件
find /var/www/html -type f ! -name '*.php' ! -name '*.html' ! -name '*.js' ! -name '*.css' \
  -size -200k -exec grep -IlE '<\?php|eval\(|base64_decode\(' {} \; 2>/dev/null | head -40
```

### 步骤 2：内容特征扫描（只定位，不执行）

```bash
# 危险函数调用：命中后用编辑器人工确认，不要直接当作结论
grep -RInE 'eval\(|assert\(|system\(|shell_exec\(|passthru\(|proc_open\(|base64_decode\(|preg_replace\(.*/e|create_function\(' \
  /var/www/html --include='*.php' 2>/dev/null | head -60

# 超级全局变量直接进执行函数
grep -RInE '\$_(POST|GET|REQUEST)\[[^]]+\][[:space:]]*\(' /var/www/html --include='*.php' 2>/dev/null | head -40

# 图片后缀里藏 PHP 代码
find /var/www/html -type f \( -iname '*.jpg' -o -iname '*.png' -o -iname '*.gif' \) \
  -exec file {} \; 2>/dev/null | grep -iE 'PHP|ASCII text|Unicode text' | head -30
```

### 步骤 3：从访问日志找入口

```bash
# 对未知脚本的 POST 请求：重点看 200 且来源单一 IP
grep -E '"POST [^" ]+\.(php|phtml|jsp|aspx)[^" ]*" 200' /var/log/nginx/access.log 2>/dev/null \
  | awk '{print $1,$7,$9}' | sort | uniq -c | sort -rn | head -40

# 短时间大量请求同一脚本（爆破/探测特征）
awk '{print $1,$7}' /var/log/nginx/access.log 2>/dev/null \
  | sort | uniq -c | sort -rn | head -30

# 可疑上传行为：multipart 与 200 响应
grep -iE 'multipart/form-data' /var/log/nginx/access.log 2>/dev/null | tail -30
```

### 步骤 4：进程、连接与持久化

```bash
# Web 进程派生的子进程（PHP-FPM 拉起 shell 是高危信号）
ps -eo pid,ppid,user,lstart,cmd --forest 2>/dev/null | grep -iE '[p]hp-fpm|[n]ginx|[a]pache|[s]h -c' | head -50

#  ESTABLISHED 连接与所属进程
sudo ss -tnp 2>/dev/null | grep -E 'php|nginx|apache|curl|wget' | head -30

# 计划任务与 systemd 持久化
for u in $(cut -d: -f1 /etc/passwd); do
  crontab -l -u "$u" 2>/dev/null | sed "s/^/$u\t/"
done
sudo ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null | head -60
sudo systemctl list-unit-files --state=enabled --no-pager 2>/dev/null | tail -40

# SSH 公钥与 shell 历史
sudo find /home /root -path '*/.ssh/authorized_keys' -printf '%TY-%Tm-%Td %p\n' 2>/dev/null | sort
sudo grep -hE '(curl|wget|chmod \+x|/bin/sh|bash -i)' /home/*/.bash_history /root/.bash_history 2>/dev/null | tail -40
```

### 步骤 5：备份、清理与根因修复

```bash
# 先把可疑文件移入取证目录，保留原始时间戳与权限
sudo find /var/www/html -type f -newermt '30 days ago' -iname '*.php' \
  -exec cp -a --parents {} /tmp/ir-$(date +%F)/ \; 2>/dev/null

# 核对哈希后再从 Web 根目录移除（确认清单，不要批量 glob 删除）
sha256sum /tmp/ir-$(date +%F)/var/www/html/<可疑文件>
sudo rm -f /var/www/html/<可疑文件>

# 同步清理持久化项（逐条确认后再执行）
sudo crontab -l -u <账号> | grep -v '<恶意任务特征>' | sudo crontab -u <账号> -
```

根因修复优先级：**修补被利用的上传/包含漏洞 → 升级 Web 程序与依赖 → 收紧上传目录执行权限（Nginx 禁止 `*.php` 执行） → 轮换站点数据库/API/SSH 凭据**。如果无法确认入口，最稳妥的做法是从可信镜像重建主机并迁移数据，而不是在原地“猜着清理”。

## 0x04 检测与防御规则

**Nginx 层：禁止上传目录执行脚本**（放在 server 块内，路径按实际调整）：

```nginx
location ^~ /uploads/ {
    location ~ \.(php|phtml|phar|jsp)$ { deny all; }
}
```

**YARA 规则示例**（用于离线扫描备份/取证目录，命中后人工复核）：

```yara
rule Suspicious_Webshell_PHP_Indicators {
  meta:
    description = "Defensive triage only: common webshell indicators in PHP files"
  strings:
    $a = "eval("
    $b = "base64_decode("
    $c = "$_POST"
    $d = "shell_exec("
  condition:
    filesize < 200KB and 3 of them
}
```

**Sigma 思路**：EDR 侧检测 Web 服务进程派生 shell 或下载工具，与上文 CVE-2026-115550 文章的进程链规则一致，可直接复用；关键是父进程为 `php-fpm` / `nginx` / `httpd` 且子进程为 `sh`、`curl`、`wget`。

## 0x05 常见坑

1. **先删文件后取证**：没有样本和日志，后续无法判断入口与影响面。
2. **只看 mtime**：时间戳可被伪造，且与“文件创建时间”不是一回事，需结合 ctime 与日志时间线。
3. **忽略 `.user.ini`、`.htaccess` 与 nginx rewrite**：这些文件能把正常目录变成可执行目录。
4. **只查 Web 根目录**：上传目录、临时目录、日志目录、站点备份目录都是常见落点。
5. **清理文件却不轮换凭据**：数据库口令、API Token、SSH 密钥如果已被读取，必须全部轮换。
6. **容器环境漏查宿主挂载**：容器内的 webshell 可能通过挂载卷写到宿主，宿主的 /var/lib/docker 也需排查。
7. **把“无文件落地”当成不存在**：内存马需结合进程注入、异常线程与 EDR 遥测判断，本文命令不能覆盖，需要专门工具。

## 0x06 参考

- OWASP Web Shell 说明：https://owasp.org/www-community/attacks/Web_Shell
- CISA Alert AA20-203A（Web Shell 威胁与缓解）：https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-203a
- NIST SP 800-61 Rev.2 事件处理指南：https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf
- MITRE ATT&CK T1505.003 Web Shell：https://attack.mitre.org/techniques/T1505/003/

## 0x07 授权声明

本文所有排查命令、检测规则与清理步骤，仅用于你自己拥有或已获得明确书面授权的主机与站点。请勿在未授权的系统上扫描文件、读取日志或执行清理；所有验证请在隔离靶场使用无害样例完成。技术细节的目标是帮助防守方发现并收敛风险，而不是提供可直接武器化的利用代码。
