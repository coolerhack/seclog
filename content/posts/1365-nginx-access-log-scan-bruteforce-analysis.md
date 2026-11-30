---
id: 1365
title: Nginx 访问日志分析：从海量请求里揪出扫描与爆破
date: 2026-12-01
tags: [检测运营, 日志分析, Nginx, 2026]
status: published
author: K4
cover: null
---

“日志都在，但看不过来”是很多站点的真实状态。扫描与爆破并不神秘：它们在访问日志里留下的痕迹很固定——高频单一来源、异常路径集合、 Apriori 不存在的 User-Agent、特定状态码组合与时间聚集。本文给出一套**从原始 `access.log` 到可执行告警**的落地流程：字段确认 → 基线统计 → 扫描识别 → 爆破识别 → 封禁与 Sigma 检测 → 误报治理。所有命令都在自己的授权日志上跑。相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：为什么要看访问日志而不是只看 WAF 告警

WAF 告警告诉你的通常是“规则命中了什么”，访问日志告诉你“实际上发生了什么”。扫描器在探测路径时不一定触发 WAF，爆破在返回 401 之前也不一定被标记。访问日志是成本最低、覆盖最全的一手证据。

## 0x01 原理/背景：三类行为在日志里的形态

| 行为 | 日志特征 | 误报来源 |
|------|----------|----------|
| 路径扫描 | 单一 IP 短时间内请求大量不存在的路径，`404` 占比骤升；路径集中在 `/admin`、`/.env`、`/wp-login.php`、`/actuator` 等 | 爬虫、站点改版后的外链失效、监控探针 |
| 账号爆破 | 同一 IP 或 IP 段对登录端点高频 POST，`401/403` 密集，成功时偶发 `302/200` | 用户忘记密码、移动端重试、 pressurized 测试 |
| 漏洞探测 | 参数中带 `../`、`<script>`、`union select`、`${jndi:` 等特征串，状态码多为 `200/400/403` | 安全扫描服务、自己做的合规扫描 |

关键不是“看到某个字符串就报警”，而是**频率 + 集中度 + 基线偏离**三者叠加。单个 404 没意义，单 IP 一分钟 300 个不同 404 就有意义。

## 0x02 环境或前置条件

**日志格式**：本文假设默认 `combined` 格式（若使用 JSON 日志，把 `awk` 换成 `jq` 即可，思路一致）：

```
log_format combined '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" "$http_user_agent"';
```

**权限与合规**：只分析自己负责的授权站点日志；日志可能含邮箱、token 等敏感参数，输出时注意脱敏与留存期限。

**准备一个工作副本**：

```bash
LOG=/var/log/nginx/access.log
cp "$LOG" /tmp/access.snapshot.log
wc -l /tmp/access.snapshot.log
```

## 0x03 分步实操

### 步骤 1：确认日志格式与字段可解析

```bash
head -3 /tmp/access.snapshot.log
# combined 字段：$1=IP  $4=时间  $6=方法  $7=URL  $9=状态码  $12=UA（引号内可能含空格，仅作近似）
awk '{print $1, $6, $7, $9}' /tmp/access.snapshot.log | head -10
```

若前几行结构与预期不符，先调整 `log_format` 或改用 `jq` 解析 JSON 字段，不要硬套下面的命令。

### 步骤 2：建立基线——谁在访问、状态码分布如何

```bash
# Top 20 来源 IP
awk '{cnt[$1]++} END{for(ip in cnt) print cnt[ip], ip}' /tmp/access.snapshot.log | sort -rn | head -20

# 状态码分布
awk '{cnt[$9]++} END{for(s in cnt) print s, cnt[s]}' /tmp/access.snapshot.log | sort -k2,2rn

# 每秒请求速率最高的 IP（时间字段形如 [01/Dec/2026:02:10:05）
awk -F'[:/ ]' '{key=$1" "$4" "$5" "$6" "$7" "$8; c[key" "$2]++} END{for(k in c) print c[k], k}' /tmp/access.snapshot.log | sort -rn | head -20
```

### 步骤 3：识别路径扫描

```bash
# 单 IP 请求的不同 URL 数量，超过 100 视为可疑（阈值按站点基线调整）
awk '{key=$1"|"$7; seen[key]=1; ip[$1]++} END{for(k in seen){split(k,a,"|"); u[a[1]]++} for(i in u) if(u[i]>100) print u[i], i}' /tmp/access.snapshot.log | sort -rn

# 404 高频来源
awk '$9==404 {cnt[$1]++} END{for(ip in cnt) if(cnt[ip]>50) print cnt[ip], ip}' /tmp/access.snapshot.log | sort -rn | head -30

# 常见探测路径命中（只做统计，不展开攻击载荷）
grep -inE '(\/\.env|\/wp-login\.php|\/phpmyadmin|\/actuator|\/admin|\.git\/config|\/xmlrpc\.php)' /tmp/access.snapshot.log \
  | awk '{print $1}' | cut -d: -f1 >/dev/null
grep -icE '(\/\.env|\/wp-login\.php|\/phpmyadmin|\/actuator|\.git\/config|\/xmlrpc\.php)' /tmp/access.snapshot.log
```

### 步骤 4：识别登录爆破

```bash
# 登录端点的失败次数（按 IP 聚合）
grep -iE 'POST +/(login|wp-login\.php|admin/login|api/auth)' /tmp/access.snapshot.log \
  | awk '$9==401 || $9==403 {cnt[$1]++} END{for(ip in cnt) if(cnt[ip]>20) print cnt[ip], ip}' \
  | sort -rn | head -30

# 判断是否“爆破成功”：同一 IP 先大量失败，随后出现 200/302
grep -iE 'POST +/(login|wp-login\.php|admin/login|api/auth)' /tmp/access.snapshot.log \
  | awk '{printf "%s %s\n", $1, $9}' | sort | uniq -c | sort -k2,2 | head -60
```

成功的判定要结合业务：登录页返回 200 不一定是成功，跳转 `302` 到后台或响应体变大更可信。拿不准就和认证系统的审计日志对齐。

### 步骤 5：时间窗口聚集分析（找出突发）

```bash
# 按分钟统计请求量，标出超过均值 3 倍的分钟
awk -F'[:/ ]' '{m=$4" "$5" "$6" "$7; c[m]++; total++} END{for(m in c) print m, c[m]}' /tmp/access.snapshot.log \
  | sort > /tmp/per-minute.txt
avg=$(awk '{s+=$2} END{print s/NR}' /tmp/per-minute.txt)
awk -v a="$avg" '$2 > a*3 {print "SPIKE", $0}' /tmp/per-minute.txt
```

### 步骤 6：从分析走向阻断（fail2ban 示例）

```ini
# /etc/fail2ban/filter.d/nginx-bruteforce.local
[Definition]
failregex = ^<HOST> -.*"(GET|POST) /(login|wp-login\.php|admin/login).*" (401|403)
ignoreregex =
```

```ini
# /etc/fail2ban/jail.local
[nginx-bruteforce]
enabled  = true
port     = http,https
filter   = nginx-bruteforce
logpath  = /var/log/nginx/access.log
maxretry = 10
findtime = 300
bantime  = 3600
```

```bash
fail2ban-client -t && systemctl reload fail2ban
fail2ban-client status nginx-bruteforce
```

先在告警模式观察一周阈值，再开启自动封禁；生产环境务必配置 `ignoreip` 排除自己的办公出口和监控探针。

## 0x04 检测或防御

**Sigma 风格规则（概念示例，字段按你的 SIEM 调整）：**

```yaml
title: Nginx High-Rate 404 Scanning
status: experimental
logsource:
  product: nginx
  category: access
detection:
  selection:
    status: 404
  timeframe: 5m
  condition: selection | count() by src_ip > 100
level: medium
```

**配套防御**：
- 对管理路径（`/admin`、`/wp-admin`、`/actuator`）做来源白名单或基础认证；
- 登录接口加速率限制与验证码，失败计数以**账号 + 来源**双维度统计；
- 关键路径单独记录 access log，避免被泛化规则淹没；
- 在 WAF/网关上部署虚拟补丁，但不要把它当成日志分析的替代品。

## 0x05 常见坑

1. **忽略引号内的空格**：`$7` 取 URL 在多数请求里可行，但带查询串或畸形请求会错位；正式分析建议改用 JSON 日志 + `jq`。
2. **只看状态码 404**：站点对不存在路径统一返回 200（软 404）时，上面的规则会失效；要先验证响应体特征。
3. **CDN 后面看到的是边缘 IP**：用 `$remote_addr` 会全部聚到 CDN 节点，需配置 `real_ip_header X-Forwarded-For` 并设置 `set_real_ip_from` 可信代理段。
4. **阈值拍脑袋**：开发环境一周没有爆破，不代表生产环境没有正常的批量 API 调用；先跑两周基线再定阈值。
5. **封禁误伤共享出口**：公司 NAT、学校、移动网络会让大量真实用户共享一个 IP；优先对账号维度限流，再考虑 IP 封禁。
6. **日志 rotating 后漏分析**：用 `logrotate` 时同时纳入 `access.log.1`，否则每天的“首次分析”会丢窗口。

## 0x06 参考

- Nginx `log_format` 文档：https://nginx.org/en/docs/http/ngx_http_log_module.html
- Nginx `real_ip` 模块：https://nginx.org/en/docs/http/ngx_http_realip_module.html
- fail2ban 官方文档：https://www.fail2ban.org/wiki/index.php/Main_Page
- Sigma 规则规范：https://sigmahq.io/docs/basics/rules.html
- OWASP 认证与速率限制建议：https://cheatsheetseries.owasp.org/

> 授权声明：本文所有技术细节、命令与检测思路仅用于授权环境下的防御验证、资产自查与日志分析。请勿对未授权系统使用。
