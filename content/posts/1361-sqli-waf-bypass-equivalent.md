---
id: 1361
title: SQL 注入全解三：常见 WAF 绕过手法与等价变形的检测视角
date: 2026-11-30
tags: [漏洞原理, SQL注入, WAF, 2026]
status: published
author: K4
cover: null
---

很多团队把 WAF 当成 SQL 注入的终点——装上了就以为安全了。但 WAF 本质是**基于特征的模式匹配**，而 SQL 是一门表达能力极强的语言：同一个语义有无数种写法。本篇从防御视角梳理常见的等价变形思路，目的不是教你绕过，而是让你明白**为什么不能只靠 WAF**，以及怎么写出更鲁棒的规则。所有操作仅限你自己的靶场或已授权系统。

> 本文为防御/教学导向，所有操作仅限授权靶场或已获授权的系统，用于理解原理与建设检测能力。

## 0x01 WAF 是怎么判断注入的

典型 WAF 的检测链路：

1. **规范化**：URL 解码、去空白、大小写统一、处理注释；
2. **特征匹配**：用正则/规则库匹配 `union select`、`or 1=1`、`sleep(` 等危险模式；
3. **评分/拦截**：命中则拦截或打分阻断。

绕过的本质，是让**攻击 payload 在 WAF 眼里是"数据"，在数据库眼里是"代码"**。理解这一点，就能理解下面各类变形为什么有效——也就能理解规则该往哪里补。

## 0x02 常见等价变形（原理与检测关注点）

### ① 大小写与注释混排

SQL 关键字大小写不敏感，`SELECT` 和 `sElEcT` 等价；注释可以打断关键字。

```sql
/* 概念示例，勿用于未授权系统 */
uNiOn/**/sElEcT 1,2,3--
```

- **为什么有效**：简单正则若只匹配小写 `union select` 就会漏掉；注释插入打断了连续字符串。
- **检测关注点**：规则应先做规范化（去注释、统一大小写）再匹配，而不是匹配原始字符串。

### ② 编码变形

URL 编码、双重编码、十六进制等。

```text
%27 → 单引号
%2527 → 双重编码后的单引号（WAF 解一层、后端再解一层）
0x3a → 冒号（常用于绕过对 `:` 的过滤）
```

- **为什么有效**：WAF 与后端对编码的解码次数不一致时，就会出现"WAF 看到的是编码串，数据库看到的是真实字符"的解析差异。
- **检测关注点**：在规范化阶段做与后端一致的多层解码；对 `%25` 这类双重编码特征单独告警。

### ③ 等价函数与运算符替换

同一个语义可以用不同函数/语法表达：

```sql
sleep(5)          ↔ benchmark(10000000, md5(1))
substr(...)       ↔ substring(...) ↔ mid(...)
ascii(...)        ↔ ord(...)
=                ↔ like  ↔ regexp  ↔ between ... and ...
and 1=1           ↔ and 'a'='a'  ↔ and 2>1
```

- **为什么有效**：规则若只盯 `sleep(` 或 `substr(`，换一个等价函数就绕过了。
- **检测关注点**：用语义维度而非字符串维度——关注"数据库函数密集出现""大量布尔比较"这类统计特征，而不是逐个枚举函数名。

### ④ 空白与特殊字符替代

```sql
/**/  →  空格
%0a   →  换行（可作空白）
+     →  空格（URL 语境）
```

- **为什么有效**：用注释或编码字符替代空格，打断 `union select` 这样的词组匹配。
- **检测关注点**：规范化时把各类空白等价物统一处理。

### ⑤ 参数污染与截断

在同一个请求里重复参数、或利用超长字符串让 WAF 与后端取到不同片段（HTTP 参数污染，HPP）。

- **为什么有效**：WAF 检查第一个 `id`，应用却用了最后一个；或 WAF 只检查前 N 字节。
- **检测关注点**：对重复参数、超长参数单独告警；WAF 与应用应使用同一份解析结果。

## 0x03 用靶场验证"规则是否鲁棒"

防御方也可以做"规则有效性测试"——在自己的靶场里，用等价变形测试自家 WAF 是否命中。

```bash
# 授权靶场：DVWA 或 sqli-labs + 自建 ModSecurity CRS
docker run -d -p 8081:80 --name dvwa vulnerables/web-dvwa
docker run -d -p 8082:80 --name owasp-crs owasp/modsecurity-crs:apache

# 用 curl 发一组变形 payload，观察 WAF 日志与放行情况
for p in \
  "1' OR '1'='1" \
  "1' oR/**/1=1-- -" \
  "1'%20and%20sleep(2)-- -"; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --get \
    --data-urlencode "id=$p" http://127.0.0.1:8082/)
  echo "$p -> HTTP $code"
done
```

对每条变形，检查 WAF 日志是否都有对应命中。若有遗漏，就补规则——这就是"以攻促防"的正确用法。

## 0x04 检测与防御

**防守方视角的分层策略**：

1. **WAF 规则设计原则**：
   - 先规范化再匹配（统一大小写、解码、去注释）；
   - 用语义特征 + 统计特征，而非脆弱的关键词黑名单；
   - 对重复参数、双重编码、超长参数单列规则。

2. **日志检索**（Nginx）：

```bash
# 找编码/注释混排特征
grep -iE '%2527|/\*.*\*/|union%20|%20or%20' /var/log/nginx/access.log | head -20

# 找同一参数大量不同取值（模糊测试/绕过探测特征）
awk -F'id=' '{print $2}' /var/log/nginx/access.log | cut -d'&' -f1 \
  | sort | uniq -c | sort -rn | head
```

3. **Suricata 规则示例**（规范化后的语义特征）：

```suricata
alert http any any -> any any (msg:"SQLi obfuscation - comment in uri"; \
  http.uri; content:"/*"; sid:20261103; rev:1;)
```

4. **根本防线**（按重要性排序）：
   - **参数化查询 / 预编译语句**：让用户输入永远是数据，从根上消除注入；
   - 数据库账号最小权限；
   - 关闭详细错误回显；
   - WAF 只作为纵深防御的一层，**绝不能替代代码修复**。

> 结论：能绕过的 WAF 不是失败——它本就不是用来独立挡住注入的。把它当作"提高攻击成本 + 提供检测信号"的组件，配合参数化查询，才是正确姿势。

## 0x05 常见坑

1. **只测一种编码**：WAF 可能对 `%27` 有效、对 `%2527` 无效。测试要覆盖多层解码场景。
2. **规则过严导致误报**：把 `/*` 全拦会误伤正常的 CSS/注释内容。规则要限定在参数位置、结合上下文。
3. **忽略 HTTP 层的差异**：编码问题常在 WAF 与后端之间产生，光看 SQL 特征找不到原因。
4. **以为"WAF 拦了=漏洞修了"**：WAF 拦住一次不代表没有注入点。必须回到代码层用参数化查询修复。
5. **测试打垮靶场**：模糊测试请求量很大，授权测试也要控制速率，避免影响共享环境。

## 0x06 参考

- OWASP SQL Injection Prevention Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- OWASP WAF 定位说明：https://owasp.org/www-community/Web_Application_Firewall
- ModSecurity CRS：https://github.com/coreruleset/coreruleset
- PortSwigger SQL injection：https://portswigger.net/web-security/sql-injection

> 本文用于防御研究、检测工程与安全教学，所有操作仅限授权环境。请勿对未授权系统使用。
