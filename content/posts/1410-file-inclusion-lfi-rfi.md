---
id: 1410
title: 文件包含入门：LFI/RFI 的判定与 php://filter 读源码的防御视角
date: 2026-12-05
tags: [漏洞原理, 文件包含, PHP, 2026]
status: published
author: K4
cover: null
---

文件包含（File Inclusion）是 PHP 应用里最经典也最容易被忽视的一类问题：开发者把用户输入拼进 `include`/`require` 的路径，服务器就把"读哪个文件、执行哪段代码"的决定权交了出去。本文从防守方视角讲清楚 LFI（本地文件包含）与 RFI（远程文件包含）的原理差异、如何在自己的授权环境里判定、如何用日志和规则发现它，以及如何从代码与配置层面根治。所有命令都在你自己搭建的靶场或已授权系统上运行；文中出现的载荷仅作为本地验证的最小示例，不构成可直接武器化的利用链。相关技术细节仅用于授权环境下的防御验证。

## 0x00 先分清三类概念

| 类型 | 关键区别 | 依赖配置 |
|------|----------|----------|
| LFI（本地文件包含） | 包含服务器本地已有文件；可通过路径穿越读到 Web 根目录之外的文件 | 无特殊配置，最普遍 |
| RFI（远程文件包含） | 从远程 URL 加载并执行代码，危害直接升级为 RCE | 需 `allow_url_include=On`（PHP 5.4+ 默认 Off） |
| 包装器读取（php://filter 等） | 用 PHP 流包装器把目标文件"转换后读出"，常用于读取源码而非直接执行 | 依赖对应 wrapper 是否启用 |

一句话记忆：**LFI 主要是"读"，RFI 主要是"执行"，php://filter 是"编码读取"**。三者判定方式不同，修复思路一致——不要让用户控制包含路径。

## 0x01 原理：为什么拼接路径就危险

典型的危险写法是把请求参数直接作为路径：

```php
<?php
// 危险：用户输入直接决定包含哪个文件
$page = $_GET['page'];
include($page . '.php');
```

当 `$page` 是 `../../etc/passwd%00` 这类输入时（历史场景下用空字节截断后缀），包含路径就跳出了预期目录。现代 PHP 已修复空字节截断，但路径穿越（`../`）、绝对路径、流包装器依然是常见绕过方向。

- **路径穿越**：用 `../` 逐层回到上级目录，读系统文件；
- **绝对路径**：直接给 `/etc/passwd` 这类完整路径；
- **php://filter**：用 `php://filter/convert.base64-encode/resource=xxx` 把 PHP 源码以 Base64 读出，避免被当作 PHP 执行，从而"看到源码"（常用于审计线索获取）；
- **RFI**：当 `allow_url_include=On` 时，参数可以是 `http://...`，服务器会拉取远程内容并当作 PHP 执行。

判定的核心不是"能不能读到 /etc/passwd"，而是**确认参数是否未经白名单校验直接进入包含函数**。

## 0x02 环境与前置条件

搭建一个隔离靶场（仅本机/Host-Only 网络，切勿公网暴露）：

```bash
# 用 docker 起一个带 PHP 的最小环境
docker run -d --name lfi-lab -p 127.0.0.1:8080:80 php:8.2-apache

# 准备一个存在缺陷的测试页（仅放在靶场容器内）
docker exec -i lfi-lab sh -c 'cat > /var/www/html/page.php' <<'PHP'
<?php
$page = $_GET['page'] ?? 'home';
include($page . '.php');
PHP

# 确认服务可达
curl -sS -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/page.php?page=home'
```

前置：你对这台靶机有完整控制权；`page.php` 是故意留的缺陷样本。生产环境禁止放置此类页面。

## 0x03 分步实操：如何判定（在靶场上做）

**第 1 步：确认参数是否直接进入包含函数**

```bash
# 代码审计：搜索所有包含函数及其参数来源
grep -RInE 'include(_once)?|require(_once)?' /var/www/html --include='*.php' | head -50

# 关注参数是否来自 $_GET/$_POST/$_REQUEST 且未经过白名单
grep -RInE '\$(_GET|_POST|_REQUEST)\[.*\].*include|include.*\$(_GET|_POST|_REQUEST)' \
  /var/www/html --include='*.php' | head -50
```

**第 2 步：判定 LFI（读本地文件）**

```bash
# 在靶场上验证路径穿越是否能跳出 Web 目录（无害样例：读系统 hosts 文件）
curl -sS 'http://127.0.0.1:8080/page.php?page=../../../../etc/hosts' | head -5

# 判定要点：若返回内容里出现 hosts 文件内容（127.0.0.1 localhost 等），
# 说明路径拼接未做校验，存在 LFI。
```

**第 3 步：判定 php://filter 读取源码**

```bash
# 用包装器把自身源码以 base64 读出（仅用于本地验证源码是否可被读取）
curl -sS 'http://127.0.0.1:8080/page.php?page=php://filter/convert.base64-encode/resource=page' \
  | base64 -d 2>/dev/null | head -10

# 判定要点：若能还原出 <?php ... 源码，说明包装器可用、源码保护失效。
# 这不是"执行"，而是"读取"——危害在于泄露硬编码凭据与逻辑。
```

**第 4 步：判定 RFI 是否可能**

```bash
# 检查远程包含开关（靶场内执行）
docker exec lfi-lab php -i 2>/dev/null | grep -iE 'allow_url_include|allow_url_fopen'

# allow_url_include=Off（现代默认）时 RFI 基本不可用；
# 若为 On，需要立即关闭（见修复部分）。
```

每一步都只在靶场进行；不要对任何非授权站点做上述请求。

## 0x04 检测规则：从日志里发现文件包含尝试

**1）Sigma：Web 日志中的路径穿越 / 包装器特征**

```yaml
title: File Inclusion Path Traversal or PHP Wrapper Attempt
id: 5c2e9b71-4a83-4d16-9f20-seclog1410
status: experimental
logsource:
  category: webserver
  product: nginx
detection:
  selection:
    cs-uri-query|contains:
      - '../'
      - '..%2f'
      - 'php://filter'
      - 'php://input'
      - 'data://'
  condition: selection
falsepositives:
  - 合法的文件下载/静态资源路径（需核对参数位置）
level: high
```

**2）Nginx 侧快速排查命令**

```bash
LOG=/var/log/nginx/access.log

# 找包含穿越序列或包装器的请求
grep -iE '(\.\./|%2e%2e|php://|data://|file://)' "$LOG" | head -40

# 按来源 IP 聚合，定位扫描源
grep -iE '(\.\./|php://)' "$LOG" | awk '{print $1}' | sort | uniq -c | sort -rn | head -20

# 统计被包含参数命中的 URI
grep -iE '(\.\./|php://)' "$LOG" | awk '{print $7}' | sort | uniq -c | sort -rn | head -20
```

**3）WAF 虚拟补丁（Nginx + ModSecurity 示例规则）**

```apache
SecRule ARGS "@rx (?:\.\./|php://|data://|file://)" \
  "id:1001410,phase:2,deny,status:403,msg:'File inclusion pattern blocked'"
```

> 规则需在你的 WAF 上先以检测模式（log only）观察误报，再切换为拦截。**它不是修复**，只是给代码整改争取时间。

## 0x05 修复与加固

1. **代码层：白名单优先**。把用户输入的"页面名"映射到固定文件列表，而不是拼接路径：

```php
<?php
$allowed = [
    'home'    => __DIR__ . '/pages/home.php',
    'about'   => __DIR__ . '/pages/about.php',
    'contact' => __DIR__ . '/pages/contact.php',
];
$page = $_GET['page'] ?? 'home';
if (!isset($allowed[$page])) {
    http_response_code(404);
    exit('Not found');
}
include $allowed[$page];   // 路径来自白名单，用户无法控制
```

2. **校验兜底**：若必须接受动态文件名，用 `realpath()` 解析后确认结果位于允许的基线目录内，并拒绝任何包装器协议：

```php
<?php
$base = realpath(__DIR__ . '/pages');
$target = realpath(__DIR__ . '/pages/' . basename($_GET['file'] ?? ''));
if ($target === false || strpos($target, $base . DIRECTORY_SEPARATOR) !== 0) {
    http_response_code(403);
    exit('Forbidden');
}
include $target;
```

3. **配置层**：关闭远程包含——`allow_url_include=Off`（现代 PHP 默认）、`allow_url_fopen` 视业务需求最小化；用 `open_basedir` 把 PHP 限制在应用目录。

```bash
# 在 php.ini 中确认（靶场示例）
docker exec lfi-lab sh -c 'php -i | grep -iE "allow_url_include|open_basedir"'
```

4. **纵深防御**：
   - Web 根目录之外的敏感文件设置最小权限，Web 进程账户不应能读；
   - 统一管理入口（front controller）+ 白名单路由，避免散落的 `include $_GET[...]`；
   - 代码审计纳入 CI：对新增 `include/require` 的参数来源做静态检查。

5. **验证闭环**：修复后在靶场上重放第 2、3 步请求，确认返回 403/404 且日志中不再出现源码内容；保留前后对比输出作为整改证据。

## 0x06 常见坑

- **只过滤 `../` 不够**：编码变形、绝对路径、包装器都能绕过简单字符串替换；要用白名单或 `realpath` 校验。
- **以为关了 `allow_url_include` 就万事大吉**：LFI 与 php://filter 读取不需要它，源码泄露风险仍在。
- **WAF 拦截即算修复**：规则有误报且可被变形绕过，代码整改才是根本。
- **php://filter 不一定能"读源码"**：目标文件需被包含流程触及，且输出方式要能回显；判定失败不代表漏洞不存在，需结合代码审计。

## 0x07 参考

- PHP 官方文档 include：https://www.php.net/manual/zh/function.include.php
- PHP 官方文档 流包装器：https://www.php.net/manual/zh/wrappers.php
- OWASP：https://owasp.org/www-community/vulnerabilities/PHP_File_Inclusion
- CWE-22（路径穿越）：https://cwe.mitre.org/data/definitions/22.html
- CWE-98（PHP 远程文件包含）：https://cwe.mitre.org/data/definitions/98.html

## 0x08 授权声明

本文所有自查命令、检测规则与修复步骤，仅用于你自己拥有或已获得明确书面授权的系统与靶场。请勿对任何非授权站点做路径穿越、包装器读取或远程包含尝试；文中的载荷仅为本地验证的最小示例，不构成可直接武器化的利用代码或一键 EXP。所有验证应在隔离靶场使用无害样例完成，技术细节的目标是帮助防守方发现并收敛风险。
