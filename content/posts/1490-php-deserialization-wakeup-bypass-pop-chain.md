---
id: 1490
title: 反序列化一：PHP __wakeup 绕过与 POP 链的成因、检测与加固（防守方视角）
date: 2026-12-21
tags: [漏洞原理, PHP反序列化, POP链, 2026]
status: published
author: K4
cover: null
---

PHP 反序列化漏洞长期位居 Web 高危问题之列。很多人对它的印象停留在「能 RCE」，但对防守方而言，真正需要搞清楚的是三件事：**为什么一个 `unserialize()` 会把数据变成代码**、**`__wakeup` 绕过到底绕过了什么**、以及**POP 链是怎么把多个无害类串成危险调用链的**。本文只讲原理与防御，给出可照做的自查命令、检测规则与加固建议，帮助你在自己的代码库里定位风险。所有操作仅用于**授权环境下的防御验证**。

## 0x00 引言：数据怎么会变成代码

`unserialize()` 的作用是把一段序列化字符串还原成 PHP 对象。问题在于：还原对象时，PHP 会自动调用一系列**魔术方法**（`__wakeup`、`__construct`、`__destruct`、`__toString` 等）。如果这些魔术方法里做了「危险的事」（写文件、发请求、执行命令、调用其他对象的方法），那么只要攻击者能控制序列化字符串里的**类名与属性**，就能间接触发这些行为。

一句话概括成因：**反序列化把「对象图」的控制权交给了外部输入，而对象的生命周期回调会执行代码**。防御的核心不是「过滤序列化字符串」，而是「不反序列化不可信数据」或「限制能被还原的类」。

## 0x01 原理/背景

### 1. 魔术方法与反序列化时序

- `unserialize()` 解析字符串时，先创建对象（**不调用 `__construct`**），随后若定义了 `__wakeup()` 则调用它来重建资源；
- 对象销毁或脚本结束时调用 `__destruct()`；
- 对象被当字符串使用时调用 `__toString()`。

因此攻击者关心的不是「构造函数」，而是**反序列化后自动触发的回调**（`__wakeup` / `__destruct` / `__toString`）。

### 2. `__wakeup` 绕过是什么

早期一些类在 `__wakeup()` 里做初始化/校验（例如重新打开文件、重置状态），试图以此抵消反序列化带来的副作用。CVE-2016-7124（PHP 5.6.25 / 7.0.10 之前）指出：当序列化字符串中声明的**对象属性个数大于实际个数**时，解析器会跳过 `__wakeup()` 的调用。这就是常说的「`__wakeup` 绕过」。

需要强调：这是**老版本 PHP 的解析缺陷**，现代 PHP 已修复。今天谈它更多是为了理解「防御逻辑不能建立在 `__wakeup` 一定会被调用」这一假设上——**不要依赖魔术方法做安全校验**。

### 3. POP 链（Property-Oriented Programming）

单个危险魔术方法往往不够。POP 链的思路是：程序里有很多类，各自的魔术方法做了「一点点」事（比如 `__destruct` 调用某个对象的 `close()`，`__toString` 拼接某个属性）。攻击者把这些类**按调用关系串起来**，让一个对象的析构最终层层调用到危险函数（如 `file_put_contents`、`system`）。

关键点：
- 每个类本身可能都是「无害」的，危险来自**组合**；
- 因此「审计单个类是否危险」不足以发现问题，要看**Magic 方法 → 可控属性 → 可被调用的方法**这条链。

> 边界说明：本文不给出任何可直接用于攻击真实目标的完整 POP 链或一键 EXP。下面仅用最小的教学示例说明机理，目的是让防守方看懂日志与代码里的风险信号。

## 0x02 环境与前置条件（仅靶场）

- 一台隔离靶机（本地 Docker 或虚拟机，断网或仅主机网络）；
- PHP 环境（建议现代 8.x，用于对比「已修复」行为）与代码审计工具；
- 基础工具：`php`、`grep`、`semgrep`（可选）、编辑器。

```bash
# 准备隔离实验目录（示例）
mkdir -p ~/php-deser-lab && cd ~/php-deser-lab
# 只读确认 PHP 版本与相关配置
php -v | head -2
php -i 2>/dev/null | grep -iE 'unserialize|disable_functions|open_basedir' | head
```

## 0x03 分步实操：防守方如何定位与验证

> 以下步骤目的是**在自己的靶机上理解原理、验证防御是否生效**，不涉及对第三方系统的利用。

### 步骤一：在教学示例中观察时序

用一个最小示例观察「反序列化会触发 `__wakeup` / `__destruct`」，注意这里只写标记文件，不做任何危险操作：

```php
<?php
// 仅教学：观察反序列化触发的魔术方法时序，不执行危险操作
class Demo {
    public $marker = "none";
    public function __wakeup()  { error_log("DEMO: __wakeup called"); }
    public function __destruct(){ error_log("DEMO: __destruct called, marker=" . $this->marker); }
}
// 用受控的本地字符串，观察调用顺序（仅自己的靶机）
$payload = 'O:4:"Demo":1:{s:6:"marker";s:5:"local";}';
$obj = unserialize($payload);
error_log("DEMO: after unserialize");
```

运行并查看错误日志，确认反序列化确实调用了 `__destruct`。这一步是理解后续所有内容的基础。

### 步骤二：在自己的代码库里定位 `unserialize()` 入口

```bash
# 1) 全局搜索反序列化调用点
grep -RniE '\bunserialize\s*\(' /var/www /opt/apps 2>/dev/null | head -80

# 2) 关注是否对外部可控数据反序列化（$_GET/$_POST/$_COOKIE/请求体）
grep -RniE 'unserialize\s*\(\s*\$_|unserialize\s*\([^)]*(POST|GET|COOKIE|body|input)' \
  /var/www /opt/apps 2>/dev/null | head -60

# 3) 用 semgrep 做更语义化的扫描（若已安装）
semgrep --config 'p/php' --pattern 'unserialize(...)' /var/www 2>/dev/null | head -80
```

判定要点：只要看到 `unserialize()` 的参数来自请求参数、Cookie、缓存或数据库里的用户可控字段，就应判定为高风险入口。

### 步骤三：枚举危险的魔术方法与可被串联的方法

```bash
# 1) 列出所有魔术方法定义，逐一审阅其中的敏感调用
grep -RniE 'function\s+__(wakeup|destruct|toString|unserialize|invoke|call)\b' \
  /var/www /opt/apps 2>/dev/null | head -100

# 2) 在魔术方法附近查找危险 sink（写文件/命令/请求/反序列化）
grep -RniE '(file_put_contents|fwrite|unlink|system|exec|shell_exec|passthru|eval|assert|curl_exec|include|require)' \
  /var/www /opt/apps 2>/dev/null | head -100

# 3) 把两类结果交叉比对：魔术方法能触达哪些 sink，就是需要重点审计的 POP 链候选
```

这一步是防御的核心产出：**一张「魔术方法 → 可控属性 → 危险 sink」的清单**。

## 0x04 检测与防御

**代码层（根治）**：

1. **不反序列化不可信数据**：优先用 `json_decode()` 等数据格式替代 `unserialize()`；JSON 只还原数据，不还原对象行为。
2. **限制可还原的类**：若必须用 `unserialize()`，使用第二参数 `allowed_classes` 白名单：
   ```php
   // 只允许已知安全的类，其余还原为 __PHP_Incomplete_Class
   $obj = unserialize($data, ['allowed_classes' => ['SafeDto']]);
   ```
3. **不在魔术方法里做安全校验或危险操作**：`__wakeup` 可能被跳过（历史缺陷），`__destruct` 一定会在对象销毁时执行——它们都不是可靠的信任边界。
4. **最小权限**：Web 进程以非特权用户运行，配合 `open_basedir` 限制文件访问范围，`disable_functions` 收敛危险函数。

**运行时检测（Sigma 骨架）**：

```yaml
title: PHP Unserialize of Request Data - Possible Deserialization Attack
status: experimental
logsource:
  product: php
  service: app
detection:
  selection:
    Message|contains:
      - 'unserialize'
      - '__destruct'
      - '__wakeup'
  filter:
    Message|contains: 'allowed_classes'
  condition: selection and not filter
falsepositives:
  - 合法的内部对象缓存反序列化
level: high
```

**WAF 侧说明**：序列化载荷以 `O:<len>:"Class":...` 形式出现，可在 HTTP 请求体中对这类模式及常见危险类名做**告警**（注意误报），但不应把它当作确证性拦截依据；根治仍在代码层。

## 0x05 常见坑

- **以为过滤了 `__wakeup` 就安全**：防御不能依赖魔术方法一定被调用；要在入口禁止反序列化可控数据。
- **只审计单个类**：POP 链是组合攻击，必须看「魔术方法 → sink」的调用链。
- **只搜索 `unserialize(` 字面量**：框架可能封装了反序列化（如缓存组件、Session 处理器），要一并审计。
- **allowed_classes 白名单写太宽**：把业务里所有类都放进去等于没限制，白名单应只包含纯数据 DTO。
- **在日志里记录完整序列化载荷**：可能包含敏感属性，注意脱敏与访问控制。

## 0x06 参考

- PHP 官方手册 `unserialize()` 与 `allowed_classes`：<https://www.php.net/manual/zh/function.unserialize.php>
- OWASP Deserialization Cheat Sheet：<https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html>
- CWE-502 不安全反序列化：<https://cwe.mitre.org/data/definitions/502.html>
- CVE-2016-7124（`__wakeup` 绕过历史缺陷）：<https://nvd.nist.gov/vuln/detail/CVE-2016-7124>

## 0x07 授权声明

本文所有自查命令、检测规则与加固步骤，仅用于**你自己拥有或已获得明确书面授权的系统**上的防御验证与安全加固。文中示例仅为教学用途的最小片段，**不构成也不提供可直接武器化的完整 POP 链或一键 EXP**。请勿对未授权系统发送构造的序列化数据或尝试触发代码执行；发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
