---
id: 1324
title: 防御与绕过
date: 2026-10-19
tags: [漏洞原理, WAF绕过, 2026]
status: published
author: K4
cover: null
---

> 攻击视角的绕过技术笔记，配套防御加固见 web服务安全加固-tomcat篇 系列。

## WAF 绕过总纲

- 库内实战：waf绕过

## SQL 注入绕过

- 语法变形：内联注释 `/*!*/`、大小写、双写（`UNIUNONON`）、编码（URL/Hex/Unicode）
- 逻辑等价：`and 1=1` ↔ `and 2>1`、`||` 替 `or`、`^`/`&` 替 `and`
- 时间与延时：`sleep()`、`benchmark()`、重查询延时
- 边界利用：HPP（参数污染）、JSON/XML 嵌套注入

## XSS 绕过

- 标签/事件变形：`<svg/onload=>`、`<img src=x onerror=#>`
- 编码：HTML 实体、JS 八进制/Unicode 转义、`eval(atob())`
- 场景突破：富文本白名单、Markdown 渲染、SVG/MathML
- 过滤缺失：大小写、注释符分割（`<scri<!-- -->pt>`）

## 命令执行绕过

- 空格：`${IFS}`、`<`、`{cat,/etc/passwd}`
- 关键字：`a=c;at` 拼接、通配符 `c""at`、编码（base64 管道）
- 长度截断：利用 Windows 短文件名、超长路径截断

## 文件上传绕过

- 后缀：双后缀、`.php.`、大小写、`.phtml`、`%00` 截断（老系统）
- 内容：文件头伪造、GIF89a 前缀、图片马 + 解析漏洞
- 解析漏洞：Apache 多后缀、IIS 6.0 目录解析、Nginx 配置错误

## 目录穿越/文件读取绕过

- 编码：`..%2f`、`%252f` 双重编码、UTF-8 超长字节
- 路径规范化差异：`....//`、`..;/`（Tomcat）、反斜杠混用
- 协议利用：`php://filter`、`file://`、`jar:`、`phar:`

## 通用思路

1. 先判断过滤点（前端 JS 还是后端 WAF/代码）
2. 黑名单找漏（变形空间），白名单找逻辑缺陷
3. 利用协议/编码层差异，而非应用层关键词
4. 每个绕过点用靶场验证：xss靶场 · upload-labs · sql-labs

## 关联

- 攻击技术映射：攻击技术映射 (MITRE ATT&CK 技术ID - 我的笔记链接)
- 漏洞原理库：常见漏洞库 (XXE, SSRF, CSRF, RCE等)


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
