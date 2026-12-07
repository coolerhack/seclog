---
id: 1425
title: XXE 漏洞：从任意文件读取到 SSRF 打内网的防御视角
date: 2026-12-07
tags: [漏洞原理, XXE, XML解析器, 2026]
status: published
author: K4
cover: null
---

XML 外部实体（XML External Entity, XXE）是一类"解析器替攻击者做事"的漏洞：应用把用户提交的 XML 交给一个默认允许解析外部实体的 XML 解析器，解析器就会按文档里的声明去读本地文件、访问内部 URL，甚至把结果回显到响应里。本文用隔离靶场里的自建标记文件演示判定流程，重点放在**怎么关掉外部实体、怎么审计代码、怎么写检测规则**。所有操作仅用于**授权环境下的防御验证**。

## 0x00 引言：XXE 的两个方向

XXE 的影响通常沿两条线展开：

- **任意文件读取**：外部实体指向本地文件，解析器读到的内容被回显、写入错误信息，或经二次处理泄漏；
- **SSRF / 内网探测**：外部实体指向内部 URL，服务器代替攻击者发起请求，可探测内网服务、访问云元数据端点（在云环境中影响会显著放大）。

有时两者会串起来：先读本地配置拿到内网地址或凭据，再用 SSRF 访问内部服务。防御的关键不是"过滤掉某些文件名"，而是**让解析器根本不解析外部实体**。

## 0x01 原理/背景：外部实体是怎么被"执行"的

一份 XML 文档可以在 `DOCTYPE` 中声明实体，实体既可以内嵌文本，也可以指向外部资源（URI）：

```
DOCTYPE 声明 → ENTITY 指定 SYSTEM/PUBLIC 标识符与外部 URI
  → 解析器在遇到 &实体名; 引用时解析该 URI
  → 把结果作为文本内容插入文档树
```

问题在于：许多 XML 解析器默认会处理这些声明。于是"输入数据"变成了"让服务器读取资源或发请求的指令"。关键点有三个：

1. 触发前提是应用接受 XML 输入，且解析器允许 DOCTYPE / 外部实体；
2. 回显不是必需的——即使不回显，也可能通过响应时间、错误信息或带外通道形成盲 XXE；
3. 现代语言的标准库行为并不一致，有的默认安全，有的默认危险，第三方库又各有一套开关。

因此防御要落在**解析器配置**上，且要在每种语言/库上逐一确认。

## 0x02 环境或前置条件

- 隔离的测试目录与自建标记文件，不含任何真实敏感数据；
- Python 3.9+，`pip install defusedxml`；或你自己的 Java/PHP 测试工程；
- 一个你能查看访问日志的自建靶场服务；
- 所有测试在隔离网络内进行，不与生产环境互通。

准备自建标记文件（**只用你自己创建的文件**）：

```bash
mkdir -p /tmp/xxe-lab
printf 'XXE-LAB-MARKER' > /tmp/xxe-lab/marker.txt
ls -l /tmp/xxe-lab/marker.txt
```

## 0x03 分步实操：判定 → 修复 → 验证

### 步骤 1：代码审计，找出危险解析入口

```bash
# Python：标准库 xml.etree / minidom / lxml 的默认配置
rg -n 'xml\.etree|ElementTree|minidom|lxml|etree\.parse|fromstring' \
  -g '*.py' . | head -80

# Java：DocumentBuilderFactory / SAXParserFactory / Transformer
rg -n 'DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|setFeature|setXIncludeAware' \
  -g '*.java' . | head -80

# PHP：simplexml / DOMDocument / xml_parse
rg -n 'simplexml_load|DOMDocument|libxml_disable_entity_loader|xml_parse' \
  -g '*.php' . | head -80

# 全局搜索与 XML 上传/接口相关的路由
rg -niE 'content-type.*xml|application/xml|text/xml|@Consumes.*XML' \
  -g '*.java' -g '*.py' -g '*.php' -g '*.js' . | head -80
```

判定标准：任何直接把请求体交给解析器、且没有显式禁用 DOCTYPE/外部实体的调用点，都是候选风险点。

### 步骤 2：在隔离靶场做最小化判定

下面这份测试文档**只引用你自己创建的标记文件**，不要替换成任何真实系统路径；把它提交给你自己的靶场解析器：

```xml
<!DOCTYPE r [<!ENTITY t SYSTEM "file:///tmp/xxe-lab/marker.txt">]>
<r>&t;</r>
```

判定：

- 响应或解析结果中出现 `XXE-LAB-MARKER` → 外部实体未被禁用，存在 XXE；
- 解析器直接拒绝含 `DOCTYPE` 的文档 → 配置正确；
- 不回显但日志出现对 `/tmp/xxe-lab/marker.txt` 的读取 → 盲 XXE，同样需要修复。

云环境的额外检查：确认 169.254.169.254 等元数据地址不能从应用进程访问；这不是 XXE 的根治手段，但能把"SSRF 方向"的影响压下来。

### 步骤 3：按语言修复解析器配置

**Python——用 defusedxml 替代标准库解析不可信输入：**

```python
from defusedxml import ElementTree as DefusedET

def parse_untrusted_xml(data: bytes):
    # defusedxml 默认禁用外部实体与 DTD 展开
    return DefusedET.fromstring(data)
```

**Java——显式关闭 DOCTYPE 与外部实体：**

```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
DocumentBuilder builder = dbf.newDocumentBuilder();
```

**PHP——禁用实体加载并禁止网络访问：**

```php
<?php
if (PHP_VERSION_ID < 80000) {
    libxml_disable_entity_loader(true);
}
$dom = new DOMDocument();
// LIBXML_NONET 阻止加载网络外部资源
$dom->loadXML($xmlInput, LIBXML_NONET);
```

同时应在入口处做内容与大小约束：拒绝 `application/xml` 以外的 Content-Type（如果业务不需要 XML），限制请求体大小，并用 WAF 规则拒绝含 `DOCTYPE`/`ENTITY` 的输入（作为纵深防御，不能替代解析器加固）。

### 步骤 4：回归验证

```bash
# 修复后重放步骤 2 的最小化文档：期望解析失败且不出现标记字符串
# 把响应保存到你自己的临时文件后检索
curl -sS -H 'Content-Type: application/xml' --data-binary @/tmp/xxe-lab/test.xml \
  http://127.0.0.1:8080/api/import -o /tmp/xxe-lab/response.txt
grep -c 'XXE-LAB-MARKER' /tmp/xxe-lab/response.txt   # 期望 0
```

注意：这条命令只对你的靶场地址执行；不要对第三方系统提交 XML 测试数据。

## 0x04 检测或防御

**Suricata 规则示例**（在反向代理/_ids 网段验证后启用）：

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"SECLOG XML DOCTYPE external entity probe"; \
  flow:established,to_server; \
  http.request_body; content:"<!DOCTYPE"; nocase; \
  http.request_body; content:"<!ENTITY"; nocase; distance:0; \
  sid:2026125701; rev:1;)
```

**WAF/SIEM 检测规则（Sigma 风格）**：

```yaml
title: XML 请求中包含 DOCTYPE 或外部实体声明
logsource:
  category: webserver
detection:
  selection:
    cs-content-type|contains: 'xml'
    request_body|contains|all:
      - '<!DOCTYPE'
      - '<!ENTITY'
  condition: selection
falsepositives:
  - 内部系统间约定使用 DTD 的合法 XML 交换（需备案并限定来源）
level: medium
```

**分层防御清单**：

1. 解析器默认禁用 DOCTYPE 与外部实体；不可信输入统一走安全封装（如 `defusedxml`）；
2. 入口处限制 Content-Type 与请求体大小，非必要不开放 XML 上传；
3. 出站流量做白名单，应用进程不应能访问云元数据地址与任意内网端口；
4. 错误信息不回显解析细节，避免把文件内容带进错误响应；
5. 对 XML 接口单独记录请求体摘要（脱敏），便于回溯是否有实体声明；
6. 依赖库升级并纳入 SCA 扫描，关注解析器自身的安全公告。

## 0x05 常见坑

- **只黑名单词文件名**：`<!ENTITY` 的写法和编码变体很多，黑名单永远追不上；要关能力而不是拦字符串。
- **以为不回显就安全**：盲 XXE 可以通过错误信息、时间差或带外请求泄漏数据。
- **各语言默认值想当然**：有的库默认禁用外部实体，有的不禁用；必须按实际使用的库和版本验证。
- **只用 WAF 不做代码修复**：WAF 规则可被编码/分块等变形绕过，且 JSON 转 XML 的内部接口根本不经过 WAF。
- **在云上忽略元数据端点**：XXE 的 SSRF 方向会直接撞上实例凭据，务必配合网络层限制。
- **测试时使用真实敏感文件**：任何验证都只使用自建标记文件，避免把生产数据写进日志或响应。

## 0x06 参考

- OWASP XXE Prevention Cheat Sheet：<https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html>
- CWE-611（XML 外部实体引用限制不当）：<https://cwe.mitre.org/data/definitions/611.html>
- defusedxml 文档：<https://github.com/tiran/defusedxml>
- Java DocumentBuilderFactory 安全特性说明：<https://docs.oracle.com/en/java/javase/17/docs/api/javax/xml/parsers/DocumentBuilderFactory.html>

## 0x07 授权声明

本文所有命令、最小化测试文档、检测规则与代码示例，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、代码审计与安全加固。请勿对未授权系统提交构造的 XML 或尝试读取任意文件。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
