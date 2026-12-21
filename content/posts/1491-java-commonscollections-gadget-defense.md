---
id: 1491
title: 反序列化二：Java gadget 链（CommonsCollections）成因逐层拆解与加固（防守方视角）
date: 2026-12-21
tags: [漏洞原理, Java反序列化, gadget链, 2026]
status: published
author: K4
cover: null
---

Java 反序列化漏洞的知名度，很大程度上来自 Apache CommonsCollections（CC）这类**gadget 链**。对防守方来说，记住某条链的「成品 payload」没有意义——链会过期、库会升级。真正有长期价值的是理解：**为什么一个 `readObject()` 能变成代码执行**、**gadget 链的每一层在解决什么问题**、以及**如何在自己的应用里系统性地发现和阻断这类风险**。本文从防御视角逐层拆解机理，给出可照做的自查命令、检测规则与加固建议，不提供任何可直接武器化的完整利用代码。所有操作仅用于**授权环境下的防御验证**。

## 0x00 引言：从「读对象」到「执行代码」

Java 的 `ObjectInputStream.readObject()` 会把字节流还原成对象。反序列化本身只是数据还原，但有两个特性让它变得危险：

1. **自动回调**：对象在反序列化时会执行 `readObject()`、`readResolve()` 等自定义方法；
2. **运行时多态**：反序列化得到的对象，其方法调用在运行期才决定绑定到哪个实现。

如果一个类在反序列化回调里调用了某个接口方法，而接口的实现类可以被攻击者选择，那么攻击者就能把「一次无害的方法调用」替换成「一次危险行为」。gadget 链就是把若干这样的类拼起来，从 `readObject()` 起步，层层转发，最终到达能执行命令或加载远程代码的 sink。

## 0x01 原理/背景：gadget 链的四层结构

虽然具体链有几十条（CC1–CC7 等），但抽象结构高度一致，可拆成四层。理解这四层，就能看懂任何一条链的检测与防御逻辑。

### 第 1 层：入口源（Source）——触发反序列化的容器

常见的入口是能反序列化并调用 `readObject()` 的类。在 Java 里，最典型的是 `java.util.PriorityQueue`、`HashMap`、`Hashtable`、`TreeMap` 等集合类：它们在反序列化时会重建内部结构，过程中会调用元素的比较器/哈希方法。这一层的作用是**在反序列化阶段自动触发后续调用**，无需额外动作。

### 第 2 层：转发器（Transformer / Invoker）——把调用变成「可执行行为」

以 CommonsCollections 为例，`Transformer` 接口有一个 `transform(Object)` 方法。链条利用的是它的若干实现：

- `InvokerTransformer`：通过反射调用指定对象的指定方法（method name + 参数由外部传入）；
- `ConstantTransformer`：恒定返回某个对象；
- `ChainedTransformer`：把多个 Transformer 串起来，前一个的输出作为后一个的输入。

关键抽象：**`InvokerTransformer` 把「方法名字符串」变成了「实际的方法调用」**。这正是「数据变代码」的转折点——原本是配置数据的方法名，经过反射成了可执行动作。

### 第 3 层：桥接（Map 装饰）——让调用在反序列化时被触发

`TransformedMap` / `LazyMap` 这类 Map 装饰器会在 `put`/`get` 时调用 Transformer。链条把第 2 层的 Transformer 塞进装饰 Map，再让第 1 层的集合在反序列化时对这个 Map 做操作（`put`/`get`/比较），从而把「反序列化」和「Transformer 执行」接起来。

### 第 4 层：终点（Sink）——真正危险的动作

链的末端通常是 `Runtime.exec(...)` 或 `Method.invoke(...)` 指向危险方法（如 `ClassLoader#defineClass` 加载字节码）。当第 2 层的 `InvokerTransformer` 被配置为调用 `Runtime` 的方法时，整条链就闭合了。

> 四层小结：`readObject()`（源）→ 集合重建时调用 Map 操作（桥）→ `ChainedTransformer` 逐个 `transform`（转发）→ `Runtime.exec` / `defineClass`（终点）。 defenses 可以在任意一层切断。

> 边界说明：本文刻意不写出可直接复制运行的完整 gadget 构造代码（不在文中拼装 `ChainedTransformer` 数组与具体参数），以免成为一键 EXP。下面只给防守方所需的定位、检测与加固方法。

## 0x02 环境与前置条件（仅靶场）

- 一台隔离靶机（本地 Docker 或虚拟机，断网或仅主机网络）；
- JDK 与构建工具（用于本地验证依赖版本，不做对外利用）；
- 代码审计/依赖扫描工具：`grep`、`mvn dependency:tree`、OWASP Dependency-Check（可选）、Serialization 过滤器配置。

```bash
# 只读确认本机 JDK 与 Maven 环境
java -version 2>&1 | head -3
mvn -version 2>&1 | head -3
```

## 0x03 分步实操：防守方如何定位与验证

> 以下步骤目的是**在自己的应用与代码库里定位风险、验证防御是否生效**，不涉及对第三方系统的利用。

### 步骤一：盘点反序列化入口

```bash
# 1) 搜索直接使用 ObjectInputStream / readObject 的代码
grep -RniE 'ObjectInputStream|\.readObject\s*\(|readUnshared' /opt/apps /srv 2>/dev/null | head -100

# 2) 关注常见框架的反序列化配置入口（WebLogic/JBoss/Fastjson 等历史重灾区）
grep -RniE 'Deserializer|ObjectMapper|enableDefaultTyping|@ type|Fastjson|parseObject' \
  /opt/apps /srv 2>/dev/null | head -100

# 3) 查看对外暴露的接口是否接受二进制/序列化数据
grep -RniE 'application/x-java-serialized-object|Base64.*decode.*readObject' \
  /opt/apps /srv 2>/dev/null | head -60
```

判定要点：任何把**外部可控字节流**交给 `readObject()` 的地方，都是需要重点审计的入口。

### 步骤二：盘点依赖里的高危 gadget 库与版本

```bash
# 1) 列出依赖树，查找 commons-collections 与版本
mvn -q dependency:tree 2>/dev/null | grep -iE 'commons-collections|commons-beanutils|romez|spring-beans' | head -40

# 2) 在打包产物中查找相关 jar 及版本
find /opt/apps -name '*.jar' 2>/dev/null | grep -iE 'commons-collections|commons-beanutils|groovy' | head -40

# 3) 检查是否存在已知危险方法调用（反射执行 / 类加载）
grep -RniE 'InvokerTransformer|ChainedTransformer|Runtime\.getRuntime|defineClass' \
  /opt/apps /srv 2>/dev/null | head -80
```

说明：CommonsCollections 3.2.2 与 4.1 等版本修复了部分反序列化问题，但**依赖升级不能替代输入侧防御**——新的 gadget 仍可能被发现。

### 步骤三：验证反序列化过滤器是否生效

在自己的靶机上，用一个无害对象验证「过滤器是否能拒绝非白名单类」，观察被拒绝时的日志：

```java
// 仅教学：验证 JEP 290 反序列化过滤器能否拒绝非白名单类（不做危险操作）
ObjectInputStream ois = new ObjectInputStream(inputStream);
ois.setObjectInputFilter(info -> {
    Class<?> c = info.serialClass();
    if (c != null && !c.getName().startsWith("com.example.safe")) {
        return ObjectInputFilter.Status.REJECTED;
    }
    return ObjectInputFilter.Status.UNDECIDED;
});
// 用受控的本地字节流验证：白名单内对象通过，白名单外对象被拒绝
```

## 0x04 检测与防御

**根治（输入侧）**：

1. **不反序列化不可信数据**：优先用 JSON/Protobuf 等纯数据格式替代 Java 原生序列化。
2. **启用反序列化过滤器（JEP 290）**：通过 `jdk.serialFilter` 或 `setObjectInputFilter` 设置白名单，默认拒绝未知类。这是最有效的运行时防线。
   ```bash
   # 示例：全局过滤器允许的包前缀与最大深度/数组长度
   -Djdk.serialFilter=com.example.safe.*;!*
   ```
3. **升级高危 gadget 库**：将 commons-collections、commons-beanutils 等升级到修复版本，并持续跟踪新增 gadget。
4. **最小权限**：以非 root 运行 JVM，限制其文件系统与网络权限，降低 `Runtime.exec` 落地后的影响。

**运行时检测（Sigma 骨架）**：

```yaml
title: Java Deserialization of Untrusted Data - Possible Gadget Chain
status: experimental
logsource:
  product: java
  service: app
detection:
  selection:
    Message|contains:
      - 'InvalidClassException'
      - 'filter status: REJECTED'
      - 'ObjectInputStream'
      - 'InvokerTransformer'
  condition: selection
falsepositives:
  - 合法的内部 RMI/JMS 反序列化
level: high
```

**主机侧说明**：gadget 链在反序列化阶段没有稳定字节级特征（合法 Java 序列化也用同样的类结构），不建议上线宣称「检测 CC 链」的确证签名。更可靠的是监控**反序列化过滤器拒绝日志**、**非白名单类被加载**、以及**Web 进程派生 shell 子进程**（如 `java` 派生 `sh`/`bash`）等行为信号。

## 0x05 常见坑

- **只升级库就以为万事大吉**：新 gadget 会不断被发现，输入侧过滤才是根治。
- **过滤器写成黑名单**：黑名单永远列不全，应写白名单（`允许包前缀;!*`）。
- **忽略第三方框架**：很多反序列化入口藏在框架/中间件里（RMI、JMS、JMX、Web 框架的参数绑定），要一并审计。
- **过滤器只配在入口应用**：网关、消息消费者、缓存客户端都可能反序列化，需覆盖全链路。
- **以 root 运行 JVM**：一旦链闭合，`Runtime.exec` 直接拿到高权限，务必降权。

## 0x06 参考

- JEP 290：Filter Incoming Serialization Data：<https://openjdk.org/jeps/290>
- Oracle 反序列化过滤指南：<https://docs.oracle.com/javase/10/core/serialization-filtering1.htm>
- OWASP Deserialization Cheat Sheet：<https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html>
- CWE-502 不安全反序列化：<https://cwe.mitre.org/data/definitions/502.html>
- Apache CommonsCollections 安全公告：<https://commons.apache.org/proper/commons-collections/security-reports.html>

## 0x07 授权声明

本文所有自查命令、检测规则与加固步骤，仅用于**你自己拥有或已获得明确书面授权的系统**上的防御验证与安全加固。文中对 gadget 链的逐层拆解**仅为教学原理说明，不构成也不提供可直接武器化的完整利用代码或一键 EXP**。请勿对未授权系统发送构造的序列化数据或尝试触发代码执行；发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
