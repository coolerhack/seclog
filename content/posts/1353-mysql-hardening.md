---
id: 1353
title: MySQL 安全加固与常见攻击
date: 2026-10-28
tags: [检测运营, MySQL, 2026]
status: published
author: K4
cover: null
---

> MySQL 是 Web 应用与 CMS 后端的核心资产，存储凭据、财务与业务数据，因而成为 SQL 注入、暴力破解、勒索清库的首要目标。本文聚焦**生产环境加固基线**与**主要攻击面**，覆盖官方安全指南与 CIS Benchmark 实践。

## 一、常见攻击面

| 攻击类型 | 原理 / 风险 | 典型后果 |
|---|---|---|
| **SQL 注入（SQLi）** | 应用未对用户输入做参数化，拼接 SQL 字符串 | 绕过认证、拖库、改记录、借 `INTO OUTFILE` 写文件（MySQL 官方明确其为高频高危向量） |
| **公网暴露 3306** | `bind-address=0.0.0.0` 且无防火墙，自动化 bot 扫描爆破 | 未授权访问、勒索删表 |
| **弱口令 / 暴力破解** | root 无密码、常见弱密码、共享账号 | 直接接管数据库 |
| **FILE / LOCAL INFILE 滥用** | `FILE` 权限或 `LOAD DATA LOCAL INFILE` 开启 | 读 `/etc/passwd` 等系统文件、向客户端/服务端写任意文件 |
| **UDF 提权 / 不安全插件目录** | 低权账号借 UDF、恶意插件提权到系统 | 主机沦陷 |
| **版本漏洞（RCE / 提权 / DoS）** | 老旧 MySQL/MariaDB 存在已知 CVE | 远程代码执行 |
| **明文传输与存储** | 查询走明文、库文件未加密 | 网络嗅探、磁盘泄露 |

> **关键认知**：MySQL 多数入侵是"经由应用层"而非直连数据库——应用漏洞（SQLi）比数据库直连更常见（PeakTutors / ThreatNG）。

## 二、安全加固基线

### 2.1 初始化清理（必做第一步）

部署后立即执行官方脚本，对齐 CIS Level 1 基础控制（DPTCLOUD / OneUptime）：

```bash
mysql_secure_installation
# 交互完成：设 root 强密码、删匿名账号、禁远程 root、删 test 库、重载权限
```

或手动等价操作：

```sql
DROP USER IF EXISTS ''@'localhost';
DROP USER IF EXISTS ''@'::1';
DROP DATABASE IF EXISTS test;
-- 确认无空密码账号
SELECT User, Host FROM mysql.user WHERE authentication_string = '';
```

### 2.2 网络绑定与访问控制（最高优先级）

```ini
# /etc/mysql/mysql.conf.d/mysqld.cnf
[mysqld]
bind-address = 127.0.0.1          # 仅本机；同机 Web 用 localhost；云上用私有 IP
# skip-name-resolve = ON           # 跳过 DNS 反解，更快更安全
```

```bash
# 验证只监听回环/私有 IP，绝不 0.0.0.0
netstat -tlnp | grep 3306
```

> 即使绑定私有 IP，云环境仍需**安全组/防火墙**封禁公网 3306（CIS 社区 / Decryption Digest）。MySQL 官方：用 `nmap`/`telnet host 3306` 自检端口是否对外可达（dev.mysql.com）。

### 2.3 账号最小化与密码策略

```sql
-- 禁用远程 root、禁止 '%' 通配主机登录
-- 每个应用独立账号，按库+操作授权，限制来源 IP
CREATE USER 'appuser'@'10.0.0.0/255.0.0.0' IDENTIFIED BY '长随机密钥';
GRANT SELECT, INSERT, UPDATE ON app_db.* TO 'appuser'@'10.0.0.0/255.0.0.0';
-- 绝不用 GRANT ALL ON *.* 或 'user'@'%'

-- 启用密码校验插件（生产建议 ≥12 位，DBA 90 天过期）
INSTALL PLUGLE validate_password;            -- 视版本
SET GLOBAL validate_password.length = 12;
SET GLOBAL default_password_lifetime = 90;

-- 使用强认证插件（8.0 默认 caching_sha2_password）
SELECT User, Host, plugin FROM mysql.user;
ALTER USER 'appuser'@'%' IDENTIFIED WITH caching_sha2_password BY 'NewSecurePass!';
```

### 2.4 高危特性关闭

```ini
[mysqld]
local-infile = 0               # 关 LOCAL INFILE，防文件读/写滥用
symbolic-links = 0             # 关符号链接（8.4+ 已弃用，可省略）
general_log = OFF              # 关通用查询日志（含明文查询）
secure_file_priv = /var/lib/mysql-files/   # 限制文件读写目录
# require_secure_transport = ON # 强制 SSL/TLS（配好证书后开启）
```

```sql
REVOKE FILE  ON *.* FROM 'appuser'@'%';   -- FILE 可读写 OS 文件
REVOKE SUPER ON *.* FROM 'appuser'@'%';   -- SUPER 可改全局变量/杀连接
```

### 2.5 传输加密与审计

- **TLS**：`require_secure_transport=ON`，`tls_version=TLSv1.2,TLSv1.3`（CIS MySQL 8.0 Benchmark v1.3.0）。
- **审计**：MySQL Enterprise Audit 或 MariaDB Audit Plugin，记录连接、失败登录、Schema 变更、查询，满足 PCI DSS/HIPAA/GDPR（ThreatNG）。
- **文件权限**：数据目录仅 `mysql` 用户可访问（`chmod 700 /var/lib/mysql`）；配置文件 `chmod 640`、属主 `root:mysql`（OneUptime）。
- **运行身份**：**绝不**以 Unix `root` 运行 `mysqld`，用专属低权 `mysql` 用户（官方安全指南强烈建议）。
- **分级**：CIS 分 L1（通用）、L2（高安全）两层；生产至少达 L1。

## 三、加固检查清单（速查）

- [ ] `mysql_secure_installation` 已执行（无匿名/空密码、删 test、禁远程 root）
- [ ] `bind-address` 非 `0.0.0.0`，防火墙封公网 3306
- [ ] 应用账号按库+操作授权，限制来源 IP，无 `GRANT ALL` / `'%'`
- [ ] `validate_password` 启用，长度 ≥12，过期策略设置
- [ ] `local-infile=0`、`secure_file_priv` 已设、`FILE`/`SUPER` 已从非管理员回收
- [ ] 认证插件为 `caching_sha2_password`；`require_secure_transport=ON` + TLS≥1.2
- [ ] 审计插件开启；数据目录/配置文件权限收紧；`mysqld` 以非 root 运行
- [ ] 版本最新，监控 CVE；禁用未用功能

## 四、应急响应要点（发现被入侵）

- 查异常账号：`SELECT User,Host FROM mysql.user WHERE Super_priv='Y' OR authentication_string='';`
- 查异常连接与权限：`SHOW GRANTS FOR 'x'@'h';`、排查 `FILE`/`SUPER` 滥用。
- 查可疑文件写操作：`SELECT ... INTO OUTFILE`、`LOAD DATA` 审计记录。
- 应用层：优先复查 Web 日志中的注入特征（见《日志分析实战》），应用被攻破往往是数据库失守的入口。
- 数据恢复：依赖加密备份（TDE/备份加密），而非裸库文件。

## 参考来源

1. MySQL 官方 — Security Guidelines（防火墙、密码、端口 3306 自检）：<https://dev.mysql.com/doc/refman/8.0/en/security-guidelines.html>
2. MySQL 官方 — Making MySQL Secure Against Attackers（FILE/SUPER、非 root 运行、symlinks）：<https://dev.mysql.com/doc/refman/26.10/en/security-against-attack.html>
3. CIS MySQL Benchmark（Enterprise/Community 8.4 & 9.7，L1/L2 分级）：<http://mailto:mleith@mysql.com/products/enterprise/cisbenchmark.html>
4. CIS MySQL 8.0 Benchmark v1.3.0 实践解读（密码策略、TLS、require_secure_transport）：<https://cis.blacklabs.team/mysql-8.html>
5. Configure MySQL for CIS Benchmarks（文件权限、mysqld.cnf 设置、删匿名账号）：<https://oneuptime.com/blog/post/2026-03-31-mysql-configure-cis-benchmarks/view>
6. MySQL Security Hardening 2026（最小权限、bind-address、validate_password）：<https://www.decryptiondigest.com/blog/mysql-database-security-hardening-cis-benchmark-guide>
7. MySQL Hardening（弱口令、3306 暴露、SQLi、UDF 提权、版本漏洞）：<https://www.think.peaktutors.com/index.php?title=MySQL_Hardening>
8. MySQL 安全术语与攻击向量（SQLi、暴露、LOCAL INFILE、RBAC、TDE、审计）：<http://www.threatngsecurity.com/glossary/mysql>
9. LEMP/LAMP 加固含 mysql_secure_installation 与账号最小化 — DPTCLOUD：<https://dptcloud.vn/en/blog/enterprise-hardening-securing-lamplemp-stack-web-servers-via-cis-benchmarks>


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
