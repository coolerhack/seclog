---
id: 1400
title: 数据库被拖库的取证与加固：从异常导出到收口的完整流程
date: 2026-12-04
tags: [应急响应, 数据库, 取证, 2026]
status: published
author: K4
cover: null
---

拖库事件的价值判断不在于"表被读了多少行"，而在于三件事：数据到底出没出网、入口在哪里、还能不能堵上。很多团队一发现异常查询就急着重启数据库或改账号口令，结果把审计日志和临时文件一起抹掉，最后既说不清影响范围也定不了责。本文给出一条可照着做的流程：遏制与固证 → 确认导出范围 → 追入口与账号 → 加固与验证，覆盖 MySQL 与 PostgreSQL 两条常见栈。所有命令针对你自己拥有或已获书面授权的环境；相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：先固化日志，再谈影响面

拖库通常不是一次"轰轰烈烈"的攻击，而是几个安静的动作：拿到一个账号 → 慢速批量查询 → 把结果写到本地文件或通过合法通道带出。等到发现时，最关键的两类证据——**审计日志**与**导出的临时文件**——往往已经被正常运维清理掉了。所以第一步永远是"冻结现场"：保留日志、快照磁盘、确认出站连接，而不是先杀进程。

## 0x01 原理/背景：拖库的四类常见路径

| 路径 | 典型特征 | 可留痕位置 |
|------|----------|------------|
|  stolen 合法账号批量导出 | 用真实账号、非工作时段、`SELECT *` 大范围扫描 | 数据库审计日志、general log、慢查询日志 |
| 注入点直连数据库 | Web 日志里异常参数、UNION/批量查询 | Web access log、WAF、数据库审计 |
| 直接连库工具导出 | 客户端工具指纹、单次大结果集 | 连接日志、出站流量、主机临时目录 |
| 备份/从库被窃取 | 备份文件被读、异常复制账号 | 备份目录访问日志、复制账号审计、对象存储日志 |

"数据出网"和"数据被读"是两回事：前者决定是否需要对外通报，后者只是入口迹象。判断出网要靠**主机出站连接**和**存储访问日志**，不能只靠数据库日志推断。

## 0x02 环境或前置条件

- 数据库主机 root/sudo 或一个可读取日志与配置的最小权限账号；
- 已开启的审计能力（MySQL general log / audit plugin，PostgreSQL `pg_stat_statements` / `log_statement`），若未开启，越早补上越好；
- 一块容量足够的只读取证存储，用于保存日志、审计文件与磁盘快照；
- 云上环境具备快照与审计日志（如云厂商数据库审计、对象存储访问日志）的读取权限。

```bash
# 取证目录（在干净工作站上）
mkdir -p /tmp/ir-db-$(date +%F)/{logs,config,evidence,notes}
cd /tmp/ir-db-$(date +%F)
```

## 0x03 分步实操

### 步骤 1：遏制与固证（先别重启）

```bash
# 冻结当前连接与查询快照（不中断业务的前提下先记录）
# MySQL
mysql -u <user> -p -e "SHOW PROCESSLIST;" > logs/mysql-processlist.txt
mysql -u <user> -p -e "SHOW FULL PROCESSLIST;" >> logs/mysql-processlist.txt

# PostgreSQL
psql -U <user> -d <db> -c "SELECT pid, usename, application_name, client_addr, backend_start, state, left(query,300) AS query FROM pg_stat_activity ORDER BY backend_start;" > logs/pg-activity.txt

# 固定日志与配置（读拷贝，不动原文件）
sudo cp /var/log/mysql/* logs/ 2>/dev/null
sudo cp /var/log/postgresql/* logs/ 2>/dev/null
sudo cp /etc/mysql/my.cnf /etc/mysql/mysql.conf.d/ config/ 2>/dev/null
sudo cp /etc/postgresql/*/main/postgresql.conf config/ 2>/dev/null

# 若怀疑磁盘上有导出文件，先做只读快照/镜像再排查
sudo find / -xdev -type f \( -name '*.sql' -o -name '*.csv' -o -name '*.dump' -o -name '*.bak' \) \
  -newermt '2026-11-20' -printf '%TY-%Tm-%Td %TH:%TM %s %p\n' 2>/dev/null | sort > evidence/dump-candidates.txt
```

判定：发现近期新增的大体积导出文件、或数据库进程有长时间运行的 `SELECT`，先记录不删。

### 步骤 2：确认导出范围（谁、何时、读了多少）

**MySQL**：

```bash
# general log：找大范围 SELECT 与来源 IP（若已开启）
grep -iE 'SELECT .*FROM|SELECT \*|INTO OUTFILE|mysqldump' logs/mysql-general.log 2>/dev/null | \
  tail -200 > notes/mysql-suspect-queries.txt

# 慢查询日志：按执行时间与返回行数排序
mysqldumpslow -s t -t 30 /var/log/mysql/mysql-slow.log 2>/dev/null > notes/mysql-slow-top.txt

# binlog：按时间窗回放"读"之外的写操作与账号变化
mysqlbinlog --base64-output=DECODE-ROWS -v \
  --start-datetime='2026-11-20 00:00:00' --stop-datetime='2026-12-04 23:59:59' \
  /var/lib/mysql/mysql-bin.000123 > evidence/binlog-window.txt 2>/dev/null
grep -iE 'CREATE USER|GRANT|ALTER USER|DROP TABLE|DELETE FROM' evidence/binlog-window.txt | head -60
```

**PostgreSQL**：

```bash
# pg_stat_statements：按总耗时与调用次数找异常批量读
psql -U <user> -d <db> -c \
  "SELECT userid, calls, total_exec_time, rows, left(query,200) AS query FROM pg_stat_statements ORDER BY total_exec_time DESC LIMIT 30;" \
  > notes/pg-top-queries.txt

# CSV 日志里按来源 IP 与语句类型聚合
grep -hE 'statement:' /var/log/postgresql/postgresql-*.log 2>/dev/null | \
  grep -iE 'COPY|SELECT' | tail -200 > notes/pg-statements.txt
```

**通用：核对账号与权限**：

```bash
# MySQL：找出弱口令/异常账号、允许任意来源的账号
mysql -u <user> -p -e "SELECT user,host,plugin,account_locked FROM mysql.user;" > notes/mysql-users.txt
mysql -u <user> -p -e "SHOW GRANTS FOR 'appuser'@'%';" >> notes/mysql-users.txt

# PostgreSQL：角色与超级用户
psql -U <user> -d <db> -c "SELECT rolname,rolsuper,rolcanlogin,rolconnlimit FROM pg_roles ORDER BY rolname;" > notes/pg-roles.txt
```

### 步骤 3：确认数据是否出网（决定通报范围）

```bash
# 主机出站连接与 DNS 查询（历史日志优先）
sudo grep -iE 'CONNECT|ALLOW' /var/log/squid/access.log 2>/dev/null | tail -100
sudo journalctl --since '2026-11-20' | grep -iE 'outbound|sftp|curl|wget|scp' | tail -100

# 云上：对象存储访问日志里是否有异常大量 GetObject
aws s3api list-objects-v2 --bucket <bucket> --query 'Contents[?LastModified>=`2026-11-20`].Key' 2>/dev/null | head -50

# 数据库主机近期新增的外联进程与计划任务
sudo ss -tnp 2>/dev/null
for u in mysql postgres root; do echo "== $u =="; sudo crontab -l -u "$u" 2>/dev/null; done
```

判定：只有在出站日志或对象存储访问日志中有实证时，才认定"数据已出网"；否则表述为"存在未授权读取，出网证据待补"。

### 步骤 4：追入口（账号是怎么丢的）

```bash
# 应用侧：Web 日志里针对数据库相关路径的异常访问
grep -iE 'union|sleep\(|benchmark\(|pg_sleep|information_schema|mysql.user' \
  /var/log/nginx/access.log* 2>/dev/null | tail -80 > evidence/web-injection.txt

# 登录审计：失败登录暴增的时间点
grep -iE 'failed|authentication failure|invalid user' /var/log/auth.log 2>/dev/null | \
  awk '{print $1,$2}' | sort | uniq -c | sort -rn | head -20

# 凭据可能来源：配置文件与环境变量是否被读过
sudo find /var/www /home -name '*.env' -o -name 'config.php' -o -name 'database.yml' 2>/dev/null | \
  xargs -r ls -l --time-style=long-iso
```

## 0x04 检测或防御

**加固清单**：

1. 账号：删除/锁定非必要账号，禁止 `'user'@'%'`，改用最小权限与固定来源 IP；
2. 审计：MySQL 开启 audit plugin 或 general log（注意性能与存储），PostgreSQL 设置 `log_statement = 'ddl,mod'` 并启用 `pg_stat_statements`；
3. 网络：数据库端口只对应用服务器开放，禁止公网直达；运维访问走堡垒机 + MFA；
4. 导出管控：限制 `INTO OUTFILE` 与 `COPY TO`，对备份目录与对象存储设置独立账号和访问日志；
5. 凭据：应用连接串中的口令移到密钥管理，定期轮换。

**Sigma：检测异常大批量读取**（字段按你的数据库审计映射调整）：

```yaml
title: Unusually Large Database Export Query
id: 4a1e9c72-6d80-4b15-a3c8-seclog1400
status: experimental
logsource:
  product: mysql
  category: database
detection:
  selection:
    Query|contains:
      - 'INTO OUTFILE'
      - 'mysqldump'
    RowsReturned|gte: 10000
  condition: selection
falsepositives:
  - 已登记的报表/数据同步任务
level: high
```

**出站侧告警**：对数据库主机出现 SFTP/SCP/大流量 HTTPS 出站建独立告警，比"读了多少行"更接近真实损害。

## 0x05 常见坑

1. **先重启数据库**：general log、processlist、内存中的连接信息全部丢失。
2. **把"被读"等同于"已出网"**：影响面表述失实，可能导致过度通报或漏报。
3. **只看慢查询日志**：慢查询不等于攻击，快速的小批量分页读取同样能拖库；结合审计与账号行为看。
4. **改口令就以为收口了**：若入口是 SQL 注入或失陷的应用服务器，口令轮换后仍会被再次读取。
5. **忽略从库与备份**：主库没有异常查询，不代表从库复制账号或备份文件没被窃取。
6. **日志未开却假定"没有异常"**：没有日志只能证明"看不到"，不能证明"没发生"。

## 0x06 参考

- MySQL 8.0 General Query Log 文档：https://dev.mysql.com/doc/refman/8.0/en/query-log.html
- MySQL Binary Log / mysqlbinlog 文档：https://dev.mysql.com/doc/refman/8.0/en/mysqlbinlog.html
- PostgreSQL pg_stat_statements：https://www.postgresql.org/docs/current/pgstatstatements.html
- PostgreSQL 日志配置（log_statement）：https://www.postgresql.org/docs/current/runtime-config-logging.html
- NIST SP 800-61 Rev.2 事件处理指南：https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf

## 0x07 授权声明

本文所有排查命令、取证步骤与加固建议，仅用于你自己拥有或已获得明确书面授权的数据库环境。请勿对他人数据库执行连接、导出、日志读取或任何形式的干扰；所有验证请在隔离环境使用无害样例完成。技术细节的目标是帮助防守方发现并收敛风险，而不是提供可直接武器化的攻击代码或一键 EXP。
