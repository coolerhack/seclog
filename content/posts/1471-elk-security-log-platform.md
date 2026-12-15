---
id: 1471
title: ELK Stack 搭建安全日志分析平台：从零跑通一条 SSH 爆破检测
date: 2026-12-15
tags: [检测运营, ELK, SIEM, 2026]
status: published
author: K4
cover: null
---

很多团队买了 SIEM，却连「SSH 爆破告警怎么从日志里跑出来」都要靠人工 grep。本文用 Docker Compose 在隔离实验环境里搭一套最小 ELK（Elasticsearch + Kibana + Logstash + Filebeat），把 Linux `auth.log` 接入，解析出失败登录的源 IP，最后用一条可执行的阈值查询产出检测信号。每一步都有可跑命令与配置。所有操作仅用于**授权环境下的防御验证**与自有日志分析。

## 0x00 引言：先跑通链路，再谈检测工程

ELK 的定位是「日志管道 + 检索分析」：Filebeat 采集 → Logstash 解析/打标 → Elasticsearch 存储索引 → Kibana 检索与可视化。初学阶段最容易卡在内核参数、端口绑定与字段解析三处，本文按顺序处理。

## 0x01 原理/背景

四个组件各司其职：

| 组件 | 角色 | 本文中的职责 |
| --- | --- | --- |
| Filebeat | 采集端 Agent | 读 `/var/log/auth.log`、`/var/log/syslog` |
| Logstash | 解析与路由 | grok 提取时间、主机、消息、源 IP，写日索引 |
| Elasticsearch | 存储与检索 | 按天索引 `sec-log-YYYY.MM.dd` |
| Kibana | 查询与可视化 | 建 Data View、写 KQL、做阈值检索 |

数据流向：`auth.log → Filebeat → Logstash:5044 → Elasticsearch:9200 → Kibana:5601`。生产环境还应加队列（Kafka/Redis）与 ILM 生命周期管理，本文实验环境先保持最小。

## 0x02 环境与前置条件

- Linux 主机，内存 ≥ 4GB，已装 Docker 与 Compose 插件；
- 所有服务端口只绑定 `127.0.0.1`，不要直接暴露 Kibana/ES 到公网；
- 仅采集你自己拥有或已授权主机的日志。

```bash
docker --version && docker compose version
# Elasticsearch 要求的最大映射数（宿主机执行，立即生效 + 持久化）
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee -a /etc/sysctl.conf
sudo sysctl -p
```

## 0x03 分步实操

### 步骤一：编排文件

在实验目录创建 `docker-compose.yml`（镜像标签请以 Elastic 官方当前稳定版为准）：

```yaml
services:
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.17.0
    container_name: sec-es
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - ES_JAVA_OPTS=-Xms1g -Xmx1g
    volumes:
      - esdata:/usr/share/elasticsearch/data
    ports:
      - "127.0.0.1:9200:9200"
    healthcheck:
      test: ["CMD-SHELL", "curl -fs http://localhost:9200/_cluster/health || exit 1"]
      interval: 10s
      timeout: 5s
      retries: 12

  kibana:
    image: docker.elastic.co/kibana/kibana:8.17.0
    container_name: sec-kibana
    environment:
      - ELASTICSEARCH_HOSTS=http://elasticsearch:9200
    ports:
      - "127.0.0.1:5601:5601"
    depends_on:
      elasticsearch:
        condition: service_healthy

  logstash:
    image: docker.elastic.co/logstash/logstash:8.17.0
    container_name: sec-logstash
    volumes:
      - ./logstash/pipeline:/usr/share/logstash/pipeline:ro
    ports:
      - "127.0.0.1:5044:5044"
    depends_on:
      elasticsearch:
        condition: service_healthy

volumes:
  esdata:
```

> `xpack.security.enabled=false` **只适用于隔离实验环境**。生产必须开启安全特性（TLS + 账号密码/API Key）并把服务放在内网之后。

### 步骤二：Logstash 解析管道

创建 `logstash/pipeline/security.conf`：

```
input {
  beats { port => 5044 }
}

filter {
  if [log][kind] == "linux-auth" {
    grok {
      match => { "message" => "%{SYSLOGTIMESTAMP:event_time} %{HOSTNAME:host_name} sshd\[%{POSINT:pid}\]: %{GREEDYDATA:ssh_msg}" }
      tag_on_failure => ["_grok_failed"]
    }
    if "Failed password" in [ssh_msg] {
      mutate { add_field => { "event_category" => "authentication" "event_outcome" => "failure" } }
      grok {
        match => { "ssh_msg" => "from %{IP:source_ip} port %{POSINT:source_port}" }
        tag_on_failure => ["_ip_grok_failed"]
      }
    }
  }
}

output {
  elasticsearch {
    hosts => ["http://elasticsearch:9200"]
    index => "sec-log-%{+YYYY.MM.dd}"
  }
}
```

规则要点：先按 syslog 骨架拆出 `host_name` 与 `ssh_msg`，再仅在失败登录分支提取 `source_ip`；解析失败的文档打上 `_grok_failed` 标签，便于后续查漏。

### 步骤三：Filebeat 采集配置

在**被采集主机**安装 Filebeat，配置 `filebeat.yml`：

```yaml
filebeat.inputs:
  - type: filestream
    id: linux-auth
    enabled: true
    paths:
      - /var/log/auth.log
      - /var/log/syslog
    fields:
      log.kind: linux-auth

output.logstash:
  hosts: ["127.0.0.1:5044"]

logging.level: warning
```

```bash
# 前台试跑，观察是否成功连到 Logstash（可控终端，Ctrl-C 退出）
sudo filebeat -e -c /etc/filebeat/filebeat.yml
# 确认配置语法
filebeat test config -c /etc/filebeat/filebeat.yml
```

### 步骤四：启动与链路验证

```bash
cd ~/elk-lab && docker compose up -d
docker compose ps
curl -s 'http://127.0.0.1:9200/_cluster/health?pretty' | head -20
curl -s 'http://127.0.0.1:9200/_cat/indices?v'
```

在自己靶机上产生几条**失败的本地 SSH 登录**后确认索引与文档：

```bash
curl -s 'http://127.0.0.1:9200/sec-log-*/_count?pretty'
curl -s 'http://127.0.0.1:9200/sec-log-*/_search?pretty' \
  -H 'Content-Type: application/json' \
  -d '{"size":1,"query":{"term":{"event_outcome":"failure"}}}'
```

Kibana（<http://127.0.0.1:5601>）中：Stack Management → Data Views → 创建 `sec-log-*`，时间字段选 `@timestamp`；随后在 Discover 用 KQL 查询：

```
event_outcome: "failure" and ssh_msg: "Failed password"
```

### 步骤五：产出一条阈值检测

目标是发现「15 分钟内同一源 IP 失败登录 ≥ 20 次」。直接用 Elasticsearch 聚合查询验证逻辑：

```bash
curl -s -X POST 'http://127.0.0.1:9200/sec-log-*/_search?pretty' \
  -H 'Content-Type: application/json' -d '
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        {"term": {"event_outcome": "failure"}},
        {"range": {"@timestamp": {"gte": "now-15m"}}}
      ],
      "must_not": [{"term": {"tags": "_grok_failed"}}]
    }
  },
  "aggs": {
    "suspect_sources": {
      "terms": {"field": "source_ip", "size": 10, "min_doc_count": 20}
    }
  }
}'
```

`suspect_sources` 桶里出现 IP 即命中候选。生产化路径有两种：在 Kibana 中把这条查询建成规则并配置告警动作，或由定时任务调用同一查询把结果写入告警队列。**不要**把阈值设成固定值后长期不调优——先跑一周基线，再按业务来源 IP 白名单校准。

## 0x04 检测或防御

1. **解析失败也要可见**：把 `_grok_failed` 的文档单独做一条查询，字段解析缺失比「没告警」更隐蔽。
2. **时间字段统一**：Filebeat/Logstash 默认写入 `@timestamp`；若日志时钟与主机时钟偏差大，跨源关联会错位，务必启用 NTP 并核对时区。
3. **最小权限采集**：Filebeat 读取 `/var/log/auth.log` 需要 root 或 `adm` 组；按最小权限配置，不要用特权容器跑采集端。
4. **数据留存与容量**：单节点实验环境用 `ilm` 设置热阶段 7 天、删除阶段 30 天即可；生产按合规要求设定，并监控磁盘水位（`cluster.routing.allocation.disk.watermark.*`）。
5. **服务暴露面**：ES/Kibana/Logstash 全部只绑回环地址；远程访问走 SSH 隧道或反向代理 + 认证。生产开启 `xpack.security.enabled=true`、TLS 与独立账号。

## 0x05 常见坑

- **`vm.max_map_count` 不足**：ES 容器启动即退出并报 `max virtual memory areas too low`，在宿主机而非容器内修改。
- **内存与 swap**：`ES_JAVA_OPTS` 设置堆大小，一般不超过物理内存一半；memlock 限制不放松会导致启动失败。
- **索引/Data View 不匹配**：先确认 `_cat/indices` 有 `sec-log-*` 再建 Data View；时间字段选错会导致 Discover 查不到数据。
- **grok 全失败**：不同发行版 sshd 日志格式不同（如含 `Invalid user`、IPv6 地址），需补充 pattern；用 `_grok_failed` 标签定位样本再迭代。
- **把实验配置搬上生产**：关闭认证、单节点、无备份的组合只能用于隔离靶场；生产需要 TLS、账号、快照备份与高可用。

## 0x06 参考

- Elastic 官方文档（安装与配置）：<https://www.elastic.co/guide/index.html>
- Elasticsearch Docker 镜像说明：<https://www.elastic.co/guide/en/elasticsearch/reference/current/docker.html>
- Filebeat filestream 输入：<https://www.elastic.co/guide/en/beats/filebeat/current/filebeat-input-filestream.html>
- Logstash grok 插件：<https://www.elastic.co/guide/en/logstash/current/plugins-filters-grok.html>
- SigmaHQ 规则库（可迁移到 Kibana 检测）：<https://github.com/SigmaHQ/sigma>

## 0x07 授权声明

本文所有命令、配置与查询示例，仅用于**你自己拥有或已获得明确书面授权的主机与日志数据**上的防御验证、检测开发与平台搭建。请勿用本文方法采集、监控或分析他人系统的日志，也不要在未授权环境中产生模拟攻击流量；文中内容为防守方建设检测能力之用途，不构成攻击指引。发现安全问题请通过合法渠道报告，并遵守所在地区法律法规。
