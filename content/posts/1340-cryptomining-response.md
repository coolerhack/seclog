---
id: 1340
title: 挖矿木马应急处置全流程
date: 2025-05-23
tags: [应急响应, 挖矿, 2026]
status: published
author: K4
cover: null
---

 挖矿木马是最常见的服务器入侵类型之一——攻击者利用弱口令、未授权访问或漏洞拿到权限后，植入矿机程序长期占用 CPU 挖矿。它的危害不只是"卡"，更是**入侵 foothold 的标志**：能挖矿就能干别的。本文给出一套完整的排查与处置流程。

> 本文为防御/应急响应导向，所有操作仅限你有权管理的系统。

## 0x01 典型特征

先知道找什么：
- **CPU 异常**：单进程长期占用 80-100%
- **异常外联**：连接矿池域名/IP（多为境外、非常见端口）
- **持久化**：`/etc/cron*`、systemd timer、SSH 公钥里出现陌生条目
- **伪装进程**：名字像 `kworker`、`syslogd`、`java`，但路径在 `/tmp`、`/dev/shm`

## 0x02 第一步：隔离与保护现场

```bash
# 记录现场（不要急着杀进程）
date > /tmp/ir-timeline.txt
ps auxf > /tmp/ir-ps.txt
ss -lntp > /tmp/ir-ports.txt
crontab -l > /tmp/ir-cron.txt 2>/dev/null

# 网络隔离：断出站，保留 SSH 管理通道
iptables -A OUTPUT -p tcp --dport 3333 -j DROP
```

**原则**：先取证再清理。直接 `kill` 或重启会丢失内存中的进程链线索。不要直接关机。

## 0x03 定位矿机进程

```bash
# 按 CPU 排序
ps aux --sort=-%cpu | head -20

# 找已知矿机特征
ps -ef | grep -iE 'minerd|xmrig|kthreadd|pool|stratum'

# 看进程真实路径与命令行
ls -l /proc/<PID>/exe
readlink /proc/<PID>/cwd
cat /proc/<PID>/cmdline | tr '\0' ' '

# 排查伪装进程（名字像系统进程但路径异常）
for p in $(pgrep -f 'kworker|ksoftirqd'); do
  echo "$p -> $(readlink /proc/$p/exe 2>/dev/null)"
done
```

## 0x04 恶意域名与情报研判

从内网 DNS 服务器、DNS 防火墙、流量审计设备拿到外联域名后，用威胁情报平台确认性质：

```text
奇安信威胁情报中心     https://ti.qianxin.com/
Virustotal            https://www.virustotal.com/
深信服威胁情报中心     https://sec.sangfor.com.cn/analysis-platform
微步在线              https://x.threatbook.com/
venuseye              https://www.venuseye.com.cn/
安恒威胁情报中心       https://ti.dbappsecurity.com.cn/
360威胁情报中心        https://ti.360.cn/
绿盟威胁情报中心       https://ti.nsfocus.com/
AlienVault OTX        https://otx.alienvault.com/
IBM X-Force Exchange  https://exchange.xforce.ibmcloud.com/
ThreatMiner           https://www.threatminer.org/
RedQueen              https://redqueen.tj-un.com/IntelHome.html
```

研判要点：域名首次解析时间（新注册+快速切 IP 多为恶意）、关联样本家族（是否为 XMRig 等已知矿机）、情报平台标签（矿池/C2/挖矿）。

## 0x05 排查持久化点（最关键）

挖矿木马会想尽办法留后门，清理不彻底就会死灰复燃：

```bash
# 1. 定时任务
crontab -l
ls -la /etc/cron* /var/spool/cron/
cat /etc/crontab

# 2. systemd 服务与 timer
systemctl list-unit-files --type=service | grep -iE 'miner|xmr|pool|update'
systemctl list-timers --all
ls -la /etc/systemd/system/

# 3. 开机启动
ls -la /etc/rc.local /etc/rc.d/rc*.d/

# 4. SSH 公钥后门
cat ~/.ssh/authorized_keys /root/.ssh/authorized_keys

# 5. profile 里的恶意命令
grep -rniE 'curl|wget|base64|/tmp' /etc/profile /etc/bash.bashrc ~/.bashrc

# 6. 近 7 天新增的可执行文件
find / -type f -perm /111 -mtime -7 2>/dev/null | grep -vE '^/(proc|sys|usr/bin|usr/sbin)' | head -50
```

## 0x06 清除与恢复

```bash
kill -9 <PID>                          # 杀进程（先记路径）
find / \( -name 'xmr*' -o -name '*miner*' \) 2>/dev/null   # 找残留文件
crontab -r                             # 清理定时任务
systemctl disable <恶意服务> --now
rm -f /etc/systemd/system/<恶意服务>.service
systemctl daemon-reload
# 编辑 authorized_keys，删除不认识的公钥
iptables -D OUTPUT -p tcp --dport 3333 -j DROP
```

## 0x07 入侵入口溯源

清理完要回答"它怎么进来的"：

```bash
grep -E 'Failed password|Accepted password' /var/log/auth.log | tail -50
grep -iE '\.jsp|\.php|\.asp' /var/log/nginx/access.log | grep -iE 'POST|upload' | tail -50
```

常见入口：SSH/RDP 弱口令、Redis/Memcached/Docker API 未授权、Web 上传漏洞/反序列化 RCE、弱密码的 Jenkins/GitLab。

## 0x08 加固建议

1. 禁用 root 直登，密钥登录 + 强密码，fail2ban 防爆破
2. Redis/Memcached/Docker API 绝不暴露公网，绑定 `127.0.0.1`
3. 及时修复 Web 应用与中间件漏洞
4. CPU 异常告警、出站连接告警、定时任务变更告警
5. 应用进程不用 root 跑

## 0x09 快速体检脚本

```bash
echo "=== CPU TOP ==="; ps aux --sort=-%cpu | head -6
echo "=== 矿池外联 ==="; ss -tnp | grep -iE 'pool|3333|4444|5555'
echo "=== 异常cron ==="; crontab -l 2>/dev/null | grep -iE 'curl|wget|base64'
echo "=== 未知公钥 ==="; wc -l ~/.ssh/authorized_keys 2>/dev/null
```

## 0x0A 常见坑

1. 只杀进程不清持久化——几小时后自动重启
2. 直接重启/关机——丢失内存证据
3. 忽略容器——宿主机干净但容器里在挖（检查 `docker ps`）
4. 忽略 rootkit——`ps` 可能被篡改，用 `busybox ps` 交叉验证
5. 改了密码没轮换密钥——SSH 公钥仍可登录

## 0x0B 小结

标准流程：**隔离 → 取证 → 定位进程 → 查持久化 → 清除 → 溯源入口 → 加固**。核心不是"杀掉矿机"，而是找到并堵住入侵入口。

## 0x0C 参考

- 微步在线：https://x.threatbook.com/
- MITRE ATT&CK - Cryptomining：https://attack.mitre.org/techniques/T1496/

> 本文用于应急响应实践与防御教学。所有操作请在你有权管理的系统上进行。
