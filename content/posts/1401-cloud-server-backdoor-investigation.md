---
id: 1401
title: 云服务器被植入后门的完整排查：从异常告警到收口重建
date: 2026-12-04
tags: [应急响应, 云安全, 后门, 2026]
status: published
author: K4
cover: null
---

云主机被植入后门后，最常见的错误是"删掉那个可疑文件就当没事了"。后门从来不是孤立文件：它伴随着持久化的计划任务、被替换的系统二进制、新增的 SSH 公钥、被改的安全组，甚至云端 IAM 密钥的滥用。只删文件不改凭据，几小时内就会被重新打进来。本文给出一条完整流程：隔离与快照 → 主机侧排查 → 云控制台侧排查 → 根因收敛与重建，覆盖 Linux 与 Windows 云主机。所有命令针对你自己拥有或已获书面授权的环境；相关技术细节仅用于授权环境下的防御验证。

## 0x00 引言：先快照，后动手

发现异常的第一反应往往是"马上杀进程、删文件、改密码"。但在云上，正确的第一步是**打快照**：云盘快照能保留文件系统、Deleted 但未回收的文件以及时间线，是一次性机会。做完快照再隔离（安全组收口），保留内存与网络线索，然后才开始排查。

## 0x01 原理/背景：后门常见的五类落脚点

| 落脚点 | Linux 典型位置 | Windows 典型位置 | 检测信号 |
|--------|----------------|------------------|----------|
| 持久化 | crontab、systemd unit、`/etc/rc.local`、`.bashrc` | 计划任务、服务、注册表 Run 键、WMI 事件订阅 | 新增配置项、异常启动项 |
| 凭据 | `~/.ssh/authorized_keys`、`.git-credentials` | LSASS 凭据、RDP 会话 | 新公钥、异常登录 |
| 进程/二进制 | `/tmp`、`/dev/shm`、被替换的 `ps`/`ss` | `Temp`、`AppData`、系统目录同名文件 | 进程树异常、文件哈希不匹配 |
| 网络 | 反向 shell、DNS 隧道、代理 | 出站 PowerShell、异常外联 | 长连接、非常规端口、异常 DNS |
| 云侧 | IAM 密钥、安全组、快照共享、函数 | 同左 | 控制台审计日志异常 API 调用 |

**关键认知**：云侧凭证（AK/SK、实例角色）被滥用时，攻击者可以不碰主机就横向到别的资源。所以主机查完必须查云控制台，两边缺一不可。

## 0x02 环境或前置条件

- 云平台账号具备只读审计与快照权限（如 AWS CloudTrail / GuardDuty、阿里云 ActionTrail / 云安全中心）；
- 目标主机 root/sudo（Windows 为管理员）或一个可用的只读取证账号；
- 带外/串口访问或云控制台 VNC 权限，避免网络隔离后失去访问；
- 一台未接入生产网的干净工作站用于样本分析与日志比对。

```bash
mkdir -p /tmp/ir-cloud-$(date +%F)/{logs,evidence,notes}
cd /tmp/ir-cloud-$(date +%F)
```

## 0x03 分步实操

### 步骤 1：快照与隔离

```bash
# AWS：先对系统盘打快照（确认快照完成后再动主机）
aws ec2 create-snapshot --volume-id vol-xxxxxxxx --description "IR $(date +%F)" \
  --query 'SnapshotId' --output text | tee notes/snapshot-id.txt
aws ec2 describe-snapshots --snapshot-ids $(cat notes/snapshot-id.txt) --query 'Snapshots[0].State'

# 阿里云 ECS 快照（示意，按实际 CLI/控制台）
# aliyun ecs CreateSnapshot --DiskId d-xxxx --SnapshotName "IR-$(date +%F)"

# 主机侧：先记录再隔离
ps -eo pid,ppid,user,lstart,cmd --forest > logs/ps.txt
sudo ss -tnp > logs/ss.txt
sudo lsof -nP > logs/lsof.txt 2>/dev/null

# 安全组收口：把实例移入只允许堡垒机访问的隔离安全组
# aws ec2 modify-instance-attribute --instance-id i-xxxx --groups sg-isolation
```

> 隔离要覆盖"同凭据可达"的其他资源——如果 IAM 密钥泄露，仅隔离一台 EC2 没有意义。

### 步骤 2：主机侧排查（Linux）

```bash
# 1）进程与可执行文件
sudo ps -eo pid,ppid,user,lstart,cmd --forest > logs/ps-forest.txt
sudo find /tmp /var/tmp /dev/shm /home -type f -perm -u+x -newermt '2026-11-20' \
  -printf '%TY-%Tm-%Td %TH:%TM %m %p\n' 2>/dev/null | sort > evidence/new-executables.txt

# 2）持久化项
for u in $(cut -d: -f1 /etc/passwd); do
  echo "== $u =="; sudo crontab -l -u "$u" 2>/dev/null
done | tee logs/crontabs.txt

sudo ls -l /etc/cron.* /etc/crontab 2>/dev/null
sudo systemctl list-unit-files --state=enabled --no-pager 2>/dev/null | tail -40
sudo grep -R -nE 'curl|wget|bash -i|/dev/tcp|nc ' /etc/rc.local /etc/profile.d/ ~/.bashrc 2>/dev/null

# 3）SSH 公钥与登录记录
sudo find / -path '*/.ssh/authorized_keys' -printf '%TY-%Tm-%Td %p\n' 2>/dev/null | sort
sudo grep -iE 'Accepted|Failed|invalid user' /var/log/auth.log 2>/dev/null | tail -100
sudo last -n 50 > logs/last.txt

# 4）系统二进制完整性（与同版本干净实例比对）
sudo rpm -Va 2>/dev/null | grep -E '^..5|^..S' | head -40    # RHEL 系
sudo debsums -c 2>/dev/null | head -40                        # Debian 系

# 5）可疑外联与 DNS 隧道迹象
sudo ss -tnp state established 2>/dev/null | tail -40
sudo grep -iE '\.onion|pastebin|raw.githubusercontent|discord|telegram' logs/lsof.txt | head -30
```

**Windows 主机**：

```powershell
Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath | Export-Csv .\logs\processes.csv -NoTypeInformation
Get-ScheduledTask | Where-Object { $_.State -eq 'Ready' } | Select TaskName,TaskPath,Actions | Format-List
Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'Temp|AppData|Users\\Public' } | Select Name,PathName
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Run* | Format-List
Get-NetTCPConnection -State Established | Select LocalAddress,RemoteAddress,RemotePort,OwningProcess
```

### 步骤 3：云控制台侧排查

```bash
# AWS CloudTrail：近 7 天所有管理事件，重点看异常 API
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=CreateAccessKey \
  --start-time $(date -d '7 days ago' +%s) --query 'Events[]' 2>/dev/null > logs/ct-createaccesskey.json

aws cloudtrail lookup-events --start-time $(date -d '7 days ago' +%s) \
  --query 'Events[?contains(EventName,`SecurityGroup`) || contains(EventName,`Snapshot`) || contains(EventName,`RunInstances`)].{Time:EventTime,User:Username,Event:EventName,Source:SourceIPAddress}' \
  2>/dev/null > logs/ct-key-events.json

# 列出所有 IAM 用户/角色及其密钥创建时间
aws iam list-users --query 'Users[].{Name:UserName,Created:CreateDate}' 2>/dev/null
aws iam list-access-keys --user-name <user> --query 'AccessKeyMetadata[].{ID:AccessKeyId,Status:Status,Created:CreateDate}' 2>/dev/null

# 快照是否被共享给外部账号
aws ec2 describe-snapshot-attribute --snapshot-id <snap-id> --attribute createVolumePermission 2>/dev/null

# 安全组新增的 0.0.0.0/0 规则
aws ec2 describe-security-groups --query 'SecurityGroups[?IpPermissions[?IpRanges[?CidrIp==`0.0.0.0/0`]]].{Group:GroupName,Id:GroupId}' 2>/dev/null

# 云函数是否被植入（攻击者常用作持久通道）
aws lambda list-functions --query 'Functions[].{Name:FunctionName,Modified:LastModified}' 2>/dev/null
```

判定要点：任何来自陌生 IP / 陌生 UA 的 `CreateAccessKey`、`AuthorizeSecurityGroupIngress`、`ModifySnapshotAttribute`、`RunInstances` 都要逐条与变更单核对；无法解释的一律按失陷处理。

### 步骤 4：取证与样本固定

```bash
# 哈希固定可疑文件
sha256sum <可疑文件> | tee notes/sample-sha256.txt

# 打包日志与配置（保留时间戳）
sudo tar -czf evidence/host-artifacts-$(date +%F).tar.gz \
  logs/ notes/ /var/log/auth.log /var/log/syslog 2>/dev/null

# 内存中的可疑进程若需分析，先冻结再转储（由专业团队执行）
# sudo kill -STOP <pid>
```

### 步骤 5：收口与重建

1. **轮换全部凭据**：SSH 密钥、IAM AK/SK、数据库口令、应用 API Token、Git 凭据——从受信任的终端执行轮换，不要在疑似失陷主机上生成新密钥；
2. **删除恶意持久化项**：在确认来源后清理，但更稳妥的做法是重建；
3. **优先重建**：云主机最可靠的清理方式是"从已知干净镜像重建 + 从备份回灌数据"，而不是在原地逐项清理——你无法证明自己找到了所有后门；
4. **根因收敛**：查入口（弱口令/暴露端口/未打补丁的服务/钓鱼），修补后再上线。

## 0x04 检测或防御

**Sigma：检测可疑持久化（Linux crontab 植入反弹 shell）**：

```yaml
title: Suspicious Cron Persistence With Network Command
id: 3d8b6c04-7f21-4e95-b0a7-seclog1401
status: experimental
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename|contains: '/etc/cron'
    CommandLine|contains:
      - '/dev/tcp/'
      - 'curl '
      - 'wget '
      - 'bash -i'
  condition: selection
falsepositives:
  - 经审批的运维自动化脚本
level: high
```

**云侧基线**：对 `CreateAccessKey`、`AuthorizeSecurityGroupIngress`、`ModifySnapshotAttribute`、Lambda 创建等 API 建独立告警；对实例角色权限做最小化，禁止长期 AK/SK 留在实例上；开启 GuardDuty/云安全中心等托管威胁检测。

## 0x05 常见坑

1. **先删文件后打快照**：丢失时间线与已删除文件，事后无法定性。
2. **只查主机不查云**：IAM 密钥被滥用时，主机干净不代表资源安全。
3. **在失陷主机上轮换密钥**：新密钥会被再次窃取。
4. **原地清理后直接复用**：无法证明后门已清理干净，二次失陷概率高。
5. **隔离时把自己关在外面**：先准备带外/控制台访问，再收安全组。
6. **忽略快照共享与云函数**：这是云上特有的持久化手法，检查常常漏掉。

## 0x06 参考

- AWS CloudTrail 用户指南：https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html
- AWS EC2 快照与共享：https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ebs-creating-snapshot.html
- MITRE ATT&CK Persistence（TA0003）：https://attack.mitre.org/tactics/TA0003/
- NIST SP 800-61 Rev.2 事件处理指南：https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf
- CIS AWS Foundations Benchmark：https://www.cisecurity.org/benchmark/amazon_web_services

## 0x07 授权声明

本文所有排查命令、取证步骤与重建建议，仅用于你自己拥有或已获得明确书面授权的云环境。请勿对他人主机或云账号执行隔离、快照、日志读取、凭据轮换或任何形式的干扰；所有验证请在隔离环境使用无害样例完成。技术细节的目标是帮助防守方发现并收敛风险，而不是提供可直接武器化的后门代码或一键 EXP。
