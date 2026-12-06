---
id: 1416
title: 云上日志分析：AWS CloudTrail 与 Azure Activity Log
date: 2026-12-06
tags: [检测运营, 云日志, CloudTrail, 2026]
status: published
author: K4
cover: null
---

云上没有 `/var/log/auth.log`，但这不代表"没有日志"。AWS CloudTrail 记录账号与控制面 API 调用，Azure Activity Log 记录订阅级管理操作；两者都是回答"谁在什么时候改了什么"的第一手证据。本文从零跑通一次排查：确认日志源 → 拉取关键事件 → 用 `jq`/SQL 筛选高风险模式 → 落成检测规则 → 验证日志链路。所有命令只读，针对你自己的账号与订阅执行；相关技术仅用于授权环境下的防御验证。

## 0x00 引言：先分清三条日志线

| 日志线 | 回答的问题 | 典型位置 |
|--------|-----------|---------|
| 管理事件（CloudTrail / Activity Log） | 谁改了 IAM、策略、网络、密钥 | CloudTrail trail / Azure Monitor |
| 数据事件（S3 对象级、Blob 级） | 谁读/写了具体数据 | CloudTrail data events / Diagnostic settings |
| 身份登录日志（ConsoleLogin / Sign-in logs） | 谁从哪儿登录、是否用了 MFA | CloudTrail / Entra ID Sign-in logs |

很多"云上没日志"的错觉，来自只看第一条或第二条。

## 0x01 原理/背景：高风险事件的共同特征

优先关注这几类控制面动作：

- 身份与权限：`CreateAccessKey`、`AttachUserPolicy`、`AssumeRole`、`AddMemberToRole`、Azure `Microsoft.Authorization/roleAssignments/write`；
- 凭据与秘密：`listKeys`、`CreateSecret`、`UpdateSecret`、Key Vault 访问；
- 网络边界：`AuthorizeSecurityGroupIngress`、NSG 规则写入；
- 审计本身被关：`DeleteTrail`、`StopLogging`、删除 diagnostic setting；
- 控制台登录：无 MFA、陌生 IP、非工作时段。

一个实用原则：**先看"谁能改权限"，再看"谁碰了日志"，最后看"谁在异常时间/地点登录"**。

## 0x02 环境或前置条件

- AWS CLI v2、Azure CLI、`jq`；
- 对目标账号/订阅具备只读权限（如 SecurityAudit / Reader）；
- 已知 trail 与 diagnostic setting 的存储位置；
- 所有导出文件按内部数据分级保管，不放到公共位置。

```bash
aws --version && az version --query '"azure-cli"' -o tsv && jq --version
mkdir -p ~/sec-lab/cloud-logs && cd ~/sec-lab/cloud-logs
```

## 0x03 分步实操

### 步骤 1：确认日志源真的开着

```bash
# AWS：列出 trail 及其状态
aws cloudtrail describe-trails \
  --query 'trailList[].{Name:Name, IsMultiRegion:IsMultiRegionTrail, Logging:IsLogging, S3:S3BucketName}' \
  --output table

# 若 Logging 为 false，立即按变更流程恢复；不要先做分析
```

```bash
# Azure：确认订阅级 Activity Log 可查询（默认保留 90 天）
SUB="00000000-0000-0000-0000-000000000000"
az account set --subscription "$SUB"
az monitor activity-log list --subscription "$SUB" --max-events 1 -o table
```

### 步骤 2：AWS CloudTrail 关键事件排查

```bash
START='2026-11-20T00:00:00Z'; END='2026-12-06T23:59:59Z'
OUT=ct-events.json

# 逐类拉取，合并到文件
for EVENT in ConsoleLogin CreateAccessKey AttachUserPolicy AssumeRole DeleteTrail StopLogging; do
  aws cloudtrail lookup-events \
    --lookup-attributes AttributeKey=EventName,AttributeValue="$EVENT" \
    --start-time "$START" --end-time "$END" \
    --query 'Events[]' >> "$OUT"
done

# 只看失败外的成功事件 + 关键字段
jq -r '.[] | select(.ErrorCode == null) |
  [.EventTime, .EventName, .Username, .SourceIPAddress, .AwsRegion] | @tsv' "$OUT" \
  | sort -u | head -60
```

```bash
# 控制台登录无 MFA 的信号
jq -r '.[] | select(.EventName=="ConsoleLogin") |
  [.EventTime,.Username,.SourceIPAddress,(.CloudTrailEvent|fromjson|.userIdentity.sessionContext.attributes.mfaAuthenticated)] | @tsv' "$OUT" \
  | grep -i false
```

若你的 trail 已接入 Athena，可以用 SQL 做大范围检索：

```sql
-- 把表名/库名替换为你自己的 CloudTrail 表
SELECT eventtime, eventname, useridentity.userName AS actor,
       sourceipaddress, awsregion, errorcode
FROM cloudtrail_logs
WHERE eventtime >= '2026/11/20'
  AND eventname IN ('CreateAccessKey','AttachUserPolicy','AssumeRole',
                    'DeleteTrail','StopLogging','ConsoleLogin')
ORDER BY eventtime DESC
LIMIT 200;
```

### 步骤 3：Azure Activity Log 关键事件排查

```bash
# 拉取时间窗内的管理操作并筛选高风险操作
az monitor activity-log list --subscription "$SUB" \
  --start-time '2026-11-20T00:00:00Z' \
  --end-time '2026-12-06T23:59:59Z' \
  --query "[?contains(operationName.value,'write') || contains(operationName.value,'delete')].{
      time:eventTimestamp, op:operationName.value,
      caller:caller, ip:callerIpAddress, status:status.value,
      resource:resourceId}" -o json > az-activity.json

jq -r '.[] | [.time,.op,.caller,.ip,.status] | @tsv' az-activity.json \
  | grep -Ei 'roleassignment|keyvault|networksecuritygroups|apimanagement' | head -60
```

```bash
# 当前角色分配基线，用于核对"谁意外拥有了管理员权限"
az role assignment list --subscription "$SUB" --all \
  --query '[].{principal:principalName, role:roleDefinitionName, scope:scope}' -o table \
  > role-assignments.txt

# 与已知良好基线比对
diff -u /backup/role-assignments-baseline.txt role-assignments.txt | head -80
```

### 步骤 4：验证日志链路没被关掉

```bash
# AWS：审计(SecurityAudit)账号之外，检查是否有托盘区域遗漏
aws cloudtrail describe-trails --query 'trailList[?IsMultiRegionTrail==`false`].Name' -o table

# Azure：确认 diagnostic setting 仍在向目标工作区/存储发送
az monitor diagnostic-settings list --resource \
  "/subscriptions/$SUB" -o table 2>/dev/null || echo '按你的实际资源 ID 查询 diagnostic settings'
```

## 0x04 检测或防御

**1）Sigma：非预期来源创建访问密钥**

```yaml
title: AWS Access Key Created From Unexpected Identity
id: 6d0f8a13-2b74-4e9c-8d51-seclog1416
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName: 'CreateAccessKey'
    errorCode: null
  filter_known:
    userIdentity.arn|contains:
      - 'svc-iac-provisioner'
      - 'breakglass-admin'
  condition: selection and not filter_known
falsepositives:
  - 已登记的自动化流水线
level: high
```

**2）Sigma：Azure 角色分配变更**

```yaml
title: Azure Role Assignment Written Outside Change Window
id: 8e2a4f60-7c19-4b3d-a2f8-seclog1416
status: experimental
logsource:
  product: azure
  service: activitylog
detection:
  selection:
    operationName.value: 'Microsoft.Authorization/roleAssignments/write'
  filter_known:
    caller|contains: 'svc-terraform@'
  condition: selection and not filter_known
falsepositives:
  - 变更窗口内的授权调整
level: high
```

**3）防御硬化清单**

- 云账号开启多区域 trail，数据事件按需覆盖关键存储桶；
- 把日志投到**独立账号/工作区**，避免被同一批凭据删除；
- 对 `DeleteTrail` / `StopLogging` / 删除 diagnostic setting 设置最高优先级告警；
- 对创建访问密钥、角色分配、Key Vault 秘密读取设置审批与双人复核；
- 定期用与上表相同的方法做基线比对，并把结果纳入证据链。

## 0x05 常见坑

1. **时间字段混用**：CloudTrail 的 `EventTime` 与 Activity Log 的 `eventTimestamp` 都是 UTC，展示时别和本地时区混算。
2. **只看管理事件**：对象级读取（`GetObject` / Blob read）默认不在管理事件里，需单独开数据事件。
3. **日志保留期**：Azure Activity Log 默认 90 天，事后追查要提前导出归档。
4. **多账号/多订阅**：只查一个订阅会漏掉横向移动，先用组织账号枚举全部订阅。
5. **把 IAM 用户名当人**：`userIdentity.arn` 可能是角色会话，要结合 `sessionContext` 与业务流水线清单确认。
6. **告警 fatigue**：上述 Sigma 规则必须先跑基线再启用，否则自动化流水线的正常调用会淹没值班。

## 0x06 参考

- AWS CloudTrail 文档：https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html
- Azure Activity Log 文档：https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log
- SigmaHQ 规则库：https://github.com/SigmaHQ/sigma

## 0x07 授权声明

本文所有命令与查询语句，仅用于你自己拥有或已获得明确书面授权的云账号、订阅与日志数据。请遵循最小权限原则使用只读凭据，不要导出真实秘密值或把日志上传到未经批准的平台。所有验证应在授权环境中使用无害样例完成。技术细节的目标是帮助防守方发现并收敛风险，而不是提供可直接武器化的利用代码或一键 EXP。
