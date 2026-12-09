---
id: 1434
title: CVE-2026-137187：mcp-gitlab 项目白名单对无项目 ID 的路径静默放行
date: 2026-12-09
tags: [CVE分析, MCP工具链, 认证绕过, 2026]
status: published
author: K4
cover: null
---

MCP 服务器正在把各种外部 API 包装成“工具”交给 AI Agent 调用，权限边界一旦画错，Agent 就会拿着你以为被限制的能力到处访问。CVE-2026-137187 影响 `@zereight/mcp-gitlab` 2.2.5 至 2.3.6：其 `gitlab_api_request` 工具用 `allowedProjectIds` 做项目白名单，但当请求路径里解析不出项目 ID 时，检查函数直接返回、不做任何校验——把“无法识别项目”当成了“允许”。本文从校验逻辑讲起，给出自查、检测与升级加固方案。相关技术仅用于**授权环境下的防御验证**。

## 0x00 漏洞速览

| 项目 | 内容 |
| --- | --- |
| CVE 编号 | CVE-2026-137187 |
| 漏洞类型 | CWE-862 缺少授权（项目白名单对无法解析的路径 fail-open） |
| CVSS | v3.1 5.4 Medium `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N`（GitHub Advisory）；EPSS 约 0.43% |
| 影响版本 | `@zereight/mcp-gitlab` (npm) `>= 2.2.5, <= 2.3.6` |
| 修复版本 | 2.3.7 |
| 在野情况 | 公开资料未见确认在野利用；由静态分析发现，未在真实 GitLab 实例上验证 |
| 公开 PoC | 未发现可信的完整利用代码；公告以源码路径与逻辑说明为主 |
| 前置条件 | 调用方可使用 `gitlab_api_request` 工具，且请求路径不含可解析的项目 ID |
| 主要参考 | GitHub Advisory `GHSA-5xhm-p3jx-2fmc`、NVD、zereight/gitlab-mcp 修复提交与发布页 |
| 发现者 | SyedAnas01 |

## 0x01 成因：解析失败被当成“放行”，白名单成了摆设

`gitlab_api_request`（`tools/gitlab-api-request.ts`）本应受运维配置的 `allowedProjectIds` 约束，让调用方只能通过任意 `/api/v4` 路径访问被允许的 GitLab 项目。

问题出在 `assertProjectAllowlist`（约 184–204 行）。它的逻辑是：

1. 调用 `readProjectIdFromApiRelativePath(relativePath)` 从请求路径中提取项目 ID；
2. 再用 `projectAllowed()` 把提取到的 ID 与白名单比对。

但当第 1 步返回 `undefined` 时，代码是：

```
if (projectId === undefined) {
  return;
}
```

也就是说，“没解析出项目 ID”直接返回、跳过全部检查。于是所有不被该解析器识别为“项目级”的路径都会绕过白名单：

- `/groups/...` 组级端点；
- 实例级 / 管理端点；
- 用户级端点；
- 以及解析器尚未覆盖的任何未来 API 路径。

同样的问题也出现在重定向复核路径 `assertRedirectedApiPathAllowed`（约 171–173 行）：当相对路径为空或解析不出项目段时同样提前返回。因此**初始请求与重定向跟随**两条路径都受影响。

讽刺的是，工具自己的报错信息写着 “Access denied: Project X is not in the allowed project list”，暗示 `allowedProjectIds` 是一道真实边界——实际上它只对一种路径形状生效。

工程教训非常典型：**白名单/ACL 必须 fail-closed**。解析失败、字段缺失、格式异常都应拒绝，而不是放行；“无法判断”永远不等于“允许”。

## 0x02 可执行自查命令

以下命令用于盘点与只读排查，针对你自己的 MCP 部署。

```bash
# 1) 盘点 npm 依赖中是否存在受影响版本的 mcp-gitlab
grep -r '"@zereight/mcp-gitlab"' package.json package-lock.json pnpm-lock.yaml yarn.lock 2>/dev/null
npm ls @zereight/mcp-gitlab 2>/dev/null

# 2) 查看已安装版本（受影响 2.2.5–2.3.6，修复 2.3.7）
node -e "try{const p=require('./node_modules/@zereight/mcp-gitlab/package.json');console.log(p.name,p.version)}catch(e){console.log('not installed')}"

# 3) 定位 MCP 配置文件，检查是否配置了 allowedProjectIds 作为边界
grep -rniE 'allowedProjectIds|mcp-gitlab|gitlab_api_request' \
  ~/.cursor/mcp.json ~/.config/*/mcp*.json .mcp.json .vscode/mcp.json /etc/mcp* 2>/dev/null | head -40

# 4) 只读审计：检查配置里是否给了过宽的 GitLab Token
#    关注 scope 是否包含 admin/api 等能力（不要打印 token 明文）
grep -rniE 'GITLAB.*TOKEN|PRIVATE.TOKEN' ~/.config /etc/mcp* . 2>/dev/null \
  | grep -viE 'node_modules' | sed -E 's/(token[^=:]*[=:]).*/\1<redacted>/I' | head -40

# 5) 若以 Docker 运行，确认镜像标签与挂载的配置
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Mounts}}' | grep -i gitlab
```

判定要点：

- 版本在 `[2.2.5, 2.3.6]` 且依赖 `gitlab_api_request` → 直接安排升级到 2.3.7；
- 若在 `allowedProjectIds` 之外还依赖该工具访问组级/实例级端点 → 视为设计假设错误，需要重新梳理权限边界；
- 配置项使用了高权限 GitLab Token → 假设其能力已可被绕过，考虑轮换并按最小权限重建。

## 0x03 检测规则

**审计检测（Sigma 风格，基于 MCP/GitLab 调用日志）**：

```yaml
title: mcp-gitlab 调用非项目级 API 路径或异常白名单绕过特征
logsource:
  product: mcp
  service: gitlab
detection:
  selection_tool:
    tool: 'gitlab_api_request'
  selection_path:
    api_path|startswith:
      - '/groups/'
      - '/users/'
      - '/admin/'
  selection_scope:
    operation|in:
      - 'instance_admin'
      - 'group_settings'
  condition: selection_tool and (selection_path or selection_scope)
falsepositives:
  - 明确授权且已登记的实例级运维操作（应有工单与操作人）
level: medium
```

**补充做法**：

- 在 GitLab 侧开启审计日志，重点关注由该 MCP 服务账号发起的、超出预期项目范围的读/改操作；
- 对 `gitlab_api_request` 的调用路径做基线，任何首次出现的组级/实例级路径都人工复核；
- 由于此漏洞由静态分析发现、未在真实实例验证，检测重点应放在“实际发生了越权访问”而非“尝试”，避免把正常调用误判为攻击。

## 0x04 修复与加固

1. **升级到 2.3.7 或更高版本**。该版本修复了 `assertProjectAllowlist` 与 `assertRedirectedApiPathAllowed` 的 fail-open 行为：

```bash
npm install @zereight/mcp-gitlab@^2.3.7
# 或对应包管理器
pnpm add @zereight/mcp-gitlab@^2.3.7
npm ls @zereight/mcp-gitlab   # 确认已升级
```

2. **收敛凭据（最小权限）**：

   - 为该 MCP 服务使用**独立**的 GitLab Token，只授予必要项目的必要 scope；
   - 避免 `api` / `admin` 这类宽泛 scope；优先用 project access token 而非 personal access token；
   - 轮换此前使用的高权限 Token，假设其能力可能已被绕过。

3. **边界设计层面的加固**：

   - 不要把 `allowedProjectIds` 当成唯一安全边界；在 GitLab 侧用真正的权限控制（项目成员角色、token scope）做二次限制；
   - 若业务确实需要访问组级/实例级端点，应显式枚举并单独授权，而不是依赖解析器“认不认识”；
   - 对 MCP 工具的能力做清单化管理，定期审计每个工具实际能触达的 API 面。

4. **通用 MCP 安全实践**：

   - 对第三方 MCP Server 做来源与代码审查，优先选择有安全公告与修复记录的项目；
   - 在 Agent 侧对高风险工具调用设置人工确认；
   - 将 MCP Server 纳入依赖与漏洞管理流程，订阅其 GitHub Advisory。

## 0x05 官方与 GitHub 参考

- GitHub Advisory `GHSA-5xhm-p3jx-2fmc`：<https://github.com/advisories/GHSA-5xhm-p3jx-2fmc>
- 厂商安全公告：<https://github.com/zereight/gitlab-mcp/security/advisories/GHSA-5xhm-p3jx-2fmc>
- 修复提交 `9faa3be`：<https://github.com/zereight/gitlab-mcp/commit/9faa3beab973cae147d57f125b79e2b25d30520e>
- 修复版本发布页 v2.3.7：<https://github.com/zereight/gitlab-mcp/releases/tag/v2.3.7>
- NVD 详情：<https://nvd.nist.gov/vuln/detail/CVE-2026-137187>
- 背景分析：<https://theagentictimes.org/vulnerabilities/gitlab-mcp-server-ignores-its-own-project-allowlist>

## 0x06 授权声明

本文所有自查命令、检测规则与加固建议，仅用于**你自己拥有或已获得书面授权的系统**上的防御验证、权限审计与安全加固。请勿对未授权的 GitLab 实例或 MCP 服务调用 `gitlab_api_request` 访问非授权项目。发现安全问题应通过合法渠道报告，并遵守所在地区的法律法规。
