#!/usr/bin/env node
'use strict';
/**
 * 一次性文章批量生成器：从 GitHub Advisory Database 拉取真实 CVE，
 * 按 CWE 类型套用防御导向模板生成中文分析文章。
 * 用法：node gen-posts.js [目标总数]   默认 300
 */

const fs = require('fs');
const path = require('path');
const https = require('https');

const ROOT = __dirname;
const POSTS_DIR = path.join(ROOT, 'content', 'posts');
const API = 'https://api.github.com/advisories';
const TARGET = parseInt(process.argv[2], 10) || 300;

function get(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, {
      headers: { 'Accept': 'application/vnd.github+json', 'User-Agent': 'SecLog-ContentGenerator/1.0' }
    }, res => {
      let data = '';
      res.on('data', d => data += d);
      res.on('end', () => {
        if (res.statusCode !== 200) return reject(new Error('HTTP ' + res.statusCode));
        try { resolve(JSON.parse(data)); } catch (e) { reject(new Error('JSON: ' + e.message)); }
      });
    });
    req.setTimeout(45000, () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function cweOf(a) { return a.cwes && a.cwes[0] ? a.cwes[0].cwe_id : ''; }
const NOISE = /^(improper|incorrect|deserialization|payload|vulnerability|the|a|an|this|remote|unauthenticated|sandbox|cross|missing|exposure|use|out|null|stack|heap|sql|xss|rce|ssrf|xxe|cwe|plugin|addon|before|allows|contains|has|through|severe|critical|high|medium|issue|problem|flaw|attack|multiple|various|component|some|certain|arbitrary|malicious|specially|crafted|user|input|web|server|application|software|product|version|build)$/i;
function cleanProd(s) {
  if (!s) return '';
  s = s.replace(/[.,;:]/g, ' ').trim();
  // 逐词过滤噪音词，保留厂商+产品
  var words = s.split(/\s+/).filter(w => !NOISE.test(w));
  return words.slice(0, 4).join(' ').trim().slice(0, 40);
}
function productOf(a) {
  const v = a.vulnerabilities && a.vulnerabilities[0];
  if (v && v.package && v.package.name) {
    const n = v.package.name;
    return (n.includes('/') ? n.split('/').pop() : n)
      .replace(/[-_]/g, ' ').replace(/\b\w/g, c => c.toUpperCase()).slice(0, 40);
  }
  const s = a.summary || '';
  // 优先 "in <Vendor Product> allows/before/..."
  let m = s.match(/\bin\s+([A-Z][\w .-]{2,50}?)\s+(?:allows|before|through|which|that|due|via)/i);
  if (m) { const p = cleanProd(m[1]); if (p && p.length > 2) return p.replace(/\b\w/g, c => c.toUpperCase()); }
  // 句首 "<Product> before/allows/contains ..."
  m = s.match(/^([A-Z][\w .-]{2,50}?)\s+(?:before|allows|contains|has|through)/i);
  if (m) { const p = cleanProd(m[1]); if (p && p.length > 2) return p.replace(/\b\w/g, c => c.toUpperCase()); }
  return '未标注产品';
}
function versionRange(a) {
  const v = a.vulnerabilities && a.vulnerabilities[0];
  if (!v) return '详见官方公告';
  return (v.vulnerable_version_range || '') + (v.first_patched_version ? '（修复版 ' + v.first_patched_version.identifier + '）' : '');
}
function vulnType(a) {
  const t = ((a.summary || '') + ' ' + (a.cwes || []).map(c => c.cwe_id + (c.name || '')).join(' ')).toLowerCase();
  if (/502|119|787|416|memory|buffer|overflow|out.of.bounds|uaf|use.after.free/.test(t)) return '内存破坏';
  if (/89\b|sql injection|sql注入/.test(t)) return 'SQL注入';
  if (/79\b|xss|cross.site.script/.test(t)) return 'XSS';
  if (/287|authentication|auth bypass|认证绕过|improper authentication/.test(t)) return '认证绕过';
  if (/22\b|path.traversal|directory traversal|目录穿越|路径穿越/.test(t)) return '路径穿越';
  if (/78\b|command injection|os command|命令注入/.test(t)) return '命令注入';
  if (/918|ssrf|server.side.request/.test(t)) return 'SSRF';
  if (/611|xxe|xml external/.test(t)) return 'XXE';
  if (/94\b|deserial|反序列化/.test(t)) return '反序列化';
  if (/862|improper authorization|越权|authorization/.test(t)) return '越权访问';
  if (/352|csrf|cross.site.request/.test(t)) return 'CSRF';
  if (/434|unrestricted upload|file upload|文件上传/.test(t)) return '文件上传';
  if (/200|information disclosure|exposure|信息泄露/.test(t)) return '信息泄露';
  if (/94|code injection|rce|remote code execution|arbitrary code/.test(t)) return 'RCE';
  return '安全缺陷';
}
function slugFor(a) {
  const prod = productOf(a).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 35) || 'component';
  return (a.cve_id || a.ghsa_id).toLowerCase() + '-' + prod;
}

const PLAYBOOK = {
  '内存破坏': { check: '核对组件版本是否落在影响区间；在授权实例上观察 worker 崩溃与内存异常。', cmd: 'ps aux | grep -i <component>\nss -lntp | grep LISTEN\ntop -H -p $(pidof <component>)', detect: '关注 segfault、异常退出码、/tmp 与 /dev/shm 下新增可执行文件。', fix: '升级到修复版本；限制监听到内网；以最小权限账户运行。' },
  'SQL注入': { check: '审计拼接 SQL 的代码路径，仅对授权实例做被动检测。', cmd: 'grep -RniE "(select|insert|update|delete).*\\+|\\$.*\\{" src/ | head -30\ngrep -iE "union select|sleep\\(|benchmark\\(" /var/log/db/*.log', detect: 'WAF 匹配 UNION SELECT、时间盲注函数与异常编码参数。', fix: '改用参数化查询；收敛数据库账号权限；部署 WAF 虚拟补丁。' },
  'XSS': { check: '检查用户输入是否未经转义进入 HTML，关注富文本与参数回显。', cmd: 'grep -RniE "innerHTML|document\\.write|dangerouslySetInnerHTML" src/ | head -30\ncurl -sI https://your-site/ | grep -i content-security-policy', detect: '检索 `<script`、`onerror=`、`javascript:`，配置严格 CSP 并观察违规报告。', fix: '输出编码 + 白名单过滤；启用 CSP；Cookie 加 HttpOnly/SameSite。' },
  '认证绕过': { check: '核对版本并审计认证中间件，验证默认口令与逻辑绕过。', cmd: 'nmap -sV -p 22,80,443,8080 <target>\ngrep -RniE "auth|login|session|token" src/middleware/ | head -30', detect: '监控异常登录成功事件（陌生 IP、非工作时间）；启用 MFA 与登录告警。', fix: '升级修复版本；强制 MFA；收敛管理面到内网/VPN；轮换凭据。' },
  '路径穿越': { check: '审计文件读写接口是否做路径规范化与白名单校验。', cmd: 'grep -RniE "readFile|writeFile|sendFile|path\\.join\\(req" src/ | head -30\ngrep -iE "%2e%2e|\\.\\./" /var/log/nginx/access.log | head', detect: 'WAF/日志检测 `../`、`%2e%2e`、双写编码 payload。', fix: 'realpath 后校验必须位于允许根目录内；文件名白名单，拒绝用户控制完整路径。' },
  '命令注入': { check: '审计所有调用 shell 的代码点，确认参数经过白名单而非拼接。', cmd: 'grep -RniE "exec\\(|system\\(|subprocess|child_process|Runtime\\.getRuntime" src/ | head -30\nps auxf | grep -iE "curl|wget|bash -c|sh -c"', detect: 'EDR 关注 Web 进程派生 shell；日志检索 `;`、`|`、`$()` 特征。', fix: '改用参数化 API（execFile/spawn 且 shell:false）；输入白名单；最小权限运行。' },
  'SSRF': { check: '审计外链请求功能（URL 预览、图片抓取、webhook）的目标校验。', cmd: 'grep -RniE "fetch\\(|requests\\.get|HttpClient|axios\\.get" src/ | head -30\ngrep -iE "169\\.254\\.169\\.254|metadata.google" /var/log/* | head', detect: '监控出站到内网段与云元数据地址；DNS 异常查询告警。', fix: '目标白名单 + 禁止私网/环回/元数据 IP；出站流量默认拒绝。' },
  'XXE': { check: '审计 XML 解析器是否禁用外部实体与 DTD。', cmd: 'grep -RniE "DocumentBuilder|XMLReader|lxml|etree|DOCTYPE|ENTITY" src/ | head -30', detect: '检索 `<!DOCTYPE`、`<!ENTITY` 请求体；监控异常外联。', fix: '禁用外部实体与 DTD；升级 XML 库；改用 JSON 等格式。' },
  '反序列化': { check: '审计反序列化入口，确认是否处理不可信数据。', cmd: 'grep -RniE "unserialize|pickle\\.loads|readObject|ObjectInputStream|yaml\\.load" src/ | head -30', detect: '监控反序列化异常类实例化与命令执行；EDR 关注 Web 进程派生子进程。', fix: '避免反序列化不可信数据；白名单类型约束；启用 JEP 290 等过滤。' },
  '越权访问': { check: '审计每个接口的授权校验，验证对象级权限（IDOR）与水平/垂直越权。', cmd: 'grep -RniE "authorize|hasPermission|checkAuth|requireAuth" src/routes/ | head -30\n# 用两个不同权限账号交叉请求同一资源验证', detect: '监控同一账号访问异常多的对象 ID；审计 403 失败模式。', fix: '每个接口强制服务端授权校验；默认拒绝；集中式权限中间件。' },
  'CSRF': { check: '检查状态变更请求是否校验 CSRF Token 或 SameSite Cookie。', cmd: 'grep -RniE "csrf|SameSite" src/ | head -20\ncurl -sI https://your-site/ | grep -i set-cookie', detect: '监控 Referer 异常与跨站 POST 请求。', fix: '启用 CSRF Token；Cookie 设置 SameSite=Lax/Strict；敏感操作二次确认。' },
  '文件上传': { check: '审计上传接口的类型/大小校验与存储位置，确认上传目录不可执行。', cmd: 'ls -la /var/www/html/uploads/\ngrep -RniE "multipart|upload|move_uploaded_file" src/ | head -30', detect: '检测上传到 Web 根的脚本文件；WAF 匹配 polyglot 特征。', fix: '白名单校验 MIME/扩展名；存到非 Web 根；重命名；禁用上传目录脚本执行。' },
  '信息泄露': { check: '检查错误页、调试接口、备份文件是否泄露敏感信息。', cmd: 'for p in /.git/HEAD /backup.zip /phpinfo.php /actuator/env; do curl -s -o /dev/null -w "%{http_code} $p\\n" https://your-site$p; done\ncurl -sI https://your-site/ | grep -iE "server|x-powered-by"', detect: '监控对 .git、.env、备份文件的扫描；DLP 关注异常外发。', fix: '关闭调试与详细错误；移除版本横幅；Web 根禁止访问隐藏文件与备份。' },
  'RCE': { check: '核对版本并清点暴露面，在授权实例上验证。', cmd: '<component> --version\nss -lntp | grep LISTEN\nnmap -sV -p 1-65535 <target>', detect: '结合官方 IOC 在日志/EDR 中检索特征；监控 Web 进程异常子进程。', fix: '升级到修复版本；收敛管理面；部署虚拟补丁/WAF；轮换可能泄露的凭据。' },
  '安全缺陷': { check: '核对官方公告的影响版本与触发条件，在授权环境复现验证。', cmd: '<component> --version\nss -lntp | grep LISTEN\nnmap -sV <target>', detect: '结合官方 IOC 与厂商公告，在日志/EDR 检索对应特征。', fix: '升级修复版本；无补丁时收敛暴露面并部署虚拟补丁。' }
};

function makeArticle(a, id) {
  const type = vulnType(a);
  const prod = productOf(a);
  const cwe = cweOf(a);
  const year = (a.cve_id || '').match(/CVE-(\d{4})/) ? (a.cve_id.match(/CVE-(\d{4})/)[1]) : '2026';
  const sev = (a.severity || 'unknown').toUpperCase();
  const score = a.cvss && a.cvss.score ? a.cvss.score : 'N/A';
  const pb = PLAYBOOK[type] || PLAYBOOK['安全缺陷'];
  const summary = (a.summary || '').replace(/\s+/g, ' ').slice(0, 260);
  const title = (a.cve_id || a.ghsa_id) + ' 分析：' + prod + ' ' + type + '的核对与加固';

  return `---
id: ${id}
title: ${title}
date: ${new Date().toISOString().slice(0, 10)}
tags: [CVE分析, ${prod.replace(/,/g, '')}, ${type}, ${year}]
status: published
author: K4
cover: null
---

本文整理 ${a.cve_id || a.ghsa_id} 的关键信息与防御要点。该问题评级 ${sev}${score !== 'N/A' ? '（CVSS ' + score + '）' : ''}，关联 ${cwe || '未标注 CWE'}，属于${type}类问题。内容为教学/防御导向，仅用于授权环境。

## 0x00 漏洞速览

| 项目 | 内容 |
|------|------|
| 编号 | ${a.cve_id || a.ghsa_id} |
| 类型 | ${type}（${cwe || 'N/A'}） |
| 严重度 | ${sev}${score !== 'N/A' ? ' · CVSS ' + score : ''} |
| 影响版本 | ${versionRange(a)} |
| 数据来源 | GitHub Advisory Database |
| 概述 | ${summary} |

## 0x01 成因概述

根据 GitHub Advisory Database 收录的公告：${summary}

这类问题通常源于输入校验缺失、边界检查不当或权限模型设计缺陷。攻击者可在特定条件下触发非预期行为，影响系统的保密性、完整性或可用性。

## 0x02 自查与验证（授权环境）

${pb.check}

\`\`\`bash
${pb.cmd}
\`\`\`

> 提示：以上命令需在你拥有或已获书面授权的系统上执行。

## 0x03 检测思路

${pb.detect}

- 结合官方公告与版本号做资产盘点；
- 在 WAF / IDS / EDR 中检索对应特征；
- 对无法立即修复的实例部署虚拟补丁并加强监控。

## 0x04 修复与加固

${pb.fix}

1. 优先升级到公告标注的修复版本，并确认版本已生效；
2. 收敛暴露面：管理接口仅对内网/VPN 开放；
3. 审计并轮换可能受影响的凭据与密钥；
4. 回溯日志排查 exploitation 迹象。

## 0x05 参考

- GitHub Advisory：https://github.com/advisories/${a.ghsa_id}
${a.cve_id ? '- NVD：https://nvd.nist.gov/vuln/detail/' + a.cve_id : ''}
- 官方补丁与公告请以厂商安全通告为准。

> 本文用于防御研究、检测工程与补丁验证。请勿对未授权系统使用。
`;
}

async function main() {
  const existing = fs.readdirSync(POSTS_DIR).filter(f => f.endsWith('.md'));
  const existingIds = new Set();
  const existingCves = new Set();
  existing.forEach(f => {
    const raw = fs.readFileSync(path.join(POSTS_DIR, f), 'utf8');
    const idm = raw.match(/^id:\s*(\d+)/m);
    if (idm) existingIds.add(parseInt(idm[1], 10));
    (raw.match(/CVE-\d{4}-\d+/g) || []).forEach(c => existingCves.add(c));
  });
  let nextId = Math.max(...existingIds) + 1;
  const need = Math.max(0, TARGET - existing.length);
  console.log(`现有 ${existing.length} 篇，目标 ${TARGET}，需生成 ${need} 篇，起始 id=${nextId}`);

  const collected = [];
  const seen = new Set();
  const severities = ['critical', 'high'];
  const ecosystems = ['', 'npm', 'pip', 'composer', 'maven', 'go', 'nuget', 'rubygems'];
  outer:
  for (const eco of ecosystems) {
    for (const sev of severities) {
      for (let page = 1; page <= 5; page++) {
        if (collected.length >= need) break outer;
        let url = `${API}?per_page=100&severity=${sev}&page=${page}`;
        if (eco) url += `&ecosystem=${eco}`;
        let data;
        try { data = await get(url); }
        catch (e) { process.stderr.write(`拉取失败 ${eco}/${sev}/p${page}: ${e.message}\n`); await sleep(3000); continue; }
        if (!Array.isArray(data) || !data.length) break;
        for (const a of data) {
          const key = a.cve_id || a.ghsa_id;
          if (!key || seen.has(key) || existingCves.has(key)) continue;
          if (!a.summary) continue;
          seen.add(key);
          collected.push(a);
          if (collected.length >= need) break;
        }
        process.stderr.write(`拉取 ${eco || 'all'}/${sev}/p${page}: 累计 ${collected.length}/${need}\n`);
        await sleep(1200);
      }
    }
  }

  if (!collected.length) { console.error('未获取到可用 Advisory'); process.exit(1); }
  let written = 0;
  for (const a of collected) {
    const slug = slugFor(a);
    const file = path.join(POSTS_DIR, `${nextId}-${slug}.md`);
    fs.writeFileSync(file, makeArticle(a, nextId), 'utf8');
    nextId++;
    written++;
  }
  console.log(`✓ 生成 ${written} 篇，最新 id=${nextId - 1}，总文章数将达 ${existing.length + written}`);
}

main().catch(e => { console.error(e); process.exit(1); });
