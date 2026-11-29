#!/usr/bin/env node
'use strict';
/**
 * 一次性导入：把 Obsidian 知识库的精选笔记转成博客文章。
 * 处理：frontmatter 重建、Obsidian 图片/wiki 链接清洗、内容类型标签、授权声明。
 * 用法：node import-obsidian.js
 */

const fs = require('fs');
const path = require('path');

const VAULT = 'C:/Users/coole/Desktop/CyberSec-Library';
const POSTS = path.join(__dirname, 'content', 'posts');
const manifest = JSON.parse(fs.readFileSync(path.join(POSTS, 'manifest.json'), 'utf8'));
let nextId = Math.max.apply(null, manifest.posts.map(p => p.id)) + 1;

// 精选清单：[源相对路径, 内容类型, slug关键词, 额外标签]
// 排除：08-个人与工具、HVV零散PoC、索引/MOC/模板/待办、AI工具实战、速查表、纯安装配置、纯攻击手法(免杀/后门/痕迹隐藏)
const PICKS = [
  // ---- Web 漏洞原理（16）----
  ['01-攻击面·漏洞/Web漏洞原理/sql注入.md', '漏洞原理', 'sql-injection', 'SQL注入'],
  ['01-攻击面·漏洞/Web漏洞原理/xss攻击.md', '漏洞原理', 'xss', 'XSS'],
  ['01-攻击面·漏洞/Web漏洞原理/ssrf漏洞.md', '漏洞原理', 'ssrf', 'SSRF'],
  ['01-攻击面·漏洞/Web漏洞原理/xxe漏洞.md', '漏洞原理', 'xxe', 'XXE'],
  ['01-攻击面·漏洞/Web漏洞原理/反序列化.md', '漏洞原理', 'deserialization', '反序列化'],
  ['01-攻击面·漏洞/Web漏洞原理/文件包含.md', '漏洞原理', 'file-inclusion', '文件包含'],
  ['01-攻击面·漏洞/Web漏洞原理/文件上传.md', '漏洞原理', 'file-upload', '文件上传'],
  ['01-攻击面·漏洞/Web漏洞原理/csrf漏洞.md', '漏洞原理', 'csrf', 'CSRF'],
  ['01-攻击面·漏洞/Web漏洞原理/jwt漏洞.md', '漏洞原理', 'jwt', 'JWT'],
  ['01-攻击面·漏洞/Web漏洞原理/oauto认证漏洞.md', '漏洞原理', 'oauth', 'OAuth'],
  ['01-攻击面·漏洞/Web漏洞原理/命令注入.md', '漏洞原理', 'command-injection', '命令注入'],
  ['01-攻击面·漏洞/Web漏洞原理/逻辑漏洞.md', '漏洞原理', 'logic-flaws', '业务逻辑'],
  ['01-攻击面·漏洞/Web漏洞原理/同源策略及相关漏洞.md', '漏洞原理', 'same-origin-policy', 'SOP'],
  ['01-攻击面·漏洞/Web漏洞原理/API接口测试.md', '漏洞原理', 'api-security', 'API安全'],
  ['01-攻击面·漏洞/Web漏洞原理/通用漏洞.md', '漏洞原理', 'common-vulnerabilities', 'Web安全'],
  ['01-攻击面·漏洞/防御与绕过 (WAF绕过技巧、输入过滤绕过).md', '漏洞原理', 'waf-bypass', 'WAF绕过'],

  // ---- 红队方法论（防御视角，排除纯攻击手法）----
  ['02-红队作战/战术手册/Web渗透测试标准流程.md', '工具实战', 'web-pentest-workflow', '渗透测试'],
  ['02-红队作战/战术手册/信息收集方法论.md', '工具实战', 'recon-methodology', '信息收集'],
  ['02-红队作战/战术手册/信息收集/红蓝自动化.md', '工具实战', 'red-blue-automation', '自动化'],
  ['02-红队作战/战术手册/内网渗透/内部网络渗透测试流程.md', '工具实战', 'internal-network-pentest', '内网安全'],
  ['02-红队作战/战术手册/内网渗透/反向溯源.md', '检测运营', 'reverse-traceback', '溯源'],
  ['02-红队作战/红队攻击/ad域渗透.md', '工具实战', 'ad-domain-security', 'AD域'],
  ['02-红队作战/红队攻击/信息侦查.md', '工具实战', 'recon', '信息收集'],
  ['02-红队作战/红队攻击/漏洞搜索.md', '工具实战', 'vuln-research', '漏洞挖掘'],
  ['02-红队作战/红队攻击/社会工程.md', '工具实战', 'social-engineering', '社会工程'],

  // ---- 蓝队防御 / 应急响应 ----
  ['03-蓝队防御/加固指南/Linux 系统安全加固基线.md', '检测运营', 'linux-hardening', 'Linux加固'],
  ['03-蓝队防御/加固指南/Windows 安全加固基线.md', '检测运营', 'windows-hardening', 'Windows加固'],
  ['03-蓝队防御/加固指南/web服务加固/web服务安全加固-tomcat篇.md', '检测运营', 'tomcat-hardening', 'Tomcat加固'],
  ['03-蓝队防御/加固指南/web服务加固/web服务安全加固（Nginx中间件加固）.md', '检测运营', 'nginx-hardening', 'Nginx加固'],
  ['03-蓝队防御/加固指南/web服务加固/web服务安全加固（apache中间件加固）.md', '检测运营', 'apache-hardening', 'Apache加固'],
  ['03-蓝队防御/应急响应/事件处置/应急响应.md', '应急响应', 'incident-response', '应急响应'],
  ['03-蓝队防御/应急响应/事件处置/应急响应检查清单.md', '应急响应', 'ir-checklist', '应急响应'],
  ['03-蓝队防御/应急响应/事件处置/调查取证.md', '应急响应', 'forensics', '取证'],
  ['03-蓝队防御/应急响应/取证分析/linux应急/挖矿处置.md', '应急响应', 'cryptomining-response', '挖矿'],
  ['03-蓝队防御/应急响应/取证分析/内存取证（Volatility）.md', '应急响应', 'memory-forensics', '内存取证'],
  ['03-蓝队防御/应急响应/取证分析/日志分析实战.md', '检测运营', 'log-analysis', '日志分析'],
  ['03-蓝队防御/蜜罐/hfish蜜罐搭建.md', '检测运营', 'hfish-honeypot', '蜜罐'],

  // ---- AI 安全核心 ----
  ['06-专项研究/AI安全与AI知识库/04-AI安全/LLM 应用安全威胁面（OWASP Top 10）.md', 'AI安全', 'llm-owasp-top10', 'LLM'],
  ['06-专项研究/AI安全与AI知识库/04-AI安全/AI 供应链安全与内容安全·对齐.md', 'AI安全', 'ai-supply-chain', '供应链'],
  ['06-专项研究/AI安全与AI知识库/04-AI安全/模型窃取与提取攻击（Model Extraction）及防护.md', 'AI安全', 'model-extraction', '模型安全'],

  // ---- 基础设施 / 云安全 / 系统安全（精选安全相关）----
  ['04-基础设施与安全运维/云安全/AWSAzureGCP云平台安全配置加固与常见攻击手法剖析.md', '检测运营', 'cloud-security', '云安全'],
  ['04-基础设施与安全运维/系统管理/系统安全/Linux系统不安全服务排查.md', '检测运营', 'linux-insecure-services', 'Linux安全'],
  ['04-基础设施与安全运维/系统管理/系统安全/SUIDSGID文件权限排查.md', '检测运营', 'suid-sgid-audit', 'Linux安全'],
  ['04-基础设施与安全运维/系统管理/系统安全/主机安全.md', '检测运营', 'host-security', '主机安全'],
  ['04-基础设施与安全运维/系统管理/系统安全/远程连接安全配置（ssh）.md', '检测运营', 'ssh-hardening', 'SSH'],
  ['04-基础设施与安全运维/系统管理/Windows/Windows AD 安全（攻击与防御）.md', '工具实战', 'ad-security', 'AD域'],
  ['04-基础设施与安全运维/网络服务/数据库/安全加固/MySQL 安全加固与常见攻击.md', '检测运营', 'mysql-hardening', 'MySQL'],
  ['04-基础设施与安全运维/网络服务/数据库/安全加固/Redis 未授权访问与加固.md', '检测运营', 'redis-hardening', 'Redis'],
  ['04-基础设施与安全运维/网络服务/网络安全/Network Security (网络协议、防火墙、VPN等).md', '工具实战', 'network-security', '网络安全'],
  ['04-基础设施与安全运维/网络服务/网络安全/http以及https协议.md', '漏洞原理', 'http-https', 'HTTP']
];

function splitFrontmatter(raw) {
  const m = raw.match(/^---\s*\n([\s\S]*?)\n---\s*\n?/);
  if (!m) return { meta: {}, body: raw };
  const meta = {};
  m[1].split('\n').forEach(line => {
    // 容错：原笔记有 "aliases:/n  - xxx" 这类畸形行
    const idx = line.indexOf(':');
    if (idx === -1) return;
    const k = line.slice(0, idx).trim().replace(/^\//, '');
    const v = line.slice(idx + 1).trim().replace(/^\/n\s*/, '');
    if (k && v && !v.startsWith('-')) meta[k] = v.replace(/^["']|["']$/g, '');
  });
  return { meta, body: raw.slice(m[0].length) };
}

function cleanObsidian(body) {
  let s = body;
  // 删除原文残留的第二段畸形 frontmatter（如 tags:/n  - xxx 后跟 ---）
  s = s.replace(/^(tags|aliases|date|title|categories):\/n[^\n]*\n(?:---\s*\n)?/m, '');
  s = s.replace(/^---\s*\n(?:[^\n]*\n){1,4}?---\s*\n/, '');
  // 删除 Obsidian 图片嵌入（![[xxx.png]] / ![[xxx]]）
  s = s.replace(/^!\[\[[^\]]+\]\]\s*$/gm, '');
  s = s.replace(/!\[\[[^\]]+\]\]/g, '');
  // wiki 链接 [[target|alias]] → alias；[[target]] → target
  s = s.replace(/\[\[([^\]|]+)\|([^\]]+)\]\]/g, '$2');
  s = s.replace(/\[\[([^\]]+)\]\]/g, '$1');
  // 删除源码里的零宽字符
  s = s.replace(/[\u200b-\u200d\ufeff]/g, '');
  // 去掉开头第一个 H1（博客用 post.title 渲染标题）
  s = s.replace(/^#\s+[^\n]+\n+/, '');
  // 收敛连续空行
  s = s.replace(/\n{4,}/g, '\n\n\n');
  return s.trim() + '\n';
}

function titleFrom(rel, meta) {
  // 用文件名做标题（去掉序号前缀和扩展名），比正文首个 H1 更稳定
  let t = path.basename(rel, '.md')
    .replace(/^\d+[-.]\s*/, '')
    .replace(/\s*\([^)]*\)\s*$/, '')
    .trim();
  return t || meta.title || '未命名';
}

function makeDate(meta) {
  const d = meta.date || '';
  return /^\d{4}-\d{2}-\d{2}$/.test(d) ? d : new Date().toISOString().slice(0, 10);
}

function main() {
  let ok = 0;
  const skipped = [];
  for (const [rel, contentType, slug, topic] of PICKS) {
    const src = path.join(VAULT, rel);
    if (!fs.existsSync(src)) { skipped.push(rel + ' (不存在)'); continue; }
    const raw = fs.readFileSync(src, 'utf8');
    const { meta, body } = splitFrontmatter(raw);
    const clean = cleanObsidian(body);
    if (clean.length < 200) { skipped.push(rel + ' (内容过短)'); continue; }

    const title = titleFrom(rel, meta);
    const id = nextId++;
    const date = makeDate(meta);
    const tags = [contentType, topic, '2026'];
    const fm = [
      '---',
      'id: ' + id,
      'title: ' + title.replace(/:/g, '：'),
      'date: ' + date,
      'tags: [' + tags.join(', ') + ']',
      'status: published',
      'author: K4',
      'cover: null',
      '---',
      '', ''
    ].join('\n');
    const notice = '\n\n> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。\n';
    const out = fm + clean + notice;
    const dest = path.join(POSTS, id + '-' + slug + '.md');
    fs.writeFileSync(dest, out, 'utf8');
    ok++;
  }
  console.log('✓ 导入 ' + ok + ' 篇，id ' + (nextId - ok) + '–' + (nextId - 1));
  if (skipped.length) { console.log('跳过 ' + skipped.length + ' 篇:'); skipped.forEach(s => console.log('  - ' + s)); }
}

main();
