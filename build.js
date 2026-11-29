#!/usr/bin/env node
'use strict';

/**
 * SecLog 构建脚本（零依赖）
 * 扫描 content/posts/*.md，解析 frontmatter，生成 content/posts/manifest.json。
 * 用法：node build.js
 */

const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const POSTS_DIR = path.join(ROOT, 'content', 'posts');
const MANIFEST = path.join(POSTS_DIR, 'manifest.json');
const SITE_URL = 'https://coolerhack.github.io/seclog/';
const SITE_TITLE = 'SecLog';
const SITE_DESC = '网络安全个人博客 - 攻防笔记、CVE 分析与实战复盘';

function xmlEscape(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}

// 标签维度映射：把标签归入 5 个稳定维度，未命中的归入「其它」。
// 内容类型为固定枚举（6 个），新文章必须从中选一个作为第 1 个标签。
// 规范：
//   CVE 类     [CVE分析, 产品, 漏洞类型, 年份]
//   其它类     [内容类型, 主题, 工具/技术, 年份]  内容类型 ∈ CONTENT_TYPES
const CONTENT_TYPES = ['CVE分析', '漏洞原理', '检测运营', '工具实战', 'AI安全', '应急响应'];
const TAG_DIMENSIONS = {
  '内容类型': CONTENT_TYPES.concat([
    // 旧标签别名 → 归入对应枚举（标签索引页会分别显示，但维度一致）
    '漏洞复现', '代码审计', '渗透测试', 'CTF', '笔记', '安全运维', '应用安全', '工具'
  ]),
  '厂商/产品': ['WordPress', 'Drupal', 'ClickHouse', 'PostgreSQL', 'MongoDB', 'Windows', 'Linux', 'Node.js', 'Ruby', 'Java安全', 'CMS', 'NAS', '网络设备', '虚拟化', '云基础设施', '云原生', 'AI基础设施', '桌面应用', '中间件', '目录服务', '地理信息', '终端安全', 'DevOps安全'],
  '漏洞/机制': ['Web安全', '数据库安全', '前端安全', '密码学', '身份认证', '权限治理', '供应链', '运行时安全', '模板引擎', '命令注入', 'OWASP', '基础设施',
    '安全缺陷', '内存破坏', 'SQL注入', 'XSS', '认证绕过', '路径穿越', 'SSRF', 'XXE', '反序列化', '越权访问', 'CSRF', '文件上传', '信息泄露', 'RCE'],
  '年份': []
};
function tagDimension(tag) {
  for (const dim of Object.keys(TAG_DIMENSIONS)) {
    if (TAG_DIMENSIONS[dim].indexOf(tag) !== -1) return dim;
  }
  if (/^20\d{2}$/.test(tag)) return '年份';
  if (/^CVE-\d{4}-\d+/.test(tag)) return 'CVE编号';
  return '其它';
}

function parseFrontmatter(raw) {
  const m = raw.match(/^---\s*\n([\s\S]*?)\n---\s*\n?/);
  if (!m) return { meta: {}, body: raw };
  const meta = {};
  const lines = m[1].split('\n');
  let listKey = null;
  for (const line of lines) {
    if (listKey) {
      const item = line.trim().replace(/^-\s*/, '').replace(/^["']|["']$/g, '');
      if (item) meta[listKey].push(item);
      if (!line.startsWith(' ') && !line.startsWith('-')) listKey = null;
      continue;
    }
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim();
    let val = line.slice(idx + 1).trim();
    if (val === '') { listKey = key; meta[key] = []; continue; }
    if (val.startsWith('[') && val.endsWith(']')) {
      meta[key] = val.slice(1, -1).split(',').map(s => s.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
    } else if (/^(true|false)$/i.test(val)) {
      meta[key] = val.toLowerCase() === 'true';
    } else if (/^-?\d+(\.\d+)?$/.test(val)) {
      meta[key] = Number(val);
    } else {
      meta[key] = val.replace(/^["']|["']$/g, '');
    }
  }
  return { meta, body: raw.slice(m[0].length) };
}

function makeExcerpt(body, max) {
  max = max || 120;
  const text = body
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
    .find(l => !/^#{1,6}\s/.test(l) && !/^```/.test(l) && !/^>/ .test(l) && !/^[-*]\s/.test(l));
  if (!text) return '';
  let clean = text
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/[#>*_]/g, '')
    .trim();
  return clean.length > max ? clean.slice(0, max) + '…' : clean;
}

function main() {
  if (!fs.existsSync(POSTS_DIR)) {
    console.error('未找到目录：' + POSTS_DIR);
    process.exit(1);
  }
  const files = fs.readdirSync(POSTS_DIR)
    .filter(f => f.endsWith('.md'))
    .sort();

  const posts = files.map((file, i) => {
    const full = path.join(POSTS_DIR, file);
    const raw = fs.readFileSync(full, 'utf8');
    const { meta, body } = parseFrontmatter(raw);
    const slug = meta.slug || file.replace(/\.md$/, '');
    const id = meta.id != null ? meta.id : (parseInt(slug, 10) || i + 1);
    const stat = fs.statSync(full);
    const date = meta.date || stat.mtime.toISOString().slice(0, 10);
    const tags = Array.isArray(meta.tags) ? meta.tags : (meta.tags ? [meta.tags] : []);
    const excerpt = meta.excerpt || makeExcerpt(body);
    // 字数：中文按字符计，英文按单词计；阅读速度 300 字/分钟
    const cnChars = (body.match(/[\u4e00-\u9fa5]/g) || []).length;
    const enWords = (body.replace(/[\u4e00-\u9fa5]/g, ' ').match(/[A-Za-z0-9]+/g) || []).length;
    const words = cnChars + enWords;
    const readingMinutes = Math.max(1, Math.round(words / 300));
    return {
      id,
      slug,
      title: meta.title || slug,
      date,
      tags,
      status: meta.status || 'published',
      author: meta.author || null,
      cover: meta.cover || null,
      excerpt,
      words,
      readingMinutes,
      file: 'content/posts/' + file
    };
  });

  posts.sort((a, b) => (b.date || '').localeCompare(a.date || ''));

  // 按维度聚合标签（含篇数），供标签索引页使用
  const tagCount = {};
  posts.forEach(p => (p.tags || []).forEach(t => { tagCount[t] = (tagCount[t] || 0) + 1; }));
  const tagGroups = {};
  Object.keys(tagCount).sort().forEach(t => {
    const dim = tagDimension(t);
    if (!tagGroups[dim]) tagGroups[dim] = [];
    tagGroups[dim].push({ tag: t, count: tagCount[t] });
  });
  Object.keys(tagGroups).forEach(d => tagGroups[d].sort((a, b) => b.count - a.count || a.tag.localeCompare(b.tag)));

  const out = {
    generatedAt: new Date().toISOString(),
    count: posts.length,
    tagGroups,
    posts
  };

  fs.writeFileSync(MANIFEST, JSON.stringify(out, null, 2) + '\n', 'utf8');

  const published = posts.filter(p => !p.status || p.status === 'published');
  const base = SITE_URL.replace(/\/$/, '');

  // sitemap.xml
  const today = new Date().toISOString().slice(0, 10);
  const sitemapUrls = ['', 'tags', 'archive', 'about'].map(p => {
    const loc = p ? base + '/#/' + p : base + '/';
    return '  <url>\n    <loc>' + xmlEscape(loc) + '</loc>\n    <lastmod>' + today + '</lastmod>\n    <changefreq>weekly</changefreq>\n    <priority>' + (p ? '0.5' : '1.0') + '</priority>\n  </url>';
  });
  published.forEach(p => {
    sitemapUrls.push('  <url>\n    <loc>' + xmlEscape(base + '/#/post/' + encodeURIComponent(p.slug)) + '</loc>\n    <lastmod>' + xmlEscape(p.date) + '</lastmod>\n    <changefreq>monthly</changefreq>\n    <priority>0.8</priority>\n  </url>');
  });
  fs.writeFileSync(path.join(ROOT, 'sitemap.xml'),
    '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + sitemapUrls.join('\n') + '\n</urlset>\n', 'utf8');

  // rss.xml
  const rssItems = published.slice(0, 20).map(p => {
    const link = base + '/#/post/' + encodeURIComponent(p.slug);
    return '    <item>\n      <title>' + xmlEscape(p.title) + '</title>\n      <link>' + xmlEscape(link) + '</link>\n      <guid isPermaLink="true">' + xmlEscape(link) + '</guid>\n      <pubDate>' + xmlEscape(new Date(p.date).toUTCString()) + '</pubDate>\n      <description>' + xmlEscape(p.excerpt || '') + '</description>\n' +
      (p.tags || []).map(t => '      <category>' + xmlEscape(t) + '</category>').join('\n') + '\n    </item>';
  });
  fs.writeFileSync(path.join(ROOT, 'rss.xml'),
    '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel>\n' +
    '    <title>' + xmlEscape(SITE_TITLE) + '</title>\n    <link>' + xmlEscape(base + '/') + '</link>\n    <description>' + xmlEscape(SITE_DESC) + '</description>\n    <language>zh-CN</language>\n' +
    rssItems.join('\n') + '\n</channel></rss>\n', 'utf8');

  console.log('✓ 已生成 manifest.json / sitemap.xml / rss.xml，共 ' + posts.length + ' 篇文章：');
  posts.forEach(p => console.log('  - [' + p.date + '] ' + p.title + '  (' + p.slug + ')'));
}

main();
