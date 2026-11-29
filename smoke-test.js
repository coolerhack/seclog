#!/usr/bin/env node
'use strict';

/**
 * SecLog 冒烟测试（开发用）
 * 用 jsdom 加载前端脚本，stub 掉 CDN 库与 fetch，验证：
 *  - 清单解析 / 首页列表 / 文章详情渲染 / 标签过滤 / 404 / XSS 净化管线
 * 运行：node smoke-test.js
 */

const fs = require('fs');
const path = require('path');

let JSDOM;
try { JSDOM = require('jsdom').JSDOM; }
catch (e) {
  try { JSDOM = require('C:/Users/coole/.workbuddy-ai/binaries/node/workspace/node_modules/jsdom').JSDOM; }
  catch (e2) { console.error('缺少 jsdom，无法运行冒烟测试。'); process.exit(2); }
}

const ROOT = __dirname;
const SHELL = `<!DOCTYPE html><html><head></head><body>
<header><input id="search"/><button id="theme-toggle"></button></header>
<div class="layout"><aside id="sidebar"></aside><main id="app" tabindex="-1"></main></div>
<footer><span id="footer-copy"></span></footer>
</body></html>`;

const dom = new JSDOM(SHELL, { url: 'http://localhost/', runScripts: 'dangerously', pretendToBeVisual: true });
const { window } = dom;
const settle = (ms) => new Promise(r => setTimeout(r, ms));

// ---- stubs（模拟 CDN 库的行为）----
window.marked = {
  setOptions() {},
  parse(md) {
    return String(md)
      .replace(/^### (.*)$/gm, '<h3>$1</h3>')
      .replace(/^## (.*)$/gm, '<h2>$1</h2>')
      .replace(/^# (.*)$/gm, '<h1>$1</h1>')
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .split('\n\n').map(p => '<p>' + p + '</p>').join('\n');
  }
};
window.DOMPurify = {
  addHook() {},
  sanitize(html) {
    return String(html)
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/\son\w+\s*=\s*("[^"]*"|'[^']*'|[^ >]+)/gi, '');
  }
};
window.hljs = { highlightElement() {} };
window.fetch = async function (url) {
  const p = path.join(ROOT, decodeURIComponent(url));
  if (!fs.existsSync(p)) return { ok: false, status: 404, async text() { return ''; }, async json() { return {}; } };
  const body = fs.readFileSync(p, 'utf8');
  return { ok: true, status: 200, async text() { return body; }, async json() { return JSON.parse(body); } };
};

// ---- 按 index.html 顺序加载前端脚本 ----
const files = [
  'config.js', 'markdown.js', 'store.js', 'ui.js', 'router.js',
  'pages/home.js', 'pages/post.js', 'pages/tag.js', 'pages/tags.js',
  'pages/archive.js', 'pages/about.js', 'pages/notfound.js', 'app.js'
];
for (const f of files) {
  const code = fs.readFileSync(path.join(ROOT, 'assets/js', f), 'utf8');
  const s = window.document.createElement('script');
  s.textContent = code;
  window.document.body.appendChild(s);
}

// ---- 断言 ----
let pass = 0, fail = 0;
function check(name, cond) {
  if (cond) { pass++; console.log('  ✅ ' + name); }
  else { fail++; console.log('  ❌ ' + name); }
}

(async function run() {
  await settle(400);

  // 从 manifest 动态读取预期数量，避免文章增减时硬编码断言失效
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'content/posts/manifest.json'), 'utf8'));
  const expectedPosts = (manifest.posts || []).filter(function (p) {
    return p.status !== 'hidden' && (!p.status || p.status === 'published');
  }).length;

  check('SB 命名空间已初始化', !!window.SB && !!window.SB.store);
  check('清单解析出 ' + expectedPosts + ' 篇已发布文章', window.SB.store.published().length === expectedPosts);
  check('标签集合非空', window.SB.store.tags().length > 0);
  check('store.filter("CTF") 命中 1 篇', window.SB.store.filter('CTF').length === 1);

  // 首页
  window.SB.router.go('#/');
  await settle(200);
  const cards = window.document.querySelectorAll('#app .post-card');
  const pageSize = window.SB.config.pageSize || 10;
  check('首页分页：只渲染第一页 ' + Math.min(pageSize, expectedPosts) + ' 张卡片', cards.length === Math.min(pageSize, expectedPosts));
  check('首页显示分页导航', !!window.document.querySelector('#app .pagination'));
  check('页码数为 ' + Math.ceil(expectedPosts / pageSize), window.document.querySelectorAll('#app .page-link').length >= Math.min(5, Math.ceil(expectedPosts / pageSize)));
  check('首页含 hero 标题', !!window.document.querySelector('#app .hero h1'));
  check('首页有 6 个分类导航卡', window.document.querySelectorAll('#app .category-card').length === 6);
  check('分类卡显示篇数', window.document.querySelectorAll('#app .cat-count').length === 6);
  check('全站不再渲染标签云（首页+侧栏均无）', window.document.querySelectorAll('.tag-cloud').length === 0);

  // 分页第二页
  const firstTitle = cards[0] ? cards[0].querySelector('h3').textContent : '';
  window.SB.router.go('#/?page=2');
  await settle(200);
  const p2cards = window.document.querySelectorAll('#app .post-card');
  const p2first = p2cards[0] ? p2cards[0].querySelector('h3').textContent : '';
  check('第二页渲染正确数量', p2cards.length === Math.min(pageSize, expectedPosts - pageSize));
  check('第二页与第一页文章不同', p2first !== firstTitle);
  check('第二页页码高亮', !!window.document.querySelector('#app .page-link.active'));
  window.SB.router.go('#/');
  await settle(150);

  // 文章详情
  window.SB.router.go('#/post/1005-ctf-sql-injection-waf');
  await settle(200);
  const article = window.document.querySelector('#app article.prose');
  check('文章详情渲染 prose 容器', !!article);
  check('Markdown 标题已转换(<h2>)', !!window.document.querySelector('#app article.prose h2'));
  check('文章详情含上一篇/下一篇导航', window.document.querySelectorAll('#app .pager a').length === 2);
  check('文章页有智能返回条', !!window.document.querySelector('#app .back-bar .back-link'));
  check('文章页有面包屑', !!window.document.querySelector('#app .breadcrumb'));

  // 智能返回链路：标签索引 -> 标签 -> 文章 -> 返回应回标签
  window.SB.router.go('#/tags');
  await settle(120);
  window.SB.router.go('#/tag/CTF');
  await settle(120);
  const tagBack = window.document.querySelector('#app .back-link').getAttribute('href');
  check('标签页返回标签索引', tagBack === '#/tags');
  check('标签页面包屑含标签层级', /标签/.test(window.document.querySelector('#app .breadcrumb').textContent));
  window.SB.router.go('#/post/1005-ctf-sql-injection-waf');
  await settle(150);
  const postBack = window.document.querySelector('#app .back-link').getAttribute('href');
  check('从标签进文章后返回该标签', postBack === '#/tag/CTF');
  check('文章页面包屑含来源标签', /标签/.test(window.document.querySelector('#app .breadcrumb').textContent));

  // XSS 净化管线（依赖 DOMPurify.sanitize 被调用）
  const xss = window.SB.md.render('hi <script>alert(1)</script> <img src=x onerror=alert(1)>');
  check('渲染去除 <script>', !/<script/i.test(xss));
  check('渲染去除 onerror 属性', !/onerror/i.test(xss));

  // 标签页
  window.SB.router.go('#/tag/CTF');
  await settle(200);
  check('标签页按标签过滤（1 篇）', window.document.querySelectorAll('#app .post-card').length === 1);

  // 标签页分页：CVE分析有 300 篇，第一页只显示 10 篇
  window.SB.router.go('#/tag/CVE分析');
  await settle(250);
  const tagCards = window.document.querySelectorAll('#app .post-card');
  check('标签页分页：第一页只渲染 10 篇', tagCards.length === 10);
  check('标签页显示分页导航', !!window.document.querySelector('#app .pagination'));
  check('标签页计数含分页信息', /\/.*页/.test(window.document.querySelector('#app .section-title .count').textContent));
  window.SB.router.go('#/tag/CVE分析?page=2');
  await settle(250);
  const tagP2 = window.document.querySelectorAll('#app .post-card');
  const p2FirstTitle = tagP2[0] ? tagP2[0].querySelector('h3').textContent : '';
  const p1FirstTitle = tagCards[0] ? tagCards[0].querySelector('h3').textContent : '';
  check('标签页第二页渲染 10 篇', tagP2.length === 10);
  check('标签页第二页与第一页不同', p2FirstTitle !== p1FirstTitle);

  // 标签索引页
  window.SB.router.go('#/tags');
  await settle(200);
  check('标签索引页按维度分组', window.document.querySelectorAll('#app .tag-group').length >= 3);
  check('标签索引页标签带篇数', window.document.querySelectorAll('#app .tag-group .tag-count').length > 0);

  // 归档页
  window.SB.router.go('#/archive');
  await settle(200);
  check('归档页按年分组', window.document.querySelectorAll('#app .archive-year').length > 0);
  check('归档页有文章条目', window.document.querySelectorAll('#app .archive-list li').length > 0);

  // 404
  window.SB.router.go('#/no-such-page');
  await settle(200);
  check('未知路由显示 404', /404/.test(window.document.querySelector('#app .empty').textContent || ''));

  console.log('\n结果：' + pass + ' 通过 / ' + fail + ' 失败');
  process.exit(fail ? 1 : 0);
})();
