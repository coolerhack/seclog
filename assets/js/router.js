window.SB = window.SB || {};

SB.router = (function () {
  var routes = [];
  var notFoundHandler = null;
  var mountEl = null;
  var historyStack = [];   // 站内导航历史：保存 {path, query}
  var current = null;

  function parse() {
    var hash = location.hash.replace(/^#/, '') || '/';
    var qi = hash.indexOf('?');
    var path = qi === -1 ? hash : hash.slice(0, qi);
    var query = {};
    if (qi !== -1) {
      hash.slice(qi + 1).split('&').forEach(function (kv) {
        if (!kv) return;
        var p = kv.split('=');
        query[decodeURIComponent(p[0])] = decodeURIComponent(p[1] || '');
      });
    }
    return { path: path, query: query };
  }

  function match(path) {
    for (var i = 0; i < routes.length; i++) {
      var m = path.match(routes[i].re);
      if (m) return { handler: routes[i].handler, params: m.slice(1) };
    }
    return null;
  }

  function toHash(ctx) {
    if (!ctx) return '#/';
    var parts = [];
    if (ctx.query) {
      Object.keys(ctx.query).forEach(function (k) {
        if (ctx.query[k]) parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(ctx.query[k]));
      });
    }
    return '#' + (ctx.path || '/') + (parts.length ? '?' + parts.join('&') : '');
  }

  /** 上一个不同的站内路由；无则返回 null */
  function previous() {
    for (var i = historyStack.length - 1; i >= 0; i--) {
      if (toHash(historyStack[i]) !== toHash(current)) return historyStack[i];
    }
    return null;
  }

  /** 智能返回链接：优先来源页，否则 fallback */
  function backHref(fallback) {
    var p = previous();
    return p ? toHash(p) : (fallback || '#/');
  }

  /** 来源描述，用于「返回 XXX」文案；无来源返回 null */
  function backLabel() {
    var p = previous();
    if (!p) return null;
    var path = p.path || '';
    if (path === '/') return '首页';
    if (path.indexOf('/tags') === 0) return '标签索引';
    if (path.indexOf('/tag/') === 0) return '标签';
    if (path.indexOf('/archive') === 0) return '归档';
    if (path.indexOf('/about') === 0) return '关于';
    if (path.indexOf('/post/') === 0) return '文章';
    if (p.query && p.query.q) return '搜索结果';
    return '上一页';
  }

  function updateNav(path) {
    document.querySelectorAll('.nav a[data-route]').forEach(function (a) {
      var r = a.getAttribute('data-route');
      var active = (r === 'home' && (path === '/' || path === '')) ||
                   (r === 'tags' && (path.indexOf('/tags') === 0 || path.indexOf('/tag/') === 0)) ||
                   (r === 'archive' && path.indexOf('/archive') === 0) ||
                   (r === 'about' && path.indexOf('/about') === 0);
      a.classList.toggle('active', active);
    });
  }

  async function resolve() {
    var ctx = parse();
    var nextHash = toHash(ctx);
    // 记录来源：只有真正切换页面时才入栈
    if (current && toHash(current) !== nextHash) historyStack.push(current);
    if (historyStack.length > 20) historyStack.shift();
    current = ctx;
    var m = match(ctx.path);
    var node;
    try {
      if (m) node = await m.handler({ params: m.params, query: ctx.query, path: ctx.path });
      else if (notFoundHandler) node = await notFoundHandler(ctx);
      else node = SB.ui.el('div', { class: 'empty', text: '页面不存在' });
    } catch (e) {
      node = SB.ui.el('div', { class: 'notice', text: '加载出错：' + ((e && e.message) || e) });
    }
    mountEl.innerHTML = '';
    if (node) mountEl.appendChild(node);
    if (SB.md && SB.md.highlight) SB.md.highlight(mountEl);
    updateNav(ctx.path);
    window.scrollTo(0, 0);
  }

  function add(re, handler) { routes.push({ re: re, handler: handler }); }
  function setNotFound(h) { notFoundHandler = h; }
  function start(el) {
    mountEl = el;
    window.addEventListener('hashchange', resolve);
    return resolve();
  }
  function go(path) { location.hash = path; }

  return { add: add, setNotFound: setNotFound, start: start, go: go, parse: parse,
           previous: previous, backHref: backHref, backLabel: backLabel, toHash: toHash };
})();
