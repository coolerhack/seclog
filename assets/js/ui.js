window.SB = window.SB || {};

SB.ui = (function () {
  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined) return;
        if (k === 'class') node.className = v;
        else if (k === 'html') node.innerHTML = v;
        else if (k === 'text') node.textContent = v;
        else if (k.slice(0, 2) === 'on' && typeof v === 'function') node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, v);
      });
    }
    (children || []).forEach(function (c) {
      if (c == null) return;
      node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    });
    return node;
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function formatDate(d) {
    if (!d) return '';
    var dt = new Date(d);
    if (isNaN(dt.getTime())) return String(d);
    var m = String(dt.getMonth() + 1).padStart(2, '0');
    var day = String(dt.getDate()).padStart(2, '0');
    return dt.getFullYear() + '-' + m + '-' + day;
  }

  function debounce(fn, wait) {
    var t;
    return function () {
      var args = arguments, ctx = this;
      clearTimeout(t);
      t = setTimeout(function () { fn.apply(ctx, args); }, wait);
    };
  }

  function downloadText(filename, text, mime) {
    var blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = el('a', { href: url, download: filename });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  /** 智能返回条：根据来源显示「返回 XXX」；fallbackLabel 用于无来源时 */
  function backBar(fallbackLabel) {
    var r = SB.router;
    var label = (r && r.backLabel) ? r.backLabel() : null;
    var href = (r && r.backHref) ? r.backHref('#/') : '#/';
    var wrap = el('div', { class: 'back-bar' });
    wrap.appendChild(el('a', { class: 'back-link', href: href, text: '← 返回' + (label || fallbackLabel || '首页') }));
    wrap.appendChild(el('a', { class: 'back-home', href: '#/', text: '首页' }));
    return wrap;
  }

  /** 面包屑：items = [{text, href}]，最后一项不带 href */
  function breadcrumb(items) {
    var nav = el('nav', { class: 'breadcrumb', 'aria-label': '面包屑' });
    nav.appendChild(el('a', { href: '#/', text: '首页' }));
    (items || []).forEach(function (it) {
      nav.appendChild(el('span', { class: 'crumb-sep', text: '/' }));
      if (it.href) nav.appendChild(el('a', { href: it.href, text: it.text }));
      else nav.appendChild(el('span', { class: 'crumb-current', text: it.text }));
    });
    return nav;
  }

  /**
   * 通用分页器：计算页码、切片、渲染页码导航。
   * @param total 总条数
   * @param pageParam 当前页（字符串或数字）
   * @param hashFn 接收页码返回 href 的函数
   * @returns {page, totalPages, start, end, slice(arr), node}
   */
  function paginate(total, pageParam, hashFn) {
    var pageSize = (window.SB && SB.config && SB.config.pageSize) || 10;
    var totalPages = Math.max(1, Math.ceil(total / pageSize));
    var page = parseInt(pageParam, 10) || 1;
    if (page < 1) page = 1;
    if (page > totalPages) page = totalPages;
    var start = (page - 1) * pageSize;
    var end = page * pageSize;

    function slice(arr) { return arr.slice(start, end); }

    function node() {
      if (totalPages <= 1) return null;
      var nav = el('nav', { class: 'pagination', 'aria-label': '分页导航' });
      nav.appendChild(el('a', {
        class: 'page-link' + (page === 1 ? ' disabled' : ''),
        href: hashFn(page - 1), text: '« 上一页'
      }));
      var nums = [];
      for (var i = 1; i <= totalPages; i++) {
        if (i === 1 || i === totalPages || Math.abs(i - page) <= 1) nums.push(i);
        else if (nums[nums.length - 1] !== '…') nums.push('…');
      }
      nums.forEach(function (n) {
        if (n === '…') { nav.appendChild(el('span', { class: 'page-ellipsis', text: '…' })); return; }
        nav.appendChild(el('a', {
          class: 'page-link' + (n === page ? ' active' : ''),
          href: hashFn(n), text: String(n)
        }));
      });
      nav.appendChild(el('a', {
        class: 'page-link' + (page === totalPages ? ' disabled' : ''),
        href: hashFn(page + 1), text: '下一页 »'
      }));
      return nav;
    }

    return { page: page, totalPages: totalPages, start: start, end: end, slice: slice, node: node };
  }

  function tagPill(tag, href, count) {
    var a = el('a', {
      class: 'tag-pill',
      href: href || ('#/tag/' + encodeURIComponent(tag))
    });
    a.appendChild(document.createTextNode(tag));
    if (count != null) a.appendChild(el('span', { class: 'tag-count', text: String(count) }));
    return a;
  }

  return {
    el: el,
    escapeHtml: escapeHtml,
    formatDate: formatDate,
    debounce: debounce,
    downloadText: downloadText,
    backBar: backBar,
    breadcrumb: breadcrumb,
    paginate: paginate,
    tagPill: tagPill
  };
})();
