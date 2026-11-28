window.SB = window.SB || {};

SB.md = (function () {
  function configure() {
    if (window.marked && typeof marked.setOptions === 'function') {
      marked.setOptions({ gfm: true, breaks: false, headerIds: true, mangle: false });
    }
    if (window.DOMPurify) {
      DOMPurify.addHook('afterSanitizeAttributes', function (node) {
        if (node.tagName === 'A' && node.getAttribute('href')) {
          node.setAttribute('target', '_blank');
          node.setAttribute('rel', 'noopener noreferrer');
        }
      });
    }
  }

  function render(rawMarkdown) {
    if (!window.marked) {
      // 降级：marked 未加载（如离线）时展示纯文本
      var pre = document.createElement('pre');
      pre.style.whiteSpace = 'pre-wrap';
      pre.textContent = rawMarkdown || '';
      return pre.outerHTML;
    }
    var html = marked.parse(rawMarkdown || '');
    if (window.DOMPurify) {
      return DOMPurify.sanitize(html, {
        ADD_ATTR: ['target', 'rel'],
        FORBID_TAGS: ['style', 'iframe'],
        FORBID_ATTR: ['onerror', 'onload', 'onclick']
      });
    }
    return html;
  }

  function addCopyButtons(container) {
    container.querySelectorAll('pre').forEach(function (pre) {
      if (pre.querySelector('.copy-code')) return;
      var btn = document.createElement('button');
      btn.className = 'copy-code';
      btn.type = 'button';
      btn.textContent = '复制';
      btn.setAttribute('aria-label', '复制代码');
      btn.addEventListener('click', function () {
        var code = pre.querySelector('code');
        var text = code ? code.textContent : pre.textContent;
        var done = function () {
          btn.textContent = '✓ 已复制';
          setTimeout(function () { btn.textContent = '复制'; }, 1500);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done).catch(fallback);
        } else fallback();
        function fallback() {
          var ta = document.createElement('textarea');
          ta.value = text;
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          try { document.execCommand('copy'); done(); } catch (e) { btn.textContent = '复制失败'; }
          ta.remove();
        }
      });
      pre.classList.add('has-copy');
      pre.insertBefore(btn, pre.firstChild);
    });
  }

  function highlight(container) {
    if (window.hljs) {
      container.querySelectorAll('pre code').forEach(function (block) {
        try { hljs.highlightElement(block); } catch (e) { /* 忽略单语言高亮失败 */ }
      });
    }
    addCopyButtons(container);
  }

  return { configure: configure, render: render, highlight: highlight, addCopyButtons: addCopyButtons };
})();
