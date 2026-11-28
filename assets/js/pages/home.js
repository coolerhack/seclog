window.SB = window.SB || {};
SB.pages = SB.pages || {};

SB.pages.home = async function (ctx) {
  var ui = SB.ui, store = SB.store;
  var q = ctx.query.q || '';
  var allPosts = q ? await store.search(q) : store.published();
  var tags = store.tags();
  var frag = ui.el('div');

  var pageSize = SB.config.pageSize || 10;
  var totalPages = Math.max(1, Math.ceil(allPosts.length / pageSize));
  var page = parseInt(ctx.query.page, 10) || 1;
  if (page < 1) page = 1;
  if (page > totalPages) page = totalPages;
  var posts = allPosts.slice((page - 1) * pageSize, page * pageSize);

  function pageHash(n) {
    var parts = [];
    if (q) parts.push('q=' + encodeURIComponent(q));
    if (n > 1) parts.push('page=' + n);
    return '#/' + (parts.length ? '?' + parts.join('&') : '');
  }

  var hero = ui.el('section', { class: 'hero hero-banner' });
  hero.appendChild(ui.el('div', { class: 'term-line' }, [
    ui.el('span', { class: 'prompt', text: 'visitor@seclog' }),
    ui.el('span', { text: ':' }),
    ui.el('span', { class: 'path', text: '~' }),
    ui.el('span', { text: '$ ./boot --banner' })
  ]));
  hero.appendChild(ui.el('h1', { class: 'banner-title', text: 'SECLOG' }));
  hero.appendChild(ui.el('p', { class: 'tagline', text: SB.config.tagline }));
  hero.appendChild(ui.el('div', { class: 'hero-meta' }, [
    ui.el('span', { class: 'tag-pill', text: store.published().length + ' 篇文章' }),
    ui.el('span', { class: 'tag-pill', text: tags.length + ' 个标签' })
  ]));
  frag.appendChild(hero);

  if (q) {
    frag.appendChild(ui.el('div', { class: 'notice', text: '搜索「' + q + '」找到 ' + posts.length + ' 篇' }));
  }

  frag.appendChild(ui.el('div', { class: 'section-title' }, [
    ui.el('h2', { text: q ? '## 搜索结果' : '## 最新文章' }),
    ui.el('span', { class: 'count', text: '第 ' + page + '/' + totalPages + ' 页 · 共 ' + allPosts.length + ' 篇' })
  ]));

  if (!posts.length) {
    frag.appendChild(ui.el('div', {
      class: 'empty',
      text: q ? '没有匹配的文章。' : '还没有发布文章，去 content/posts 放一篇 .md 吧。'
    }));
    return frag;
  }

  var list = ui.el('div', { class: 'post-list' });
  posts.forEach(function (p) {
    var card = ui.el('a', { class: 'post-card', href: '#/post/' + encodeURIComponent(p.slug) });
    var metaWrap = ui.el('div', { class: 'pc-meta' }, [
      ui.el('span', { class: 'pc-date', text: ui.formatDate(p.date) })
    ]);
    if (p.readingMinutes) metaWrap.appendChild(ui.el('span', { class: 'pc-reading', text: '⏱ ' + p.readingMinutes + ' 分钟' }));
    card.appendChild(ui.el('div', { class: 'pc-top' }, [
      ui.el('h3', { text: p.title }),
      metaWrap
    ]));
    if (p.excerpt) card.appendChild(ui.el('p', { class: 'pc-excerpt', text: p.excerpt }));
    var tagWrap = ui.el('div', { class: 'pc-tags' });
    (p.tags || []).slice(0, 6).forEach(function (t) { tagWrap.appendChild(ui.tagPill(t)); });
    card.appendChild(tagWrap);
    list.appendChild(card);
  });
  frag.appendChild(list);

  if (totalPages > 1) {
    var nav = ui.el('nav', { class: 'pagination', 'aria-label': '分页导航' });
    nav.appendChild(ui.el('a', {
      class: 'page-link' + (page === 1 ? ' disabled' : ''),
      href: pageHash(page - 1),
      text: '« 上一页'
    }));

    var nums = [];
    for (var i = 1; i <= totalPages; i++) {
      if (i === 1 || i === totalPages || Math.abs(i - page) <= 1) nums.push(i);
      else if (nums[nums.length - 1] !== '…') nums.push('…');
    }
    nums.forEach(function (n) {
      if (n === '…') { nav.appendChild(ui.el('span', { class: 'page-ellipsis', text: '…' })); return; }
      nav.appendChild(ui.el('a', {
        class: 'page-link' + (n === page ? ' active' : ''),
        href: pageHash(n),
        text: String(n)
      }));
    });

    nav.appendChild(ui.el('a', {
      class: 'page-link' + (page === totalPages ? ' disabled' : ''),
      href: pageHash(page + 1),
      text: '下一页 »'
    }));
    frag.appendChild(nav);
  }

  return frag;
};
