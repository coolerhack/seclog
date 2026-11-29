window.SB = window.SB || {};
SB.pages = SB.pages || {};

SB.pages.tag = async function (ctx) {
  var ui = SB.ui, store = SB.store;
  var tag = decodeURIComponent(ctx.params[0]);
  var allPosts = store.byTag(tag);
  var frag = ui.el('div');

  // 分页：URL #/tag/<tag>?page=N
  var pager = ui.paginate(allPosts.length, ctx.query.page, function (n) {
    return '#/tag/' + encodeURIComponent(tag) + (n > 1 ? '?page=' + n : '');
  });
  var posts = pager.slice(allPosts);

  frag.appendChild(ui.backBar('标签索引'));
  frag.appendChild(ui.breadcrumb([
    { text: '标签', href: '#/tags' },
    { text: tag }
  ]));
  frag.appendChild(ui.el('div', { class: 'section-title' }, [
    ui.el('h2', { text: '# ' + tag }),
    ui.el('span', { class: 'count', text: '第 ' + pager.page + '/' + pager.totalPages + ' 页 · 共 ' + allPosts.length + ' 篇' })
  ]));

  if (!posts.length) {
    frag.appendChild(ui.el('div', { class: 'empty', text: '该标签下暂无文章。' }));
    return frag;
  }

  var list = ui.el('div', { class: 'post-list' });
  posts.forEach(function (p) {
    var card = ui.el('a', { class: 'post-card', href: '#/post/' + encodeURIComponent(p.slug) }, [
      ui.el('div', { class: 'pc-top' }, [
        ui.el('h3', { text: p.title }),
        ui.el('span', { class: 'pc-date', text: ui.formatDate(p.date) })
      ])
    ]);
    if (p.excerpt) card.appendChild(ui.el('p', { class: 'pc-excerpt', text: p.excerpt }));
    list.appendChild(card);
  });
  frag.appendChild(list);

  var nav = pager.node();
  if (nav) frag.appendChild(nav);
  return frag;
};
