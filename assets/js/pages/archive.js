window.SB = window.SB || {};
SB.pages = SB.pages || {};

SB.pages.archive = async function () {
  var ui = SB.ui, store = SB.store;
  var years = store.archive();
  var frag = ui.el('div');

  frag.appendChild(ui.el('a', { class: 'back-link', href: '#/', text: '← 返回首页' }));
  frag.appendChild(ui.el('div', { class: 'page-head' }, [
    ui.el('h1', { text: '# 归档' }),
    ui.el('p', { class: 'page-sub', text: '按年月回顾全部文章' })
  ]));

  if (!years.length) {
    frag.appendChild(ui.el('div', { class: 'empty', text: '暂无文章。' }));
    return frag;
  }

  var total = years.reduce(function (n, y) {
    return n + y.months.reduce(function (m, mo) { return m + mo.posts.length; }, 0);
  }, 0);
  frag.appendChild(ui.el('div', { class: 'notice', text: '共 ' + years.length + ' 个年份 · ' + total + ' 篇文章' }));

  years.forEach(function (y) {
    var yBlock = ui.el('section', { class: 'archive-year' });
    yBlock.appendChild(ui.el('h2', { class: 'archive-year-title', text: y.year }));
    y.months.forEach(function (mo) {
      var mBlock = ui.el('div', { class: 'archive-month' });
      mBlock.appendChild(ui.el('div', { class: 'archive-month-label', text: y.year + '-' + mo.month + '  (' + mo.posts.length + ')' }));
      var list = ui.el('ul', { class: 'archive-list' });
      mo.posts.forEach(function (p) {
        list.appendChild(ui.el('li', {}, [
          ui.el('a', { href: '#/post/' + encodeURIComponent(p.slug), text: p.title }),
          ui.el('span', { class: 'archive-date', text: ui.formatDate(p.date) })
        ]));
      });
      mBlock.appendChild(list);
      yBlock.appendChild(mBlock);
    });
    frag.appendChild(yBlock);
  });

  return frag;
};
