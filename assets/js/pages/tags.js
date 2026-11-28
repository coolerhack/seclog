window.SB = window.SB || {};
SB.pages = SB.pages || {};

SB.pages.tags = async function () {
  var ui = SB.ui, store = SB.store;
  var groups = store.tagGroups();
  var dims = Object.keys(groups);
  var frag = ui.el('div');

  frag.appendChild(ui.el('a', { class: 'back-link', href: '#/', text: '← 返回首页' }));
  frag.appendChild(ui.el('div', { class: 'page-head' }, [
    ui.el('h1', { text: '# 标签索引' }),
    ui.el('p', { class: 'page-sub', text: '按维度浏览全部标签，点击进入对应文章列表' })
  ]));

  if (!dims.length) {
    frag.appendChild(ui.el('div', { class: 'empty', text: '暂无标签数据，请先运行 node build.js。' }));
    return frag;
  }

  var totalTags = dims.reduce(function (n, d) { return n + groups[d].length; }, 0);
  frag.appendChild(ui.el('div', { class: 'notice', text: '共 ' + dims.length + ' 个维度 · ' + totalTags + ' 个标签' }));

  dims.forEach(function (dim) {
    var items = groups[dim] || [];
    if (!items.length) return;
    var block = ui.el('section', { class: 'tag-group' });
    block.appendChild(ui.el('h2', { class: 'tag-group-title', text: '// ' + dim }));
    var cloud = ui.el('div', { class: 'tag-cloud' });
    items.forEach(function (x) { cloud.appendChild(ui.tagPill(x.tag, null, x.count)); });
    block.appendChild(cloud);
    frag.appendChild(block);
  });

  return frag;
};
