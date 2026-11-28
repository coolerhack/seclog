window.SB = window.SB || {};

SB.store = (function () {
  var manifest = null;
  var manifestMeta = null;
  var aboutCache = null;
  var postCache = {};

  function stripHtml(s) {
    var d = document.createElement('div');
    d.textContent = s == null ? '' : s;
    return d.textContent;
  }

  function stripFrontmatter(raw) {
    var m = raw.match(/^---\s*\n([\s\S]*?)\n---\s*\n?/);
    return m ? raw.slice(m[0].length) : raw;
  }

  async function load() {
    var res = await fetch(SB.config.manifestPath, { cache: 'no-cache' });
    if (!res.ok) throw new Error('清单加载失败：HTTP ' + res.status);
    var data = await res.json();
    manifest = (data.posts || []).filter(function (p) { return p.status !== 'hidden'; });
    manifestMeta = { tagGroups: data.tagGroups || {} };
  }

  function tagGroups() {
    return manifestMeta ? manifestMeta.tagGroups : {};
  }

  /** 按年-月聚合文章，返回 [{year, months:[{month, posts}]}] */
  function archive() {
    var map = {};
    published().forEach(function (p) {
      var d = String(p.date || '');
      var m = d.match(/^(\d{4})-(\d{2})/);
      if (!m) return;
      var y = m[1], mo = m[2];
      if (!map[y]) map[y] = {};
      if (!map[y][mo]) map[y][mo] = [];
      map[y][mo].push(p);
    });
    return Object.keys(map).sort().reverse().map(function (y) {
      return {
        year: y,
        months: Object.keys(map[y]).sort().reverse().map(function (mo) {
          return { month: mo, posts: map[y][mo] };
        })
      };
    });
  }

  function all() {
    return (manifest || []).slice().sort(function (a, b) {
      return (b.date || '').localeCompare(a.date || '');
    });
  }
  function published() {
    return all().filter(function (p) { return !p.status || p.status === 'published'; });
  }
  function get(slugOrId) {
    if (!manifest) return null;
    return manifest.find(function (p) {
      return p.slug === slugOrId || String(p.id) === String(slugOrId);
    }) || null;
  }
  function tagStats() {
    var map = {};
    (manifest || []).forEach(function (p) {
      (p.tags || []).forEach(function (t) { map[t] = (map[t] || 0) + 1; });
    });
    return Object.keys(map).sort().map(function (t) { return { tag: t, count: map[t] }; });
  }
  function tags() {
    return tagStats().map(function (x) { return x.tag; });
  }
  function byTag(tag) {
    return published().filter(function (p) {
      return (p.tags || []).indexOf(tag) !== -1;
    });
  }
  function filter(q) {
    q = (q || '').trim().toLowerCase();
    if (!q) return published();
    return published().filter(function (p) {
      var hay = (p.title + ' ' + (p.tags || []).join(' ') + ' ' + (p.excerpt || '')).toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  /** 全文搜索：标题/标签/摘要优先命中，再读取正文匹配。正文按 slug 缓存。 */
  async function search(q) {
    q = (q || '').trim().toLowerCase();
    if (!q) return published();
    var base = published();
    var metaHits = base.filter(function (p) {
      var hay = (p.title + ' ' + (p.tags || []).join(' ') + ' ' + (p.excerpt || '')).toLowerCase();
      return hay.indexOf(q) !== -1;
    });
    var metaSet = {};
    metaHits.forEach(function (p) { metaSet[p.slug] = true; });
    var bodyHits = [];
    for (var i = 0; i < base.length; i++) {
      var p = base[i];
      if (metaSet[p.slug]) continue;
      try {
        var md = await postMarkdown(p);
        if (md.toLowerCase().indexOf(q) !== -1) bodyHits.push(p);
      } catch (e) { /* 单篇读取失败不影响其它结果 */ }
    }
    return metaHits.concat(bodyHits).sort(function (a, b) {
      return (b.date || '').localeCompare(a.date || '');
    });
  }

  async function postMarkdown(post) {
    if (postCache[post.slug]) return postCache[post.slug];
    var res = await fetch(post.file, { cache: 'no-cache' });
    if (!res.ok) throw new Error('文章加载失败：HTTP ' + res.status);
    var raw = await res.text();
    var body = stripFrontmatter(raw);
    postCache[post.slug] = body;
    return body;
  }

  async function about() {
    if (aboutCache !== null) return aboutCache;
    try {
      var res = await fetch(SB.config.aboutPath, { cache: 'no-cache' });
      aboutCache = res.ok ? await res.text() : '';
    } catch (e) { aboutCache = ''; }
    return aboutCache;
  }

  return {
    load: load,
    all: all,
    published: published,
    get: get,
    tags: tags,
    tagStats: tagStats,
    tagGroups: tagGroups,
    archive: archive,
    byTag: byTag,
    filter: filter,
    search: search,
    postMarkdown: postMarkdown,
    about: about,
    stripHtml: stripHtml
  };
})();
