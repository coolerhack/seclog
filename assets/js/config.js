window.SB = window.SB || {};

SB.config = {
  siteUrl: 'https://coolerhack.github.io/seclog/',
  pageSize: 10,
  title: 'SecLog',
  tagline: '网络安全个人博客 · 攻防笔记与实战复盘',
  author: 'K4',
  authorBio: '一线安全研究员，关注 Web 安全、渗透测试与威胁狩猎。',
  repo: 'https://github.com/coolerhack/seclog',
  social: {
    github: 'https://github.com/coolerhack',
    email: 'k4@seclog.dev'
  },
  music: {
    // 本地离线音源：只保留这一首，不再降级到氛围音或网络电台。
    local: [
      { title: '爱的故事上集 (DJ版)', artist: '梦涵', src: 'assets/audio/love-story-dj.mp3' }
    ],
    // 无网络源：加载失败时播放器会明确报错，不再偷偷切换。
    sources: []
  },
  postsPath: 'content/posts',
  aboutPath: 'content/about.md',
  manifestPath: 'content/posts/manifest.json'
};
