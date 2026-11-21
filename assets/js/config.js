window.SB = window.SB || {};

SB.config = {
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
    // 本地离线音源（放 assets/audio/ 下，填相对路径即可）。数组可放多首，顺序播放、循环。
    local: [
      { title: '爱的故事上集 (DJ版)', artist: '梦涵', src: 'assets/audio/love-story-dj.mp3' },
      { title: 'Ambient Drone', artist: '内置氛围音', src: 'assets/audio/ambient-drone.mp3' }
    ],
    // 在线电台音源（本地文件不可用时才轮到，可留空数组 [] 完全禁用网络流）
    sources: [
      { title: 'Drone Zone', artist: 'SomaFM', src: 'https://ice1.somafm.com/dronezone-128-mp3' },
      { title: 'Drone Zone', artist: 'SomaFM · 备用', src: 'https://ice2.somafm.com/dronezone-128-mp3' }
    ]
  },
  postsPath: 'content/posts',
  aboutPath: 'content/about.md',
  manifestPath: 'content/posts/manifest.json'
};
