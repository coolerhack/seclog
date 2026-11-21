# 本地音乐目录

侧边栏音乐播放器**优先播放本目录下的文件**，完全离线可用（无需网络、无跨域问题）。

## 换成自己的音乐（3 步）

1. 把你的 `mp3` / `ogg` / `m4a` 文件放进本目录，例如 `my-song.mp3`。
2. 编辑 `assets/js/config.js` 的 `music.local` 数组，按播放顺序填写：

```js
music: {
  local: [
    { title: '第一首歌', artist: '歌手A', src: 'assets/audio/my-song.mp3' },
    { title: '第二首歌', artist: '歌手B', src: 'assets/audio/another.mp3' }
  ],
  sources: []   // 想彻底不用网络电台就留空数组
}
```

3. 推到仓库即可上线（本地文件会被一起部署）。播放器顺序播放、循环，支持 ⏮/⏭ 切歌与真实进度显示。

## 播放失败排查

播放器**只播放 local 里的文件**，加载失败会明确报错（副标题显示「播放失败」），不再自动降级。常见原因：
- 用 `file://` 直接打开 HTML（浏览器会拦截）→ 必须用 HTTP：`python -m http.server 8000` 后访问 `http://localhost:8000`
- `src` 路径写错，或文件名含中文/空格导致编码问题 → 用 ASCII 文件名
- 静态快照预览服务未托管 mp3 → 需通过真实 HTTP 站点访问

## 体积建议

单首控制在 5MB 以内，总目录建议 < 20MB，避免拖慢页面。可用 ffmpeg 压缩：

```bash
ffmpeg -i input.mp3 -b:a 96k -map_metadata -1 output.mp3
```

当前文件 `love-story-dj.mp3` 是《爱的故事上集 (DJ版)》- 梦涵，已转码为 96kbps（3.9MB）。
