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

3. 推到仓库即可上线（本地文件会被一起部署）。播放器会自动顺序播放、循环，支持 ⏮/⏭ 切歌与真实进度显示。

## 容错顺序

`local 本地文件` → `sources 在线电台` → `Web Audio 合成氛围音`。
全部失效时仍会出声（合成音），保证"一定能播"。

## 体积建议

单首控制在 5MB 以内，总目录建议 < 20MB，避免拖慢页面。可用 ffmpeg 压缩：

```bash
ffmpeg -i input.mp3 -b:a 96k -map_metadata -1 output.mp3
```

当前示例 `ambient-drone.mp3` 为 ffmpeg 合成的 90 秒氛围音（约 1.1MB），可直接替换或删除。
