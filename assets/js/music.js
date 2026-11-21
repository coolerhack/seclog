window.SB = window.SB || {};

/**
 * 通用音乐播放器：本地离线文件（主）→ 在线 Stream（备）→ Web Audio 合成音（兜底）。
 * 真实站点（app.js 动态渲染）与静态快照（preview-real.html）共用。
 * DOM 约定：.music-player 内含 .music-btn / .music-title / .music-sub / .music-time / .music-progress；
 *   可选 .music-prev / .music-next 按钮。
 */
(function () {
  'use strict';

  var S = {
    root: null, btn: null, prevBtn: null, nextBtn: null,
    titleEl: null, subEl: null, timeEl: null, progEl: null,
    audio: null, ctx: null, master: null, nodes: [],
    local: [], streams: [], playlist: [], trackIdx: 0,
    mode: 'idle',           // idle | local | stream | synth
    initialized: false,
    defaultTitle: '', defaultSub: ''
  };

  function cfgMusic() { return (window.SB && SB.config && SB.config.music) || {}; }

  function normList(arr) {
    if (!Array.isArray(arr)) return [];
    return arr.filter(function (s) { return s && s.src; });
  }

  function setUI(title, sub, time) {
    if (S.titleEl) S.titleEl.textContent = title;
    if (S.subEl) S.subEl.textContent = sub;
    if (S.timeEl) S.timeEl.textContent = time;
  }

  function setProgress(pct, live) {
    if (!S.progEl) return;
    S.progEl.style.width = pct + '%';
    S.progEl.classList.toggle('live', !!live);
  }

  function fmtTime(sec) {
    if (!isFinite(sec) || isNaN(sec) || sec < 0) return '00:00';
    var m = Math.floor(sec / 60), s = Math.floor(sec % 60);
    return (m < 10 ? '0' : '') + m + ':' + (s < 10 ? '0' : '') + s;
  }

  function stopAudio() {
    if (S.audio) {
      try { S.audio.pause(); } catch (e) {}
      try { S.audio.removeAttribute('src'); S.audio.load(); } catch (e) {}
      S.audio = null;
    }
  }

  function stopSynth() {
    if (S.master && S.ctx) {
      try {
        S.master.gain.cancelScheduledValues(S.ctx.currentTime);
        S.master.gain.setValueAtTime(S.master.gain.value, S.ctx.currentTime);
        S.master.gain.linearRampToValueAtTime(0, S.ctx.currentTime + 0.4);
      } catch (e) {}
    }
    var nodes = S.nodes.slice();
    S.nodes = [];
    setTimeout(function () {
      nodes.forEach(function (n) { try { n.stop && n.stop(); } catch (e) {} });
      if (S.ctx) { try { S.ctx.close(); } catch (e) {} }
      S.ctx = null; S.master = null;
    }, 500);
  }

  function stopAll() {
    stopAudio();
    stopSynth();
    S.mode = 'idle';
    if (S.btn) S.btn.textContent = '▶';
    setUI(S.defaultTitle, S.defaultSub, '00:00');
    setProgress(0, false);
  }

  /** Web Audio 合成环境音：所有音源都不可用时的最终兜底，无需文件与网络 */
  function startSynth(reason) {
    var AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) {
      setUI('无法播放', '浏览器不支持音频 / 离线', 'ERR');
      S.mode = 'idle';
      if (S.btn) S.btn.textContent = '▶';
      return;
    }
    try {
      var ctx = new AC();
      var master = ctx.createGain();
      master.gain.value = 0;
      var filter = ctx.createBiquadFilter();
      filter.type = 'lowpass';
      filter.frequency.value = 900;
      master.connect(filter);
      filter.connect(ctx.destination);

      var freqs = [110, 164.81, 220, 261.63];
      freqs.forEach(function (f, i) {
        var osc = ctx.createOscillator();
        osc.type = i % 2 ? 'sine' : 'triangle';
        osc.frequency.value = f;
        var g = ctx.createGain();
        g.gain.value = 0.12 / freqs.length;
        var lfo = ctx.createOscillator();
        lfo.frequency.value = 0.05 + i * 0.02;
        var lg = ctx.createGain();
        lg.gain.value = 0.05;
        lfo.connect(lg);
        lg.connect(g.gain);
        osc.connect(g);
        g.connect(master);
        osc.start();
        lfo.start();
        S.nodes.push(osc, lfo);
      });
      master.gain.linearRampToValueAtTime(0.6, ctx.currentTime + 1.5);
      S.ctx = ctx;
      S.master = master;
      S.mode = 'synth';
      if (S.btn) S.btn.textContent = '⏸';
      setUI('Ambient Drone', '本地合成 · 离线可用' + (reason ? ' (' + reason + ')' : ''), 'SYNTH');
      setProgress(100, false);
    } catch (e) {
      setUI('播放失败', '无法初始化音频', 'ERR');
      S.mode = 'idle';
      if (S.btn) S.btn.textContent = '▶';
    }
  }

  /** 播放本地/在线音源。isLocal=true 时支持进度、时长与曲目切换 */
  function playSource(src, isLocal, onFail) {
    if (!src || !src.src) { onFail(); return; }
    setUI(src.title || '加载中…', isLocal ? (src.artist || '本地') + ' · 读取中' : '正在连接 ' + (src.artist || 'Stream') + '…', '···');
    var audio = new Audio();
    audio.preload = isLocal ? 'metadata' : 'none';
    S.audio = audio;
    var settled = false;

    var onPlaying = function () {
      if (settled) return;
      settled = true;
      S.mode = isLocal ? 'local' : 'stream';
      if (S.btn) S.btn.textContent = '⏸';
      setUI(src.title, (src.artist || (isLocal ? '本地' : 'Stream')) + (isLocal ? ' · 离线' : ' · 在线'), isLocal ? '00:00' : 'LIVE');
      setProgress(0, !isLocal);

      if (isLocal) {
        audio.addEventListener('timeupdate', function () {
          if (S.timeEl) S.timeEl.textContent = fmtTime(audio.currentTime) + ' / ' + (isFinite(audio.duration) ? fmtTime(audio.duration) : '??:??');
          if (S.progEl && isFinite(audio.duration) && audio.duration) S.progEl.style.width = (audio.currentTime / audio.duration * 100) + '%';
        });
        audio.addEventListener('ended', function () {
          // 统一列表顺序播放、循环
          S.trackIdx = (S.trackIdx + 1) % S.playlist.length;
          playTrack(S.trackIdx);
        });
      } else {
        audio.addEventListener('timeupdate', function () { if (S.timeEl) S.timeEl.textContent = 'LIVE'; });
      }
    };
    var onFail = function () {
      if (settled) return;
      settled = true;
      try { audio.pause(); } catch (e) {}
      if (S.audio === audio) S.audio = null;
      onFail();
    };

    audio.addEventListener('playing', onPlaying);
    audio.addEventListener('error', onFail);
    if (!isLocal) audio.addEventListener('stalled', function () { if (!settled) onFail(); });
    audio.src = src.src;
    var p = audio.play();
    if (p && typeof p.catch === 'function') p.catch(onFail);
    if (!isLocal) setTimeout(function () { if (!settled) onFail(); }, 8000);
  }

  /** 按统一列表索引播放；失败则顺延下一首，全部失败降级合成音 */
  function playTrack(i) {
    if (i >= S.playlist.length) { startSynth('音源均不可用'); return; }
    var t = S.playlist[i];
    S.trackIdx = i;
    playSource(t, !!t._local, function () { playTrack(i + 1); });
  }

  function toggle() {
    if (S.mode !== 'idle') { stopAll(); return; }
    if (S.playlist.length) playTrack(0);
    else startSynth();
  }

  function switchTrack(dir) {
    if (S.mode === 'synth' || !S.playlist.length) return;
    stopAudio();
    var i = (S.trackIdx + dir + S.playlist.length) % S.playlist.length;
    playTrack(i);
  }

  function init(opts) {
    opts = opts || {};
    var root = opts.root || document.querySelector('.music-player');
    if (!root) return false;
    var btn = opts.btn || root.querySelector('.music-btn');
    if (!btn) return false;
    if (S.initialized && S.btn === btn) return true;

    var m = cfgMusic();
    S.root = root;
    S.btn = btn;
    S.prevBtn = root.querySelector('.music-prev');
    S.nextBtn = root.querySelector('.music-next');
    S.titleEl = root.querySelector('.music-title');
    S.subEl = root.querySelector('.music-sub');
    S.timeEl = root.querySelector('.music-time');
    S.progEl = root.querySelector('.music-progress');
    S.defaultTitle = S.titleEl ? S.titleEl.textContent : 'Ambient';
    S.defaultSub = S.subEl ? S.subEl.textContent : 'offline';

    S.local = normList(opts.local || m.local || (m.src ? [{ title: m.title, artist: m.artist, src: m.src }] : []));
    S.streams = normList(opts.sources || m.sources || []);
    S.local.forEach(function (t) { t._local = true; });
    S.streams.forEach(function (t) { t._local = false; });
    S.playlist = S.local.concat(S.streams);
    S.initialized = true;

    btn.addEventListener('click', toggle);
    if (S.prevBtn) S.prevBtn.addEventListener('click', function () { switchTrack(-1); });
    if (S.nextBtn) S.nextBtn.addEventListener('click', function () { switchTrack(1); });

    setUI(S.defaultTitle, S.local.length ? (S.defaultSub + ' · ' + S.local.length + ' 首离线') : ('点击播放 · ' + S.playlist.length + ' 个音源'), '00:00');
    return true;
  }

  SB.music = { init: init, stop: stopAll };

  function autoInit() {
    if (!document.querySelector('.music-player .music-btn')) return;
    init();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', autoInit);
  else autoInit();
})();
