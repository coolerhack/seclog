window.SB = window.SB || {};

/**
 * 通用音乐播放器：多 Stream 音源容错 + Web Audio 合成音兜底。
 * 真实站点（app.js 动态渲染侧边栏）与静态快照（preview-real.html）共用。
 * DOM 约定：容器 .music-player 内含 .music-btn / .music-title / .music-sub / .music-time / .music-progress。
 */
(function () {
  'use strict';

  var S = {
    root: null, btn: null, titleEl: null, subEl: null, timeEl: null, progEl: null,
    audio: null, ctx: null, master: null, nodes: [],
    sources: [], idx: 0,
    mode: 'idle',           // idle | stream | synth
    initialized: false,
    defaultTitle: '', defaultSub: ''
  };

  function builtinSources() {
    var cfg = (window.SB && SB.config && SB.config.music) || {};
    var list = [];
    if (cfg.sources && cfg.sources.length) list = cfg.sources.slice();
    else if (cfg.src) list.push({ title: cfg.title || 'Drone Zone', artist: cfg.artist || 'SomaFM', src: cfg.src });
    // 内置备用流（公开电台），主源失败时自动切换
    var has = list.some(function (s) { return /ice2\.somafm\.com/.test(s.src || ''); });
    if (!has) list.push({ title: 'Drone Zone', artist: 'SomaFM · 备用线路', src: 'https://ice2.somafm.com/dronezone-128-mp3' });
    return list;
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

  /** Web Audio 合成环境音：完全离线可用，作为所有 Stream 失败时的最终兜底 */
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

      // A 小调氛围和弦 + 缓慢 LFO，听感柔和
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

  function tryStream(i) {
    if (i >= S.sources.length) { startSynth('网络不可用'); return; }
    var src = S.sources[i];
    if (!src || !src.src) { tryStream(i + 1); return; }

    setUI(src.title || '连接中…', '正在连接 ' + (src.artist || 'Stream') + '…', '···');
    var audio = new Audio();
    audio.preload = 'none';
    S.audio = audio;
    var settled = false;

    var onPlaying = function () {
      if (settled) return;
      settled = true;
      S.mode = 'stream';
      if (S.btn) S.btn.textContent = '⏸';
      setUI(src.title, (src.artist || 'Stream') + ' · 在线', 'LIVE');
      setProgress(100, true);
      audio.addEventListener('timeupdate', function () {
        if (S.timeEl) S.timeEl.textContent = 'LIVE';
      });
    };
    var onFail = function () {
      if (settled) return;
      settled = true;
      try { audio.pause(); } catch (e) {}
      if (S.audio === audio) S.audio = null;
      tryStream(i + 1);
    };

    audio.addEventListener('playing', onPlaying);
    audio.addEventListener('error', onFail);
    audio.addEventListener('stalled', function () { if (!settled) onFail(); });
    audio.src = src.src;
    var p = audio.play();
    if (p && typeof p.catch === 'function') p.catch(onFail);
    // 8 秒未开始播放视为失败，切换下一源
    setTimeout(function () { if (!settled) onFail(); }, 8000);
  }

  function toggle() {
    if (S.mode === 'stream' || S.mode === 'synth') { stopAll(); return; }
    S.idx = 0;
    tryStream(0);
  }

  function init(opts) {
    opts = opts || {};
    var root = opts.root || (document.querySelector('.music-player'));
    if (!root) return false;
    var btn = opts.btn || root.querySelector('.music-btn');
    if (!btn) return false;
    if (S.initialized && S.btn === btn) return true;

    S.root = root;
    S.btn = btn;
    S.titleEl = opts.titleEl || root.querySelector('.music-title');
    S.subEl = opts.subEl || root.querySelector('.music-sub');
    S.timeEl = opts.timeEl || root.querySelector('.music-time');
    S.progEl = opts.progEl || root.querySelector('.music-progress');
    S.defaultTitle = S.titleEl ? S.titleEl.textContent : 'Ambient';
    S.defaultSub = S.subEl ? S.subEl.textContent : 'offline';
    S.sources = (opts.sources && opts.sources.length) ? opts.sources : builtinSources();
    S.initialized = true;

    btn.addEventListener('click', toggle);
    setUI(S.defaultTitle, '点击播放 · ' + S.sources.length + ' 个音源', '00:00');
    return true;
  }

  SB.music = { init: init, stop: stopAll };

  // 静态快照页：DOM 就绪后自动接上播放器
  function autoInit() {
    if (!document.querySelector('.music-player .music-btn')) return;
    init();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', autoInit);
  else autoInit();
})();
