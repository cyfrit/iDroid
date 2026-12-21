#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Multi-window conflict-free WebUI for iDroid remote display (H.265 fMP4 over WS + hostlink input)."""
import argparse
import asyncio
import datetime
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import time
from aiohttp import web, WSMsgType

# ikernel hostlink input protocol (kernel/hostlink.h — all client->server messages are 20 bytes)
MAGIC_FRAME = 0x42464449      # 'IDFB' (server -> client)
MAGIC_CURSOR = 0x42434449     # 'IDCB' (server -> client)
MAGIC_TOUCH = 0x43544449      # 'IDTC': <3I2f (magic, finger, phase, x, y)
MAGIC_KEY = 0x594B4449        # 'IDKY': <5I   (magic, usage_page, usage, down, 0)
MAGIC_WHEEL = 0x52434449      # 'IDCR': <Iff2I (magic, dy, dx, 0, 0)
MAGIC_NOPIC = 0x504E4449      # 'IDNP': <5I   (magic, enable, 0, 0, 0)

# (HID usage page, HID usage) matching tools/panel.py
KEYS = {
    "power": (0x0C, 0x30),
    "volup": (0x0C, 0xE9),
    "voldown": (0x0C, 0xEA),
    "home": (0x0C, 0x40),
}

# gpu-host hevc_stream.hpp wire kinds
KIND_INIT = 1
KIND_FRAG = 2
KIND_KEYFRAG = 3
KIND_STATS = 4

HTML_PAGE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>iDroid</title>
<style>
  :root { --bg:#0b0e14; --panel:#141820; --border:#232936; --accent:#3b82f6; --ok:#22c55e; --warn:#f59e0b; --text:#e5e7eb; --muted:#8b95a5; }
  * { box-sizing:border-box; margin:0; padding:0; user-select:none; -webkit-user-select:none; }
  html, body { height:100%; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,sans-serif; overflow:hidden; }
  .layout { display:flex; flex-direction:column; height:100vh; align-items:center; justify-content:space-between; padding:10px 14px; gap:8px; }
  .topbar { width:100%; max-width:820px; display:flex; align-items:center; justify-content:space-between; gap:12px; background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:7px 12px; font-size:12px; flex-wrap:wrap; }
  .brand { display:flex; align-items:center; gap:8px; font-weight:600; font-size:13px; }
  .dot { width:8px; height:8px; border-radius:50%; background:var(--warn); display:inline-block; }
  .dot.live { background:var(--ok); }
  .stats { display:flex; gap:12px; color:var(--muted); font-variant-numeric:tabular-nums; flex-wrap:wrap; align-items:center; }
  .stats b { color:var(--text); font-weight:500; }
  .stage { flex:1; min-height:0; display:flex; align-items:center; justify-content:center; width:100%; position:relative; }
  .phone-frame { position:relative; height:100%; max-height:calc(100vh - 112px); aspect-ratio:1170 / 2532; background:#000; border-radius:32px; border:3px solid #262c3a; box-shadow:0 16px 48px rgba(0,0,0,0.6); overflow:hidden; touch-action:none; cursor:crosshair; }
  .phone-frame.readonly { cursor:default; border-color:#334155; }
  video, canvas.screen { width:100%; height:100%; display:block; object-fit:fill; background:#000; pointer-events:none; }
  canvas.screen { display:none; }
  .overlay { position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center; background:rgba(0,0,0,0.65); color:#fff; font-size:13px; gap:8px; text-align:center; padding:24px; pointer-events:none; transition:opacity .15s; }
  .overlay.hidden { opacity:0; }
  .controls { display:flex; gap:8px; flex-wrap:wrap; justify-content:center; background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:7px 10px; }
  button { background:#1d2432; color:var(--text); border:1px solid var(--border); border-radius:7px; padding:5px 11px; font-size:12px; cursor:pointer; }
  button:hover { background:#273144; border-color:var(--accent); }
  button:active { transform:scale(0.97); }
  button.active { background:#1e3a5f; border-color:var(--accent); color:#bfdbfe; }
  button.rec-on { background:#450a0a; border-color:#ef4444; color:#fecaca; }
  .toast { position:fixed; bottom:62px; left:50%; transform:translateX(-50%); background:#141820ee; border:1px solid #2b3446; color:var(--text); padding:7px 14px; border-radius:9px; font-size:12px; display:none; align-items:center; gap:10px; z-index:50; box-shadow:0 8px 24px rgba(0,0,0,0.5); }
  .toast.show { display:flex; }
  .toast a { color:#60a5fa; text-decoration:none; font-weight:500; }
  .toast a:hover { text-decoration:underline; }
</style>
</head>
<body>
<div class="layout">
  <div class="topbar">
    <div class="brand">
      <span class="dot" id="dot"></span>
      <span>iDroid</span>
    </div>
    <div class="stats">
      <span id="stRes">--</span>
      <span><b id="stFps">--</b> fps</span>
      <span><b id="stMbps">--</b> Mbps</span>
      <span><b id="stBuf">--</b></span>
    </div>
  </div>

  <div class="stage">
    <div class="phone-frame" id="frame">
      <video id="vid" autoplay muted playsinline></video>
      <canvas id="cvs" class="screen"></canvas>
      <div class="overlay" id="overlay">
        <div id="ovTitle">连接中...</div>
        <div id="ovSub" style="font-size:12px;color:#9ca3af;"></div>
      </div>
    </div>
  </div>

  <div class="controls">
    <button onclick="swipeHome()">上滑</button>
    <button onclick="sendKey('home')">Home</button>
    <button onclick="sendKey('power')">电源</button>
    <button onclick="sendKey('volup')">音量 +</button>
    <button onclick="sendKey('voldown')">音量 -</button>
    <button id="btnRec" onclick="toggleRecord()">录屏</button>
    <button id="btnRo" onclick="toggleReadOnly()">只读模式: 关</button>
    <button onclick="reconnect()">重连</button>
    <button onclick="toggleFull()">全屏</button>
  </div>
</div>
<div class="toast" id="toast"><span id="toastText"></span><a id="toastLink" download>下载</a></div>

<script>
const vid = document.getElementById('vid');
const cvs = document.getElementById('cvs');
const ctx = cvs.getContext('2d', {alpha: false, desynchronized: true});
const frame = document.getElementById('frame');
const overlay = document.getElementById('overlay');
const ovTitle = document.getElementById('ovTitle');
const ovSub = document.getElementById('ovSub');
const dot = document.getElementById('dot');
const btnRo = document.getElementById('btnRo');
const btnRec = document.getElementById('btnRec');
const toast = document.getElementById('toast');
const toastText = document.getElementById('toastText');
const toastLink = document.getElementById('toastLink');

let ws = null;
let useWebCodecs = false;
let initInFlight = false;
let earlyFrames = [];
let wcDec = null;
let wcNeedKey = true;
let wcPendingFrame = null;
let wcDrawRaf = 0;
let wcFrameCount = 0;
let wcLastLatencyMs = 0;
let recActive = false;
let recBusy = false;
let recStartMs = 0;
let recTimer = 0;
let toastTimer = 0;
let reconnectTimer = 0;
let wsGen = 0;
let ms = null;
let sb = null;
let queue = []; // items: {kind, data}
let gotInitMsg = false;
let gotFirstFrame = false;
let lastInitSig = '';
let msUrl = null;
let activePointer = null;
let readOnly = new URLSearchParams(location.search).get('ro') === '1';

function applyReadOnlyUI() {
  btnRo.textContent = readOnly ? '只读模式: 开' : '只读模式: 关';
  btnRo.classList.toggle('active', readOnly);
  frame.classList.toggle('readonly', readOnly);
}
applyReadOnlyUI();

function toggleReadOnly() {
  if (!readOnly && activePointer !== null) endTouch(3, null);
  readOnly = !readOnly;
  applyReadOnlyUI();
}

function fmtDur(sec) {
  const s = Math.max(0, Math.floor(sec));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
}

function updateRecUI() {
  if (recBusy) {
    btnRec.disabled = true;
    btnRec.textContent = recActive ? '保存中...' : '启动中...';
    return;
  }
  btnRec.disabled = false;
  btnRec.classList.toggle('rec-on', recActive);
  if (recActive) {
    const elapsed = (Date.now() - recStartMs) / 1000;
    btnRec.textContent = `● 停止 ${fmtDur(elapsed)}`;
  } else {
    btnRec.textContent = '录屏';
  }
}

function syncRecState(rec) {
  if (!rec) return;
  const was = recActive;
  recActive = !!rec.active;
  if (recActive) {
    const estStart = Date.now() - (rec.elapsed || 0) * 1000;
    if (!was || Math.abs(estStart - recStartMs) > 1500) recStartMs = estStart;
    if (!recTimer) recTimer = setInterval(updateRecUI, 500);
  } else if (recTimer) {
    clearInterval(recTimer);
    recTimer = 0;
  }
  updateRecUI();
}

function showRecToast(text, url, filename) {
  toastText.textContent = text;
  if (url) {
    toastLink.href = url;
    toastLink.download = filename || '';
    toastLink.style.display = 'inline';
  } else {
    toastLink.style.display = 'none';
  }
  toast.classList.add('show');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 10000);
}

async function toggleRecord() {
  if (recBusy) return;
  recBusy = true;
  updateRecUI();
  try {
    if (!recActive) {
      const resp = await fetch('/api/record/start', {method: 'POST'});
      const data = await resp.json();
      if (!resp.ok || !data.ok) throw new Error(data.error || '启动录屏失败');
      recActive = true;
      recStartMs = Date.now();
      if (!recTimer) recTimer = setInterval(updateRecUI, 500);
    } else {
      const resp = await fetch('/api/record/stop', {method: 'POST'});
      const data = await resp.json();
      recActive = false;
      if (recTimer) { clearInterval(recTimer); recTimer = 0; }
      if (!resp.ok || !data.ok) throw new Error(data.error || '保存录屏失败');
      const mb = (data.size / (1024 * 1024)).toFixed(2);
      showRecToast(`已保存 ${data.file} (${mb} MB, ${fmtDur(data.duration || 0)})`, data.url, data.file);
      const a = document.createElement('a');
      a.href = data.url;
      a.download = data.file;
      document.body.appendChild(a);
      a.click();
      a.remove();
    }
  } catch (e) {
    showRecToast(`录屏出错: ${e.message || e}`, null, null);
  } finally {
    recBusy = false;
    updateRecUI();
  }
}

function bytesSig(u8) {
  let h = u8.length >>> 0;
  for (let i = 0; i < u8.length; i++) h = ((h * 31) ^ u8[i]) >>> 0;
  return `${u8.length}:${h.toString(16)}`;
}

function parseHvccCodec(u8) {
  for (let i = 0; i + 27 < u8.length; i++) {
    if (u8[i] === 0x68 && u8[i+1] === 0x76 && u8[i+2] === 0x63 && u8[i+3] === 0x43) {
      const p = i + 4;
      const b1 = u8[p + 1];
      const profileSpace = (b1 >> 6) & 0x3;
      const tierFlag = (b1 >> 5) & 0x1;
      const profileIdc = b1 & 0x1f;
      const compat = ((u8[p+2] << 24) | (u8[p+3] << 16) | (u8[p+4] << 8) | u8[p+5]) >>> 0;
      let revCompat = 0;
      for (let bit = 0; bit < 32; bit++) {
        if (compat & (1 << (31 - bit))) revCompat |= (1 << bit);
      }
      const levelIdc = u8[p + 12];
      const ps = ['', 'A', 'B', 'C'][profileSpace];
      const tier = tierFlag ? 'H' : 'L';
      const c = `hvc1.${ps}${profileIdc}.${(revCompat >>> 0).toString(16)}.${tier}${levelIdc}.B0`;
      return `video/mp4; codecs="${c}"`;
    }
  }
  return 'video/mp4; codecs="hvc1.1.6.L150.B0"';
}

function extractHvccBox(u8) {
  // Locate the hvcC box inside fMP4 init segment and return {codec, description}
  for (let i = 4; i + 27 < u8.length; i++) {
    if (u8[i] === 0x68 && u8[i+1] === 0x76 && u8[i+2] === 0x63 && u8[i+3] === 0x43) {
      const sz = ((u8[i-4] << 24) | (u8[i-3] << 16) | (u8[i-2] << 8) | u8[i-1]) >>> 0;
      if (sz < 27 || i - 4 + sz > u8.length) continue;
      const desc = u8.slice(i + 4, i - 4 + sz);
      const mime = parseHvccCodec(u8);
      const m = mime.match(/codecs="([^"]+)"/);
      return {codec: m ? m[1] : 'hvc1.1.6.L150.B0', description: desc};
    }
  }
  return null;
}

function extractMdatPayload(u8) {
  let p = 0;
  while (p + 8 <= u8.length) {
    const sz = ((u8[p] << 24) | (u8[p+1] << 16) | (u8[p+2] << 8) | u8[p+3]) >>> 0;
    if (sz < 8 || p + sz > u8.length) break;
    if (u8[p+4] === 0x6d && u8[p+5] === 0x64 && u8[p+6] === 0x61 && u8[p+7] === 0x74) {
      return u8.subarray(p + 8, p + sz);
    }
    p += sz;
  }
  return null;
}

function drawWcFrame() {
  wcDrawRaf = 0;
  const vf = wcPendingFrame;
  if (!vf) return;
  wcPendingFrame = null;
  try {
    if (cvs.width !== vf.displayWidth || cvs.height !== vf.displayHeight) {
      cvs.width = vf.displayWidth;
      cvs.height = vf.displayHeight;
    }
    ctx.drawImage(vf, 0, 0, cvs.width, cvs.height);
    if (!gotFirstFrame) {
      gotFirstFrame = true;
      overlay.classList.add('hidden');
    }
    document.getElementById('stBuf').textContent = `${Math.max(0, wcLastLatencyMs).toFixed(0)}ms WC`;
  } finally {
    vf.close();
  }
}

function closeWebCodecs() {
  if (wcDrawRaf) { cancelAnimationFrame(wcDrawRaf); wcDrawRaf = 0; }
  if (wcPendingFrame) { try { wcPendingFrame.close(); } catch (_) {} wcPendingFrame = null; }
  if (wcDec) { try { wcDec.close(); } catch (_) {} wcDec = null; }
  useWebCodecs = false;
  wcNeedKey = true;
  cvs.style.display = 'none';
  vid.style.display = 'block';
}

async function tryInitWebCodecs(initBytes) {
  if (typeof VideoDecoder === 'undefined' || typeof EncodedVideoChunk === 'undefined') return false;
  const info = extractHvccBox(initBytes);
  if (!info) return false;
  const cfg = {
    codec: info.codec,
    description: info.description,
    optimizeForLatency: true,
    hardwareAcceleration: 'prefer-hardware',
  };
  try {
    const sup = await VideoDecoder.isConfigSupported(cfg);
    if (!sup || !sup.supported) return false;
  } catch (_) {
    return false;
  }
  closeWebCodecs();
  resetPlayer(false);
  gotInitMsg = true;
  lastInitSig = bytesSig(initBytes);
  useWebCodecs = true;
  wcNeedKey = true;
  vid.style.display = 'none';
  cvs.style.display = 'block';
  wcDec = new VideoDecoder({
    output: (vf) => {
      wcLastLatencyMs = performance.now() - (vf.timestamp / 1000);
      if (wcPendingFrame) { try { wcPendingFrame.close(); } catch (_) {} }
      wcPendingFrame = vf;
      if (!wcDrawRaf) wcDrawRaf = requestAnimationFrame(drawWcFrame);
    },
    error: (e) => {
      console.warn('WebCodecs error, falling back to MSE:', e);
      closeWebCodecs();
      initMSE(initBytes);
    },
  });
  wcDec.configure(cfg);
  return true;
}

function feedWebCodecs(kind, fragBytes) {
  if (!wcDec || wcDec.state !== 'configured') return;
  const isKey = (kind === 3);
  if (wcNeedKey) {
    if (!isKey) return;
    wcNeedKey = false;
  }
  // If decoder queue backed up (e.g. hidden tab), drop delta frames until next keyframe
  if (wcDec.decodeQueueSize > 3 && !isKey) {
    wcNeedKey = true;
    return;
  }
  const mdat = extractMdatPayload(fragBytes);
  if (!mdat || mdat.length === 0) return;
  try {
    const tsUs = Math.round(performance.now() * 1000);
    wcDec.decode(new EncodedVideoChunk({
      type: isKey ? 'key' : 'delta',
      timestamp: tsUs,
      data: mdat,
    }));
  } catch (e) {
    console.warn('WebCodecs decode err:', e);
    wcNeedKey = true;
  }
}

function compactQueue() {
  if (queue.length <= 10) return;
  let lastKey = -1;
  for (let i = queue.length - 1; i >= 0; i--) {
    if (queue[i].kind === 3) { lastKey = i; break; }
  }
  if (lastKey > 0) {
    queue = queue.slice(lastKey);
  } else if (queue.length > 90) {
    // Hard cap for background tabs without a recent IDR: keep waiting for next keyframe
    queue = [];
  }
}

function flushQueue() {
  if (!sb || sb.updating || queue.length === 0) return;
  try {
    compactQueue();
    if (queue.length === 0) return;
    const item = queue.shift();
    sb.appendBuffer(item.data);
  } catch (e) {
    console.warn('appendBuffer error:', e);
    if (e && e.name === 'QuotaExceededError' && sb && !sb.updating && vid.buffered && vid.buffered.length > 0) {
      try {
        const s = vid.buffered.start(0);
        const end = vid.buffered.end(vid.buffered.length - 1);
        if (end > s + 0.5) {
          sb.remove(s, Math.max(s + 0.1, end - 0.5));
          return;
        }
      } catch (_) {}
    }
    resetPlayer(true);
    connect();
  }
}

function snapToLive() {
  if (!vid.buffered || vid.buffered.length === 0) return;
  const lastIdx = vid.buffered.length - 1;
  const rStart = vid.buffered.start(lastIdx);
  const rEnd = vid.buffered.end(lastIdx);
  try {
    vid.playbackRate = 1.0;
    vid.currentTime = Math.max(rStart, rEnd - 0.014);
  } catch (_) {}
  if (vid.paused && rEnd > rStart) {
    vid.play().catch(() => {});
  }
}

function trimAndChase() {
  if (!vid.buffered || vid.buffered.length === 0) return;
  const lastIdx = vid.buffered.length - 1;
  const rStart = vid.buffered.start(lastIdx);
  const rEnd = vid.buffered.end(lastIdx);
  const lag = rEnd - vid.currentTime;
  document.getElementById('stBuf').textContent = `${Math.max(0, lag * 1000).toFixed(0)}ms`;

  // In hidden background tabs, only trim buffer to avoid QuotaExceededError; skip chase jitter
  if (!document.hidden) {
    if (vid.currentTime < rStart || lag > 0.085) {
      snapToLive();
    } else if (lag > 0.040) {
      vid.playbackRate = 1.18;
    } else if (lag > 0.026) {
      vid.playbackRate = 1.07;
    } else if (lag < 0.010) {
      vid.playbackRate = 0.97;
    } else if (vid.playbackRate !== 1.0) {
      vid.playbackRate = 1.0;
    }
    if (vid.paused && rEnd > rStart) {
      vid.play().catch(() => {});
    }
  }
  const firstStart = vid.buffered.start(0);
  if (sb && !sb.updating && rEnd - firstStart > 6.0) {
    try { sb.remove(firstStart, Math.max(firstStart, rEnd - 1.5)); } catch (_) {}
  }
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (activePointer !== null) endTouch(3, null);
    compactQueue();
  } else {
    compactQueue();
    snapToLive();
    flushQueue();
  }
});

function initMSE(initBytes) {
  const sig = bytesSig(initBytes);
  // Ignore identical init segment if MSE is already healthy (prevents resets when other windows join)
  if (gotInitMsg && ms && ms.readyState === 'open' && sb && sig === lastInitSig) {
    return;
  }
  const mime = parseHvccCodec(initBytes);
  if (!window.MediaSource || !MediaSource.isTypeSupported(mime)) {
    ovTitle.textContent = '浏览器不支持 H.265 MSE 解码';
    ovSub.textContent = mime;
    overlay.classList.remove('hidden');
    return;
  }
  resetPlayer(false);
  gotInitMsg = true;
  lastInitSig = sig;
  ms = new MediaSource();
  msUrl = URL.createObjectURL(ms);
  vid.src = msUrl;
  const curMs = ms;
  curMs.addEventListener('sourceopen', () => {
    if (curMs !== ms) return;
    try {
      sb = curMs.addSourceBuffer(mime);
      // Real wall-clock 90kHz VFR timestamps from gpu-host -> use 'segments' mode so 60Hz/120Hz play at 1.0x real time
      try { sb.mode = 'segments'; } catch (_) {}
      sb.addEventListener('updateend', () => {
        trimAndChase();
        flushQueue();
      });
      queue.unshift({kind: 1, data: initBytes});
      flushQueue();
    } catch (e) {
      ovTitle.textContent = '播放器初始化失败';
      ovSub.textContent = String(e);
      overlay.classList.remove('hidden');
    }
  });
}

function resetPlayer(showOv = true) {
  closeWebCodecs();
  queue = [];
  gotInitMsg = false;
  lastInitSig = '';
  sb = null;
  if (ms) {
    try { if (ms.readyState === 'open') ms.endOfStream(); } catch (_) {}
    ms = null;
  }
  if (msUrl) {
    try { URL.revokeObjectURL(msUrl); } catch (_) {}
    msUrl = null;
  }
  if (showOv) {
    initInFlight = false;
    earlyFrames = [];
    gotFirstFrame = false;
    overlay.classList.remove('hidden');
  }
}

function connect() {
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = 0; }
  const myGen = ++wsGen;
  if (ws) {
    try { ws.onclose = null; ws.close(); } catch (_) {}
    ws = null;
  }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const sock = new WebSocket(`${proto}//${location.host}/ws`);
  sock.binaryType = 'arraybuffer';
  ws = sock;
  sock.onopen = () => {
    if (myGen !== wsGen) return;
    dot.classList.add('live');
    ovTitle.textContent = '等待画面...';
    ovSub.textContent = '';
  };
  sock.onclose = () => {
    if (myGen !== wsGen) return;
    dot.classList.remove('live');
    resetPlayer(true);
    ovTitle.textContent = '已断开，重连中...';
    reconnectTimer = setTimeout(connect, 1000);
  };
  sock.onmessage = (ev) => {
    if (myGen !== wsGen) return;
    if (typeof ev.data === 'string') {
      try {
        const st = JSON.parse(ev.data);
        if (st.w && st.h) {
          document.getElementById('stRes').textContent = `${st.w}×${st.h}`;
          frame.style.aspectRatio = `${st.w} / ${st.h}`;
        }
        if (st.fps !== undefined) document.getElementById('stFps').textContent = `${st.fps.toFixed(1)}`;
        if (st.mbps !== undefined) document.getElementById('stMbps').textContent = `${st.mbps.toFixed(2)}`;
        if (st.rec !== undefined) syncRecState(st.rec);
      } catch (_) {}
      return;
    }
    const buf = new Uint8Array(ev.data);
    if (buf.length < 2) return;
    const kind = buf[0];
    const payload = buf.subarray(1);
    if (kind === 1) {
      const sig = bytesSig(payload);
      if (gotInitMsg && sig === lastInitSig && (useWebCodecs || (ms && ms.readyState === 'open' && sb))) {
        return;
      }
      const initCopy = new Uint8Array(payload);
      initInFlight = true;
      earlyFrames = [];
      tryInitWebCodecs(initCopy).then((ok) => {
        if (myGen !== wsGen) return;
        initInFlight = false;
        if (!ok) initMSE(initCopy);
        const buffered = earlyFrames;
        earlyFrames = [];
        for (const f of buffered) {
          if (useWebCodecs) {
            feedWebCodecs(f.kind, f.data);
          } else {
            if (!gotFirstFrame && f.kind === 3) { gotFirstFrame = true; overlay.classList.add('hidden'); }
            queue.push(f);
          }
        }
        if (!useWebCodecs) { compactQueue(); flushQueue(); }
      });
    } else if (kind === 2 || kind === 3) {
      if (initInFlight) {
        earlyFrames.push({kind, data: new Uint8Array(payload)});
        if (earlyFrames.length > 60) earlyFrames = earlyFrames.slice(-30);
        return;
      }
      if (!gotInitMsg) return;
      if (useWebCodecs) {
        feedWebCodecs(kind, payload);
        return;
      }
      if (!gotFirstFrame && kind === 3) {
        gotFirstFrame = true;
        overlay.classList.add('hidden');
      }
      queue.push({kind, data: payload});
      compactQueue();
      flushQueue();
    }
  };
}

function reconnect() { resetPlayer(true); connect(); }
function toggleFull() {
  if (!document.fullscreenElement) frame.requestFullscreen().catch(() => {});
  else document.exitFullscreen().catch(() => {});
}

function normCoords(e) {
  const r = frame.getBoundingClientRect();
  const x = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width));
  const y = Math.max(0, Math.min(1, (e.clientY - r.top) / r.height));
  return [x, y];
}

function sendInput(obj) {
  if (readOnly) return;
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
}

let pendingMove = null;
let moveRaf = 0;
let lastXY = [0.5, 0.5];

function cancelPendingMove() {
  if (moveRaf) {
    cancelAnimationFrame(moveRaf);
    moveRaf = 0;
  }
  pendingMove = null;
}

function flushMove() {
  moveRaf = 0;
  if (pendingMove && activePointer !== null) {
    const m = pendingMove;
    pendingMove = null;
    sendInput(m);
  } else {
    pendingMove = null;
  }
}

function endTouch(phase, e) {
  if (activePointer === null) return;
  const pid = activePointer;
  activePointer = null;
  cancelPendingMove();
  const [x, y] = e ? normCoords(e) : lastXY;
  lastXY = [x, y];
  sendInput({t: 'touch', phase, x, y});
  try { if (frame.hasPointerCapture(pid)) frame.releasePointerCapture(pid); } catch (_) {}
}

frame.addEventListener('pointerdown', (e) => {
  if (readOnly) return;
  if (e.pointerType === 'mouse' && e.button !== 0) return;
  e.preventDefault();
  if (activePointer !== null) endTouch(3, null);
  activePointer = e.pointerId;
  try { frame.setPointerCapture(e.pointerId); } catch (_) {}
  const [x, y] = normCoords(e);
  lastXY = [x, y];
  sendInput({t: 'touch', phase: 0, x, y});
});

window.addEventListener('pointermove', (e) => {
  if (activePointer !== e.pointerId) return;
  if (e.pointerType === 'mouse' && (e.buttons & 1) === 0) {
    endTouch(2, e);
    return;
  }
  const [x, y] = normCoords(e);
  lastXY = [x, y];
  pendingMove = {t: 'touch', phase: 1, x, y};
  if (!moveRaf) moveRaf = requestAnimationFrame(flushMove);
});

window.addEventListener('pointerup', (e) => {
  if (activePointer !== e.pointerId) return;
  endTouch(2, e);
});

window.addEventListener('pointercancel', (e) => {
  if (activePointer !== e.pointerId) return;
  endTouch(3, e);
});

frame.addEventListener('lostpointercapture', (e) => {
  if (activePointer !== e.pointerId) return;
  endTouch(2, e);
});

window.addEventListener('blur', () => {
  if (activePointer !== null) endTouch(3, null);
});

frame.addEventListener('wheel', (e) => {
  if (readOnly) return;
  e.preventDefault();
  sendInput({t: 'wheel', dx: -e.deltaX * 0.05, dy: -e.deltaY * 0.05});
}, {passive: false});

function sendKey(name) { sendInput({t: 'key', key: name}); }
async function swipeHome() {
  if (readOnly) return;
  const steps = 12;
  for (let i = 0; i <= steps; i++) {
    const phase = i === 0 ? 0 : (i === steps ? 2 : 1);
    const y = 0.98 - (0.55 * i / steps);
    sendInput({t: 'touch', phase, x: 0.5, y});
    await new Promise(r => setTimeout(r, 12));
  }
}

setInterval(trimAndChase, 120);
connect();
</script>
</body>
</html>
"""


class PanelInputClient:
    """Persistent TCP client to ikernel --panel-port with per-window touch ownership arbitration."""

    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.writer: asyncio.StreamWriter | None = None
        self.lock = asyncio.Lock()
        self.touch_owner: object | None = None
        self.touch_last_xy: tuple[float, float] = (0.5, 0.5)

    async def run(self):
        while True:
            try:
                reader, writer = await asyncio.open_connection(self.host, self.port)
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                # 20-byte 'IDNP'=1 packet: opt out of CPU scanout
                writer.write(struct.pack("<5I", MAGIC_NOPIC, 1, 0, 0, 0))
                await writer.drain()
                async with self.lock:
                    self.writer = writer
                    self.touch_owner = None
                print(f"[web_panel] connected to ikernel input {self.host}:{self.port} (IDNP=1)", flush=True)
                while True:
                    hdr = await reader.readexactly(16)
                    magic, a, b, _ = struct.unpack("<4I", hdr)
                    if magic == MAGIC_FRAME or magic == MAGIC_CURSOR:
                        rem = a * b * 4
                        while rem > 0:
                            chunk = await reader.read(min(65536, rem))
                            if not chunk:
                                raise EOFError()
                            rem -= len(chunk)
            except Exception as e:
                print(f"[web_panel] ikernel input reconnecting: {e}", flush=True)
                async with self.lock:
                    if self.writer:
                        try:
                            self.writer.close()
                        except Exception:
                            pass
                        self.writer = None
                    self.touch_owner = None
                await asyncio.sleep(0.5)

    async def _write_locked(self, data: bytes):
        if not self.writer:
            return
        try:
            self.writer.write(data)
            await self.writer.drain()
        except Exception:
            try:
                self.writer.close()
            except Exception:
                pass
            self.writer = None
            self.touch_owner = None

    async def send_touch(self, owner: object, phase: int, x: float, y: float, finger: int = 0):
        phase = int(phase)
        x = float(x)
        y = float(y)
        async with self.lock:
            if phase == 0:
                # If another window still holds an active touch, cleanly cancel it first
                if self.touch_owner is not None and self.touch_owner is not owner:
                    ox, oy = self.touch_last_xy
                    await self._write_locked(struct.pack("<3I2f", MAGIC_TOUCH, int(finger), 3, ox, oy))
                self.touch_owner = owner
                self.touch_last_xy = (x, y)
                await self._write_locked(struct.pack("<3I2f", MAGIC_TOUCH, int(finger), 0, x, y))
            else:
                # Ignore move/up/cancel from non-owner windows so background blur/clicks never hijack active drags
                if self.touch_owner is not owner:
                    return
                self.touch_last_xy = (x, y)
                await self._write_locked(struct.pack("<3I2f", MAGIC_TOUCH, int(finger), phase, x, y))
                if phase in (2, 3):
                    self.touch_owner = None

    async def release_owner(self, owner: object):
        async with self.lock:
            if self.touch_owner is owner:
                ox, oy = self.touch_last_xy
                self.touch_owner = None
                await self._write_locked(struct.pack("<3I2f", MAGIC_TOUCH, 0, 3, ox, oy))

    async def send_wheel(self, dx: float, dy: float):
        async with self.lock:
            await self._write_locked(struct.pack("<Iff2I", MAGIC_WHEEL, float(dy), float(dx), 0, 0))

    async def send_key(self, name: str):
        pair = KEYS.get(name)
        if pair is None:
            return
        page, usage = pair
        async with self.lock:
            await self._write_locked(struct.pack("<5I", MAGIC_KEY, page, usage, 1, 0))
        await asyncio.sleep(0.06)
        async with self.lock:
            await self._write_locked(struct.pack("<5I", MAGIC_KEY, page, usage, 0, 0))


class ClientSession:
    """Isolated per-window WebSocket sender with bounded queue and keyframe-safe drop."""

    def __init__(self, ws: web.WebSocketResponse, max_queue: int = 200):
        self.ws = ws
        self.queue: asyncio.Queue[tuple[str, bytes | str]] = asyncio.Queue(maxsize=max_queue)
        self.got_init = False
        self.got_key = False
        self.need_key_resync = False
        self.closed = False
        self.sender_task: asyncio.Task | None = None

    def enqueue_text(self, text: str):
        if self.closed:
            return
        try:
            self.queue.put_nowait(("text", text))
        except asyncio.QueueFull:
            # Stats text is non-critical; skip if client is backed up
            pass

    def enqueue_frame(self, kind: int, frame: bytes):
        if self.closed:
            return
        is_key = (kind == KIND_KEYFRAG)
        if kind == KIND_INIT:
            # Flush stale queued video frames on real init change
            self._drain_video()
            self.got_init = True
            self.got_key = False
            self.need_key_resync = False
            self._force_put(("bytes", frame))
            return

        if not self.got_init:
            return
        if (not self.got_key or self.need_key_resync) and not is_key:
            return

        if is_key:
            self.got_key = True
            self.need_key_resync = False
            # If queue already has old backlog, drop older frames up to this fresh keyframe
            if self.queue.qsize() > 8:
                self._drain_video()

        try:
            self.queue.put_nowait(("bytes", frame))
        except asyncio.QueueFull:
            # Slow/background window backed up: drop video frames and resync on next keyframe
            self._drain_video()
            if is_key:
                self._force_put(("bytes", frame))
            else:
                self.need_key_resync = True

    def _drain_video(self):
        kept: list[tuple[str, bytes | str]] = []
        while not self.queue.empty():
            try:
                item = self.queue.get_nowait()
                if item[0] == "text":
                    kept.append(item)
            except asyncio.QueueEmpty:
                break
        for item in kept[-2:]:
            try:
                self.queue.put_nowait(item)
            except asyncio.QueueFull:
                break

    def _force_put(self, item: tuple[str, bytes | str]):
        while self.queue.full():
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break
        try:
            self.queue.put_nowait(item)
        except asyncio.QueueFull:
            pass

    async def sender_loop(self, on_dead):
        try:
            while not self.closed:
                kind, data = await self.queue.get()
                if kind == "text":
                    await asyncio.wait_for(self.ws.send_str(data), timeout=5.0)
                else:
                    await asyncio.wait_for(self.ws.send_bytes(data), timeout=5.0)
        except asyncio.CancelledError:
            pass
        except Exception:
            pass
        finally:
            self.closed = True
            on_dead(self)


def _patch_fmp4_timing(payload: bytes, seq_num: int, pts_ticks: int, dur_ticks: int) -> bytes:
    """Patch mfhd/tfhd/tfdt inside a single-frame fMP4 moof+mdat fragment to real wall-clock 90kHz VFR."""
    if len(payload) < 16 or payload[4:8] != b"moof":
        return payload
    moof_size = struct.unpack_from(">I", payload, 0)[0]
    if moof_size < 16 or moof_size > len(payload):
        return payload
    buf = bytearray(payload)

    def patch_container(start: int, end: int):
        p = start
        while p + 8 <= end:
            sz, typ = struct.unpack_from(">I4s", buf, p)
            if sz < 8 or p + sz > end:
                break
            if typ == b"traf":
                patch_container(p + 8, p + sz)
            elif typ == b"mfhd" and sz >= 16:
                struct.pack_into(">I", buf, p + 12, seq_num & 0xFFFFFFFF)
            elif typ == b"tfdt":
                ver = buf[p + 8]
                if ver == 1 and sz >= 20:
                    struct.pack_into(">Q", buf, p + 12, max(0, pts_ticks))
                elif ver == 0 and sz >= 16:
                    struct.pack_into(">I", buf, p + 12, max(0, pts_ticks) & 0xFFFFFFFF)
            elif typ == b"tfhd" and sz >= 16:
                flags = (buf[p + 9] << 16) | (buf[p + 10] << 8) | buf[p + 11]
                off = p + 16
                if flags & 0x000001:
                    off += 8  # base-data-offset
                if flags & 0x000002:
                    off += 4  # sample-description-index
                if (flags & 0x000008) and off + 4 <= p + sz:
                    struct.pack_into(">I", buf, off, max(1, min(0xFFFFFFFF, dur_ticks)))
            p += sz

    patch_container(8, moof_size)
    return bytes(buf)


class ScreenRecorder:
    """Lossless server-side H.265 fMP4 recorder with real-time VFR timestamps and async ffmpeg remux."""

    TIMESCALE = 90000

    def __init__(self, out_dir: str):
        self.out_dir = Path(out_dir).expanduser()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.active = False
        self.waiting_key = False
        self.fp = None
        self.tmp_path: Path | None = None
        self.final_name: str = ""
        self.started_at = 0.0
        self.first_frame_at = 0.0
        self.last_pts_ticks = 0
        self.pending_payload: bytes | None = None
        self.pending_pts_ticks = 0
        self.pending_at = 0.0
        self.frames = 0
        self.bytes_written = 0
        self.last_file: str = ""
        self.lock = asyncio.Lock()

    def status_dict(self) -> dict:
        elapsed = (time.monotonic() - self.started_at) if self.active else 0.0
        return {
            "active": self.active,
            "elapsed": round(elapsed, 2),
            "frames": self.frames + (1 if self.pending_payload is not None else 0),
            "bytes": self.bytes_written,
            "last_file": self.last_file,
            "last_url": f"/recordings/{self.last_file}" if self.last_file else "",
        }

    def start(self, init_seg: bytes | None) -> tuple[bool, str]:
        if self.active:
            return True, self.final_name
        if not init_seg:
            return False, "视频流尚未就绪"
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        self.final_name = f"idroid-{ts}.mp4"
        self.tmp_path = self.out_dir / f".{self.final_name}.fmp4.tmp"
        self.fp = open(self.tmp_path, "wb", buffering=256 * 1024)
        self.fp.write(init_seg)
        self.bytes_written = len(init_seg)
        self.frames = 0
        self.waiting_key = True
        self.started_at = time.monotonic()
        self.first_frame_at = 0.0
        self.last_pts_ticks = 0
        self.pending_payload = None
        self.pending_pts_ticks = 0
        self.pending_at = 0.0
        self.active = True
        return True, self.final_name

    def _flush_pending(self, next_pts_ticks: int):
        if not self.fp or self.pending_payload is None:
            return
        dur = max(375, next_pts_ticks - self.pending_pts_ticks)
        self.frames += 1
        patched = _patch_fmp4_timing(self.pending_payload, self.frames, self.pending_pts_ticks, dur)
        self.fp.write(patched)
        self.bytes_written += len(patched)
        self.last_pts_ticks = self.pending_pts_ticks + dur
        self.pending_payload = None

    def on_init(self, payload: bytes):
        if not self.active or not self.fp:
            return
        try:
            if self.pending_payload is not None:
                self._flush_pending(self.pending_pts_ticks + 1500)
            self.fp.write(payload)
            self.bytes_written += len(payload)
            self.waiting_key = True
        except Exception:
            pass

    def on_frame(self, kind: int, payload: bytes):
        if not self.active or not self.fp:
            return
        is_key = (kind == KIND_KEYFRAG)
        if self.waiting_key:
            if not is_key:
                return
            self.waiting_key = False
            self.first_frame_at = time.monotonic()
        now = time.monotonic()
        try:
            pts_ticks = int(max(0.0, now - self.first_frame_at) * self.TIMESCALE)
            if self.pending_payload is not None:
                if pts_ticks <= self.pending_pts_ticks:
                    pts_ticks = self.pending_pts_ticks + 375
                self._flush_pending(pts_ticks)
                if pts_ticks < self.last_pts_ticks:
                    pts_ticks = self.last_pts_ticks
            self.pending_payload = payload
            self.pending_pts_ticks = pts_ticks
            self.pending_at = now
        except Exception:
            pass

    async def stop(self, fallback_gop: list[bytes]) -> dict:
        if not self.active:
            return {"ok": False, "error": "当前未在录屏"}
        self.active = False
        now = time.monotonic()
        duration = max(0.0, now - self.started_at)
        fp = self.fp
        self.fp = None
        tmp_path = self.tmp_path
        final_name = self.final_name

        if fp:
            try:
                if self.pending_payload is not None:
                    end_ticks = int(max(0.0, now - self.first_frame_at) * self.TIMESCALE)
                    dur = max(1500, end_ticks - self.pending_pts_ticks)
                    self.frames += 1
                    patched = _patch_fmp4_timing(self.pending_payload, self.frames, self.pending_pts_ticks, dur)
                    fp.write(patched)
                    self.bytes_written += len(patched)
                    self.pending_payload = None
                elif self.frames == 0 and fallback_gop:
                    pts = 0
                    for f in fallback_gop:
                        self.frames += 1
                        patched = _patch_fmp4_timing(f[1:], self.frames, pts, 1500)
                        fp.write(patched)
                        pts += 1500
                fp.flush()
            finally:
                fp.close()

        frames = self.frames
        if not tmp_path or not tmp_path.exists():
            return {"ok": False, "error": "录屏临时文件缺失"}

        final_path = self.out_dir / final_name
        ffmpeg = shutil.which("ffmpeg")
        remux_ok = False
        if ffmpeg:
            try:
                proc = await asyncio.create_subprocess_exec(
                    ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                    "-i", str(tmp_path),
                    "-c", "copy",
                    "-tag:v", "hvc1",
                    "-movflags", "+faststart",
                    str(final_path),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, _ = await asyncio.wait_for(proc.communicate(), timeout=30.0)
                if proc.returncode == 0 and final_path.exists() and final_path.stat().st_size > 0:
                    remux_ok = True
            except Exception:
                remux_ok = False

        if remux_ok:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass
        else:
            os.replace(tmp_path, final_path)

        size = final_path.stat().st_size if final_path.exists() else 0
        self.last_file = final_name
        return {
            "ok": True,
            "file": final_name,
            "url": f"/recordings/{final_name}",
            "size": size,
            "duration": round(duration, 2),
            "frames": frames,
            "remuxed": remux_ok,
        }


class HevcHub:
    """Reads HEVC fMP4 init + per-frame fragments from gpu-host UNIX socket and fans out non-blockingly."""

    def __init__(self, sock_path: str, recordings_dir: str):
        self.sock_path = sock_path
        self.init_seg: bytes | None = None
        self.gop_frames: list[bytes] = []
        self.last_stats_obj: dict = {}
        self.sessions: set[ClientSession] = set()
        self.writer: asyncio.StreamWriter | None = None
        self._last_idr_req = 0.0
        self.recorder = ScreenRecorder(recordings_dir)

    async def run(self):
        while True:
            try:
                reader, writer = await asyncio.open_unix_connection(self.sock_path)
                self.writer = writer
                print(f"[web_panel] connected to gpu-host HEVC stream {self.sock_path}", flush=True)
                while True:
                    hdr = await reader.readexactly(8)
                    kind, length = struct.unpack("<II", hdr)
                    payload = await reader.readexactly(length) if length > 0 else b""
                    self._handle_msg(kind, payload)
            except Exception:
                self.writer = None
                await asyncio.sleep(0.5)

    async def trigger_idr(self, force: bool = False):
        now = time.monotonic()
        if not force and now - self._last_idr_req < 0.8:
            return
        self._last_idr_req = now
        try:
            r, w = await asyncio.open_unix_connection(self.sock_path)
            try:
                hdr = await asyncio.wait_for(r.readexactly(8), timeout=0.5)
                _, length = struct.unpack("<II", hdr)
                if length > 0:
                    await asyncio.wait_for(r.readexactly(length), timeout=0.5)
                await asyncio.sleep(0.02)
            finally:
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass
        except Exception:
            pass

    def _stats_json(self) -> str:
        st = dict(self.last_stats_obj)
        st["viewers"] = len(self.sessions)
        st["rec"] = self.recorder.status_dict()
        return json.dumps(st)

    def broadcast_state(self):
        msg = self._stats_json()
        for sess in list(self.sessions):
            sess.enqueue_text(msg)

    def _handle_msg(self, kind: int, payload: bytes):
        if kind == KIND_INIT:
            changed = (payload != self.init_seg)
            self.init_seg = payload
            if not changed:
                # Identical SPS/PPS init segment (e.g., from IDR trigger) — do NOT reset healthy windows!
                return
            self.gop_frames.clear()
            self.recorder.on_init(payload)
            frame = bytes([KIND_INIT]) + payload
            for sess in list(self.sessions):
                sess.enqueue_frame(KIND_INIT, frame)
            return

        if kind == KIND_STATS:
            txt = payload.decode("utf-8", errors="ignore")
            try:
                self.last_stats_obj = json.loads(txt)
            except Exception:
                pass
            msg = self._stats_json()
            for sess in list(self.sessions):
                sess.enqueue_text(msg)
            return

        if kind in (KIND_FRAG, KIND_KEYFRAG):
            is_key = (kind == KIND_KEYFRAG)
            self.recorder.on_frame(kind, payload)
            frame = bytes([kind]) + payload
            if is_key:
                self.gop_frames = [frame]
            elif self.gop_frames and len(self.gop_frames) < 120:
                self.gop_frames.append(frame)

            for sess in list(self.sessions):
                if not sess.got_init and self.init_seg:
                    sess.enqueue_frame(KIND_INIT, bytes([KIND_INIT]) + self.init_seg)
                sess.enqueue_frame(kind, frame)

    def add_client(self, ws: web.WebSocketResponse) -> ClientSession:
        # Prepare and pre-fill init + cached GOP BEFORE registering in self.sessions
        # so live frames can NEVER interleave with the initial GOP replay!
        sess = ClientSession(ws)
        if self.init_seg:
            sess.enqueue_frame(KIND_INIT, bytes([KIND_INIT]) + self.init_seg)
            for f in self.gop_frames:
                sess.enqueue_frame(f[0], f)
        self.sessions.add(sess)
        sess.sender_task = asyncio.create_task(sess.sender_loop(self.remove_client))
        self.broadcast_state()
        # Trigger an IDR only if no cached GOP yet or GOP is long; identical KIND_INIT won't disturb existing windows
        if not self.gop_frames or len(self.gop_frames) > 30:
            asyncio.create_task(self.trigger_idr())
        return sess

    def remove_client(self, sess: ClientSession):
        sess.closed = True
        was_present = sess in self.sessions
        self.sessions.discard(sess)
        if sess.sender_task and not sess.sender_task.done() and asyncio.current_task() is not sess.sender_task:
            sess.sender_task.cancel()
        if was_present:
            self.broadcast_state()


def main():
    ap = argparse.ArgumentParser(description="iDroid Multi-Window WebUI")
    ap.add_argument("--bind", default="0.0.0.0", help="Bind IP")
    ap.add_argument("--port", type=int, default=8080, help="HTTP/WS port")
    ap.add_argument("--hevc-sock", default="/tmp/idroid-hevc.sock", help="gpu-host HEVC unix socket")
    ap.add_argument("--panel-host", default="127.0.0.1", help="ikernel panel TCP host")
    ap.add_argument("--panel-port", type=int, default=27042, help="ikernel panel TCP port")
    ap.add_argument("--recordings-dir", default="~/idroid/recordings", help="Directory to store MP4 recordings")
    ap.add_argument("--title", default="", help="Unused (kept for CLI compat)")
    args = ap.parse_args()

    hub = HevcHub(args.hevc_sock, args.recordings_dir)
    inp = PanelInputClient(args.panel_host, args.panel_port)

    async def index(_req):
        return web.Response(text=HTML_PAGE, content_type="text/html")

    async def rec_start(_req):
        async with hub.recorder.lock:
            ok, info = hub.recorder.start(hub.init_seg)
            if not ok:
                return web.json_response({"ok": False, "error": info}, status=503)
            hub.broadcast_state()
            asyncio.create_task(hub.trigger_idr(force=True))
            return web.json_response({"ok": True, "file": info, "rec": hub.recorder.status_dict()})

    async def rec_stop(_req):
        async with hub.recorder.lock:
            res = await hub.recorder.stop(list(hub.gop_frames))
            hub.broadcast_state()
            return web.json_response(res, status=200 if res.get("ok") else 400)

    async def rec_status(_req):
        return web.json_response({"ok": True, "rec": hub.recorder.status_dict()})

    async def rec_list(_req):
        items = []
        for p in sorted(hub.recorder.out_dir.glob("*.mp4"), key=lambda x: x.stat().st_mtime, reverse=True)[:50]:
            st = p.stat()
            items.append({
                "file": p.name,
                "size": st.st_size,
                "mtime": int(st.st_mtime),
                "url": f"/recordings/{p.name}",
            })
        return web.json_response({"ok": True, "recordings": items})

    async def rec_download(req):
        name = req.match_info.get("name", "")
        if not name or Path(name).name != name or not name.endswith(".mp4"):
            raise web.HTTPBadRequest(text="Invalid filename")
        path = hub.recorder.out_dir / name
        if not path.is_file():
            raise web.HTTPNotFound(text="Recording not found")
        return web.FileResponse(
            path=path,
            headers={
                "Content-Type": "video/mp4",
                "Content-Disposition": f'attachment; filename="{name}"',
            },
        )

    async def ws_handler(req):
        ws = web.WebSocketResponse(max_msg_size=1 << 20, heartbeat=20)
        await ws.prepare(req)
        sess = hub.add_client(ws)
        try:
            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    try:
                        ev = json.loads(msg.data)
                    except Exception:
                        continue
                    t = ev.get("t")
                    if t == "touch":
                        await inp.send_touch(sess, ev.get("phase", 0), ev.get("x", 0.5), ev.get("y", 0.5))
                    elif t == "wheel":
                        await inp.send_wheel(ev.get("dx", 0.0), ev.get("dy", 0.0))
                    elif t == "key":
                        await inp.send_key(ev.get("key", ""))
        finally:
            await inp.release_owner(sess)
            hub.remove_client(sess)
        return ws

    async def on_startup(app):
        app["hub_task"] = asyncio.create_task(hub.run())
        app["inp_task"] = asyncio.create_task(inp.run())

    async def on_cleanup(app):
        for sess in list(hub.sessions):
            hub.remove_client(sess)
        for k in ("hub_task", "inp_task"):
            t = app.get(k)
            if t:
                t.cancel()

    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/ws", ws_handler)
    app.router.add_post("/api/record/start", rec_start)
    app.router.add_post("/api/record/stop", rec_stop)
    app.router.add_get("/api/record/status", rec_status)
    app.router.add_get("/api/recordings", rec_list)
    app.router.add_get("/recordings/{name}", rec_download)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)

    print(f"[web_panel] serving Multi-Window WebUI on http://{args.bind}:{args.port}/", flush=True)
    web.run_app(app, host=args.bind, port=args.port, print=None)


if __name__ == "__main__":
    main()
