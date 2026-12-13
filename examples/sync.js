// cf-node-hub 同步脚本 · Node.js 版（Node 18+，零依赖）
// 功能：读取节点文件 → 自动识别明文链接 / Base64 订阅 → 推送到节点中心
// 文件位置：默认读当前目录 .npm/list.txt，没有就读 .npm/sub.txt
// 可调变量（环境变量）：NODE_DIR=目录（默认 .npm）/ NODE_FILE=直接指定文件 / SOURCE=机器名 / HUB / TOKEN
// 用法：node sync.js（放定时任务里每小时跑一次即可）；机器人里也可 require 后调 sync()
"use strict";
const fs = require("fs");
const os = require("os");
const path = require("path");

const HUB = process.env.HUB || "https://cf-node-hub.YOUR_SUBDOMAIN.workers.dev";
const TOKEN = process.env.TOKEN || "YOUR_TOKEN_HERE";
const SOURCE = process.env.SOURCE || os.hostname() || "unknown";
const DIR = process.env.NODE_DIR || ".npm";

function findFile() {
  if (process.env.NODE_FILE) return process.env.NODE_FILE;
  for (const name of ["list.txt", "sub.txt"]) {
    const p = path.join(DIR, name);
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function extract(text) {
  return text.replace(/,/g, "\n").split(/\r?\n/)
    .map(s => s.trim()).filter(s => s.includes("://") && !s.startsWith("#"));
}

function decodeMaybe(text) {
  if (text.includes("://")) return text;
  const compact = text.replace(/\s+/g, "");
  if (compact.length < 16 || !/^[A-Za-z0-9+/=_-]+$/.test(compact)) return text;
  const dec = Buffer.from(compact, "base64").toString("utf8");
  return dec.includes("://") ? dec : text;
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function push(links) {
  let lastErr;
  for (let i = 0; i < 3; i++) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 20000);
      const resp = await fetch(HUB + "/push", {
        method: "POST",
        headers: { "Authorization": "Bearer " + TOKEN, "Content-Type": "application/json" },
        body: JSON.stringify({ source: SOURCE, links }),
        signal: ctrl.signal
      });
      clearTimeout(timer);
      const res = await resp.json().catch(() => ({}));
      if (resp.ok && res.ok) return res;
      throw new Error("服务端拒绝: " + JSON.stringify(res));
    } catch (e) {
      lastErr = e;
      if (i < 2) await sleep(3000);
    }
  }
  throw new Error("推送失败，已重试 3 次: " + (lastErr && lastErr.message));
}

async function report(status, note) {
  // 文件缺失/为空时也向面板上报一次状态（机器保活 + 面板留痕），失败不抛异常
  for (let i = 0; i < 2; i++) {
    try {
      const resp = await fetch(HUB + "/push", {
        method: "POST",
        headers: { "Authorization": "Bearer " + TOKEN, "Content-Type": "application/json" },
        body: JSON.stringify({ source: SOURCE, links: [], status, note })
      });
      if (resp.ok) return true;
    } catch {}
    if (i === 0) await sleep(2000);
  }
  return false;
}

async function sync() {
  const file = findFile();
  if (!file) {
    const note = `${DIR}/ 下没有 list.txt 或 sub.txt`;
    await report("missing", note);
    throw new Error(`找不到节点文件（已上报面板）：${note}`);
  }
  const links = extract(decodeMaybe(fs.readFileSync(file, "utf8")));
  if (!links.length) {
    const note = `${file} 里没有读到有效的节点链接`;
    await report("empty", note);
    throw new Error(`${note}（已上报面板）`);
  }
  const res = await push(links);
  console.log(`已推送 [${res.source}] ${links.length} 个链接（来自 ${file}）->`, res);
  return res;
}

if (require.main === module) {
  sync().catch(e => { console.error(e.message); process.exit(1); });
}

module.exports = { sync, push, extract, decodeMaybe, findFile };
