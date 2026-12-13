// cf-node-hub 推送客户端 · Node.js 版（Node 18+，用内置 fetch，不用 npm 装任何东西）
// 用法：
//   node push.js "vless://..." "trojan://..."        直接把链接当参数
//   node push.js -f links.txt                        从文件读（一行一个链接）
//   cat links.txt | node push.js                     从管道读
//   在机器人代码里：const { push } = require("./push.js"); await push(["vless://..."], "my-bot");
// 环境变量可覆盖：HUB / TOKEN / SOURCE（SOURCE 默认主机名，每台/每个机器人固定用一个名字）
"use strict";
const fs = require("fs");
const os = require("os");

const HUB = process.env.HUB || "https://cf-node-hub.YOUR_SUBDOMAIN.workers.dev";
const TOKEN = process.env.TOKEN || "YOUR_TOKEN_HERE";
const SOURCE = process.env.SOURCE || os.hostname() || "unknown";

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function push(links, source, hub, token) {
  links = (links || []).map(x => String(x).trim()).filter(x => x.includes("://"));
  if (!links.length) throw new Error("没有有效的节点链接");
  let lastErr;
  for (let i = 0; i < 3; i++) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 20000);
      const resp = await fetch((hub || HUB) + "/push", {
        method: "POST",
        headers: { "Authorization": "Bearer " + (token || TOKEN), "Content-Type": "application/json" },
        body: JSON.stringify({ source: source || SOURCE, links }),
        signal: ctrl.signal
      });
      clearTimeout(timer);
      const result = await resp.json().catch(() => ({}));
      if (resp.ok && result.ok) return result;
      throw new Error("服务端拒绝: " + JSON.stringify(result));
    } catch (e) {
      lastErr = e;
      if (i < 2) await sleep(3000);
    }
  }
  throw new Error("推送失败，已重试 3 次: " + (lastErr && lastErr.message));
}

async function readLinks(argv) {
  if (argv[0] === "-f") return fs.readFileSync(argv[1], "utf8").split(/\r?\n/);
  if (argv.length) return argv;
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8").split(/\r?\n/);
}

if (require.main === module) {
  readLinks(process.argv.slice(2))
    .then(links => push(links))
    .then(res => console.log(`推送成功 [${res.source}] ->`, res))
    .catch(e => { console.error(e.message); process.exit(1); });
}

module.exports = { push };
