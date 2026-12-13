// cf-node-hub — Cloudflare Workers + KV
// 接收各 VPS/容器/机器人推送的节点链接，去重存储，提供面板、单机订阅和总订阅。
// Bindings: KV namespace -> NODE_KV
// Vars/Secrets: TOKEN (万能兜底), PUSH_TOKEN, ADMIN_TOKEN, SUB_TOKEN (可只设 TOKEN 一个)

const enc = new TextEncoder();
function b64encode(str) {
  const bytes = enc.encode(str);
  let bin = "";
  bytes.forEach(b => bin += String.fromCharCode(b));
  return btoa(bin);
}
function b64decode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}
async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function esc(s = "") {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function tokenOf(env, kind) {
  if (kind === "push") return env.PUSH_TOKEN || env.TOKEN || "";
  if (kind === "admin") return env.ADMIN_TOKEN || env.TOKEN || "";
  if (kind === "sub") return env.SUB_TOKEN || env.TOKEN || "";
  return env.TOKEN || "";
}
function checkAuth(req, url, env, kind) {
  const want = tokenOf(env, kind);
  if (!want) return false; // 没设 token 一律拒绝，避免裸奔
  const auth = req.headers.get("Authorization") || "";
  const got = auth.replace(/^Bearer\s+/i, "") || url.searchParams.get("token") || req.headers.get("X-Token") || "";
  return got === want;
}
// 面板密码登录：密码就是 TOKEN 本身，登录后发一个会话 Cookie（值是 TOKEN 的哈希，30 天有效）
async function sessionValue(env) { return sha256("hub-session:" + tokenOf(env, "admin")); }
async function hasSession(req, env) {
  if (!tokenOf(env, "admin")) return false;
  const m = (req.headers.get("Cookie") || "").match(/(?:^|;\s*)hub_auth=([a-f0-9]{64})/);
  return !!m && m[1] === (await sessionValue(env));
}
// 面板登录密码可自定义：自定义密码的哈希存 KV 的 cfg:password；没设过时默认 admin；TOKEN 永远可作万能密码登录/改密
async function customPwHash(env) {
  const v = await env.NODE_KV.get("cfg:password");
  if (v) { try { return JSON.parse(v).hash || ""; } catch {} }
  return "";
}
async function passwordMatches(env, pw) {
  if (!pw) return false;
  if (pw === tokenOf(env, "admin")) return true;
  const h = await customPwHash(env);
  if (h) return (await sha256(pw)) === h;
  return pw === "admin";
}
function loginHTML(err) {
  return `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Node Hub · 登录</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:"Optimistic AI VF",system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#e5e7f5;background:#0b0e1d}
.bg{position:fixed;inset:0;background:radial-gradient(900px 480px at 15% -10%,rgba(99,102,241,.35),transparent 60%),radial-gradient(800px 420px at 90% 0%,rgba(168,85,247,.25),transparent 55%),radial-gradient(700px 500px at 50% 110%,rgba(34,211,238,.14),transparent 60%);pointer-events:none}
.card{position:relative;width:min(92vw,360px);background:rgba(21,24,46,.85);border:1px solid rgba(129,140,248,.25);border-radius:20px;padding:34px 30px 28px;box-shadow:0 24px 60px rgba(0,0,0,.5);backdrop-filter:blur(8px)}
.logo{width:52px;height:52px;border-radius:14px;background:linear-gradient(135deg,#6366f1,#a855f7);display:flex;align-items:center;justify-content:center;font-size:26px;font-weight:800;color:#fff;margin:0 auto 14px}
h1{margin:0 0 4px;font-size:21px;text-align:center}p.sub{margin:0 0 22px;color:#9aa3c7;font-size:13px;text-align:center}
label{display:block;font-size:13px;color:#c3c9e8;margin-bottom:7px}
input{width:100%;padding:12px 14px;border-radius:12px;border:1px solid rgba(129,140,248,.35);background:#12152e;color:#fff;font-size:15px;outline:none}input:focus{border-color:#818cf8;box-shadow:0 0 0 3px rgba(129,140,248,.25)}
button{width:100%;margin-top:16px;padding:12px;border:0;border-radius:12px;background:linear-gradient(135deg,#6366f1,#a855f7);color:#fff;font-size:15px;font-weight:600;cursor:pointer}button:active{transform:scale(.98)}
.err{margin:0 0 14px;padding:10px 12px;border-radius:10px;background:rgba(248,113,113,.12);border:1px solid rgba(248,113,113,.45);color:#fca5a5;font-size:13px;text-align:center}
.hint{margin:16px 0 0;color:#7c86ad;font-size:12px;text-align:center;line-height:1.6}
</style></head><body><div class="bg"></div>
<form class="card" method="POST" action="/login">
  <div class="logo">N</div>
  <h1>Node Hub</h1>
  <p class="sub">节点汇聚面板 · 登录</p>
  ${err ? '<p class="err">密码不对，再试一次</p>' : ""}
  <label for="pw">密码</label>
  <input id="pw" type="password" name="password" autocomplete="current-password" autofocus required>
  <button type="submit">登录</button>
  <p class="hint">初始密码是 admin，登录后在面板右上角「改密码」可改<br>忘了自定义密码时，可用 TOKEN 当密码登录<br>登录后 30 天内免输</p>
</form></body></html>`;
}
function sanitizeSource(s) {
  s = (s || "unknown").toString().trim().slice(0, 64);
  return s.replace(/[^\w.\-]+/g, "-") || "unknown";
}
const PUSH_INTERVAL_MIN = 60;                 // 期望推送周期（分钟），和客户端 1 小时一次对齐
const STALE_MS = 3 * PUSH_INTERVAL_MIN * 60 * 1000;   // 超过 3 个周期没推送 = 标黄（可能离线）
const OFFLINE_MS = 12 * PUSH_INTERVAL_MIN * 60 * 1000; // 超过 12 个周期没推送 = 标红（已离线）
const NODE_RE = /^(vmess|vless|trojan|ss|ssr|hysteria2|hy2|tuic|wireguard):\/\//i;
function extractLinks(text) {
  if (!text) return [];
  return text.split(/[\r\n,]+/).map(x => x.trim()).filter(x => NODE_RE.test(x));
}
async function listHeartbeats(env) {
  const map = {};
  let cursor;
  do {
    const res = await env.NODE_KV.list({ prefix: "hb:", limit: 1000, cursor });
    for (const k of res.keys) {
      const v = await env.NODE_KV.get(k.name);
      if (v) { try { const hb = JSON.parse(v); map[hb.source] = hb; } catch {} }
    }
    cursor = res.list_complete ? null : res.cursor;
  } while (cursor);
  return map;
}
async function listAliases(env) {
  const map = {};
  let cursor;
  do {
    const res = await env.NODE_KV.list({ prefix: "alias:", limit: 1000, cursor });
    for (const k of res.keys) {
      const v = await env.NODE_KV.get(k.name);
      if (v) { try { const a = JSON.parse(v); if (a.alias) map[a.source] = a.alias; } catch {} }
    }
    cursor = res.list_complete ? null : res.cursor;
  } while (cursor);
  return map;
}
async function listSites(env) {
  const map = {};
  let cursor;
  do {
    const res = await env.NODE_KV.list({ prefix: "site:", limit: 1000, cursor });
    for (const k of res.keys) {
      const v = await env.NODE_KV.get(k.name);
      if (v) { try { const a = JSON.parse(v); if (a.url) map[a.source] = a.url; } catch {} }
    }
    cursor = res.list_complete ? null : res.cursor;
  } while (cursor);
  return map;
}
async function listSshx(env) {
  const map = {};
  let cursor;
  do {
    const res = await env.NODE_KV.list({ prefix: "sshx:", limit: 1000, cursor });
    for (const k of res.keys) {
      const v = await env.NODE_KV.get(k.name);
      if (v) { try { const a = JSON.parse(v); if (a.url) map[a.source] = { url: a.url, ts: a.ts || 0 }; } catch {} }
    }
    cursor = res.list_complete ? null : res.cursor;
  } while (cursor);
  return map;
}
// 每台服务器的标签：KV tags:<source> = {source, tags:[...]}
async function listTags(env) {
  const map = {};
  let cursor;
  do {
    const page = await env.NODE_KV.list({ prefix: "tags:", cursor });
    for (const k of page.keys) {
      const v = await env.NODE_KV.get(k.name);
      if (!v) continue;
      try { const o = JSON.parse(v); if (o.source && Array.isArray(o.tags)) map[o.source] = o.tags; } catch {}
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return map;
}

async function listNodes(env) {
  const out = [];
  let cursor;
  do {
    const res = await env.NODE_KV.list({ prefix: "node:", limit: 1000, cursor });
    for (const k of res.keys) {
      const v = await env.NODE_KV.get(k.name);
      if (v) { try { out.push(JSON.parse(v)); } catch {} }
    }
    cursor = res.list_complete ? null : res.cursor;
  } while (cursor);
  // 合并心跳：链接没变化时不写 node 记录，它的有效时间和次数在 hb:<source> 里
  const hbs = await listHeartbeats(env);
  for (const n of out) {
    const hb = hbs[n.source];
    if (hb) {
      if ((hb.nodeIds || []).includes(n.id)) n.lastSeen = hb.lastSeen;
      if (hb.counts && hb.counts[n.id]) n.count = hb.counts[n.id];
    }
  }
  return out.sort((a, b) => b.lastSeen - a.lastSeen);
}
function nodeName(link) {
  try {
    const i = link.indexOf("#");
    if (i >= 0) return decodeURIComponent(link.slice(i + 1)) || "";
    if (link.startsWith("vmess://")) {
      const j = JSON.parse(b64decode(link.slice(8)));
      return j.ps || "";
    }
  } catch {}
  return "";
}
// 把节点链接的备注名改成指定名字：vmess 改 ps 字段，其余协议改 # 后面的片段
function renameLink(link, name) {
  if (!name) return link;
  if (link.startsWith("vmess://")) {
    try {
      const j = JSON.parse(b64decode(link.slice(8)));
      j.ps = name;
      return "vmess://" + b64encode(JSON.stringify(j));
    } catch { return link; }
  }
  const i = link.indexOf("#");
  return (i >= 0 ? link.slice(0, i) : link) + "#" + encodeURIComponent(name);
}
// IP 归属地：推送时从 Cloudflare 附带的 req.cf 里取（国家代码+英文城市名），存进心跳记录
const COUNTRY_ZH = { JP: "日本", US: "美国", DE: "德国", GB: "英国", FR: "法国", NL: "荷兰", SG: "新加坡", HK: "香港", TW: "台湾", KR: "韩国", CN: "中国", AU: "澳大利亚", CA: "加拿大", RU: "俄罗斯", IN: "印度", BR: "巴西", IT: "意大利", ES: "西班牙", SE: "瑞典", CH: "瑞士", PL: "波兰", FI: "芬兰", NO: "挪威", DK: "丹麦", AT: "奥地利", BE: "比利时", IE: "爱尔兰", CZ: "捷克", RO: "罗马尼亚", BG: "保加利亚", UA: "乌克兰", TR: "土耳其", AE: "阿联酋", SA: "沙特", IL: "以色列", ZA: "南非", MX: "墨西哥", AR: "阿根廷", CL: "智利", ID: "印度尼西亚", MY: "马来西亚", TH: "泰国", VN: "越南", PH: "菲律宾", NZ: "新西兰", PT: "葡萄牙", GR: "希腊", HU: "匈牙利", SK: "斯洛伐克", LT: "立陶宛", LV: "拉脱维亚", EE: "爱沙尼亚", IS: "冰岛", LU: "卢森堡" };
function locSuffix(loc) {
  if (!loc || !loc.country) return "";
  return " · " + (COUNTRY_ZH[loc.country] || loc.country) + (loc.city ? " " + loc.city : "");
}

// ---------- 优选 IP / 优选域名 ----------
// 面板「优选」里填多条 IP 和域名（各最多 20 条，存 cfg:cfip）；支持优选的节点在订阅 / 节点详情 /
// 全部节点列表里每条多生成一个变体：只换连接地址，SNI/Host/路径不变。
// 变体名：<服务器名> · 优选IP<国家> · 测试速度 / <服务器名> · 优选域名（不带具体 IP/域名）
function isIpLiteral(h) { return /^(\d{1,3}\.){3}\d{1,3}$/.test(h || "") || (h || "").includes(":"); }
function cfipEligible(link) {
  try {
    if (link.startsWith("vmess://")) {
      const j = JSON.parse(b64decode(link.slice(8)));
      return !!j.add && !isIpLiteral(j.add) && !!(j.host || j.sni);
    }
    if (link.startsWith("vless://") || link.startsWith("trojan://")) {
      const u = new URL(link);
      return !isIpLiteral(u.hostname) && !!(u.searchParams.get("sni") || u.searchParams.get("host"))
        && u.searchParams.get("security") !== "reality";
    }
  } catch {}
  return false;
}
function replaceAddr(link, addr, port) {
  try {
    if (link.startsWith("vmess://")) {
      const j = JSON.parse(b64decode(link.slice(8)));
      j.add = addr;
      if (port) j.port = String(port);
      return "vmess://" + b64encode(JSON.stringify(j));
    }
    const u = new URL(link);
    u.hostname = addr.includes(":") ? "[" + addr + "]" : addr;
    if (port) u.port = String(port);
    return u.toString();
  } catch { return null; }
}
// 优选 IP 排序：按国家分组（国家之间按该国最快速度排），同国家按速度从大到小，没国家/没速度的靠后
function sortCfipIps(ips) {
  const sp = e => parseFloat(e.speed) || 0;
  const best = {};
  for (const e of ips) { const c = e.country || ""; best[c] = Math.max(best[c] || 0, sp(e)); }
  return [...ips].sort((a, b) => {
    const ca = a.country || "", cb = b.country || "";
    if (ca !== cb) {
      if (!ca) return 1;
      if (!cb) return -1;
      return (best[cb] - best[ca]) || ca.localeCompare(cb, "zh");
    }
    return sp(b) - sp(a);
  });
}
async function loadCfip(env) {
  try {
    const raw = await env.NODE_KV.get("cfg:cfip");
    if (raw) { const j = JSON.parse(raw); return { ips: sortCfipIps(j.ips || []), domains: j.domains || [] }; }
  } catch {}
  return { ips: [], domains: [] };
}
// 解析优选 IP 输入：支持一行一个 IP、"IP 速度"、以及整段粘贴的测速结果表格
// （每条记录里被测 IP 在速度前面、出口 IP 在速度后面，取速度前最后一个 IP；国家从表格的机房代码行里提取）
function parseCfipIps(text) {
  text = String(text || "").replace(/([^\n])((?:vless|trojan|vmess):\/\/)/g, "$1\n$2"); // 粘连在一起的链接先拆开
  const ipRe = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g;
  const entries = new Map();
  const add = (ip, speed, country, port) => {
    if (!ip) return;
    port = port ? String(port) : "";
    const key = ip + "|" + port;
    const old = entries.get(key);
    const sp = speed ? parseFloat(speed) : 0;
    if (!old || sp > (old.sp || 0)) entries.set(key, { ip, port, speed: speed || (old && old.speed) || "", sp: Math.max(sp, (old && old.sp) || 0), country: country || (old && old.country) || "" });
    else if (country && !old.country) old.country = country;
  };
  // 粘贴节点链接也认：从链接地址取 IP，从节点名里取速度和地区（如 #HK-20-8.13MB/s、#美国洛杉矶-03 8.41MB/s）
  const countryFromName = name => {
    const m = String(name || "").match(/^([A-Z]{2})(?:[-_\s]|$)/);
    if (m && COUNTRY_ZH[m[1]]) return COUNTRY_ZH[m[1]];
    for (const zh of Object.values(COUNTRY_ZH)) if (String(name || "").includes(zh)) return zh;
    return "";
  };
  for (const m of String(text || "").matchAll(/(?:vless|trojan):\/\/[^@\s]+@(\[[0-9a-fA-F:]+\]|[\w.-]+)(?::(\d+))?[^\s#]*(?:#([^\s]*))?/g)) {
    const addr = m[1].replace(/^\[|\]$/g, "");
    if (!isIpLiteral(addr)) continue;
    let name = ""; try { name = decodeURIComponent(m[3] || ""); } catch { name = m[3] || ""; }
    const sm = name.match(/(\d+(?:\.\d+)?)\s*MB\/s/i);
    add(addr, sm ? sm[1] + "MB/s" : "", countryFromName(name), m[2] || "");
  }
  for (const m of String(text || "").matchAll(/vmess:\/\/([A-Za-z0-9+/=_-]+)/g)) {
    try {
      const j = JSON.parse(b64decode(m[1]));
      if (j.add && isIpLiteral(j.add)) {
        const sm = String(j.ps || "").match(/(\d+(?:\.\d+)?)\s*MB\/s/i);
        add(j.add, sm ? sm[1] + "MB/s" : "", countryFromName(j.ps || ""), j.port || "");
      }
    } catch {}
  }
  const speeds = [...String(text || "").matchAll(/(\d+(?:\.\d+)?)\s*MB\/s/gi)];
  let prevEnd = 0;
  speeds.forEach((m, i) => {
    const before = text.slice(prevEnd, m.index);
    const ipsBefore = [...before.matchAll(ipRe)];
    const ip = ipsBefore.length ? ipsBefore[ipsBefore.length - 1][0] : "";
    const after = text.slice(m.index + m[0].length, i + 1 < speeds.length ? speeds[i + 1].index : text.length);
    const cm = after.match(/\b[A-Z]{3}[\s\t]+([A-Z]{2})[\s\t]+(?:Asia Pacific|North America|South America|Europe|Africa|Oceania|Middle East)\b/);
    // 测速端口在速度前面的字段里（如 "8443 true 0% TCPing"）；只认 Cloudflare 的 HTTPS 端口集，避免把编号当端口
    const pm = [...before.matchAll(/\b(\d{2,5})[\s\t]+true[\s\t]/g)];
    const rawPort = pm.length ? pm[pm.length - 1][1] : "";
    const port = ["443", "2053", "2083", "2087", "2096", "8443"].includes(rawPort) ? rawPort : "";
    add(ip, m[1] + "MB/s", cm ? (COUNTRY_ZH[cm[1]] || cm[1]) : "", port);
    prevEnd = m.index + m[0].length;
  });
  for (const line of String(text || "").split(/\r?\n/)) {
    const t = line.trim();
    // 整理行格式：IP[:端口] [速度] [端口]国家[端口]，端口在国家前/后、粘连（8443美国 / 美国8443）都认
    const lm = t.match(/^((?:\d{1,3}\.){3}\d{1,3})(?::(\d{2,5}))?(?:[\s,，]+(\d+(?:\.\d+)?)(\s*MB\/s)?)?(?:[\s,，]+(?:(\d{2,5})\s*)?([一-鿿]{2,6}))?(?:\s*:?\s*(\d{2,5}))?$/i)
      || t.match(/^((?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4})(?:[\s,，]+(\d+(?:\.\d+)?)(\s*MB\/s)?)?(?:[\s,，]+(?:(\d{2,5})\s*)?([一-鿿]{2,6}))?(?:\s*:?\s*(\d{2,5}))?$/i);
    if (lm) {
      const isV4 = lm[1].includes(".");
      let speed = isV4 ? lm[3] : lm[2];
      const suffix = isV4 ? lm[4] : lm[3];
      let port = (isV4 ? lm[2] : "") || (isV4 ? lm[5] : lm[4]) || (isV4 ? lm[7] : lm[6]) || "";
      if (speed && !suffix && parseFloat(speed) >= 1000 && !port) { port = speed; speed = ""; } // 裸大数字当端口
      add(lm[1], speed ? speed + "MB/s" : "", (isV4 ? lm[6] : lm[5]) || "", port);
      continue;
    }
    // IP 最后一段和端口粘连（如 179.253.233.418443 = .41 + 8443）：拆出合法八位组 + 端口，优先 CF 端口
    const gm = t.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{4,8})(?:[\s,，]+(\d+(?:\.\d+)?)(\s*MB\/s)?)?(?:[\s,，]+(?:(\d{2,5})\s*)?([一-鿿]{2,6}))?(?:\s*:?\s*(\d{2,5}))?$/i);
    if (gm) {
      const chunk = gm[2];
      let best = null;
      for (let len = 3; len >= 1; len--) {
        const octet = chunk.slice(0, len), p = chunk.slice(len);
        if (p.length < 2 || p.length > 5 || +octet > 255 || +p > 65535 || (octet.length > 1 && octet[0] === "0")) continue;
        const cand = { ip: gm[1] + octet, port: p };
        if (["443", "2053", "2083", "2087", "2096", "8443"].includes(p)) { best = cand; break; }
        if (!best) best = cand;
      }
      if (best) {
        let speed = gm[3];
        let port = gm[5] || gm[7] || best.port;
        if (speed && !gm[4] && parseFloat(speed) >= 1000 && !gm[5] && !gm[7]) { port = speed; speed = ""; }
        add(best.ip, speed ? speed + "MB/s" : "", gm[6] || "", port);
        continue;
      }
    }
    // 一行里逗号/空格分隔多个纯 IP 也认（测速表格的行带字母和制表符，不会误认）
    if (/^[\d.:\s,，;；a-fA-F]+$/.test(t)) for (const m of t.matchAll(ipRe)) add(m[0], "", "");
  }
  // 同一 IP 既有带端口又有不带端口的记录时，合并到带端口那条（速度取高、国家补齐）
  const list = [...entries.values()].filter(e => !e.ip.includes(".") || e.ip.split(".").every(o => +o <= 255));
  const portedIps = new Set(list.filter(e => e.port).map(e => e.ip));
  const merged = list.filter(e => {
    if (!e.port && portedIps.has(e.ip)) {
      const t = list.find(x => x.ip === e.ip && x.port);
      if (t) {
        if ((e.sp || 0) > (t.sp || 0)) { t.speed = e.speed; t.sp = e.sp; }
        if (!t.country && e.country) t.country = e.country;
      }
      return false;
    }
    return true;
  });
  return sortCfipIps(merged.map(({ ip, port, speed, country }) => ({ ip, port, speed, country })));
}
// 展开节点列表：先全部原始推送节点，再按协议排优选变体（vless → vmess → trojan）；
// origNameOf 带归属地，baseNameOf 是纯服务器名
function expandCfip(nodes, cfip, origNameOf, baseNameOf) {
  const out = nodes.map(n => ({ node: n, link: n.link, name: origNameOf(n.source), variant: false }));
  if (!cfip || (!cfip.ips.length && !cfip.domains.length)) return out;
  for (const proto of ["vless", "vmess", "trojan"]) {
    for (const n of nodes) {
      if (protoOf(n.link) !== proto || !cfipEligible(n.link)) continue;
      const base = baseNameOf(n.source);
      for (const e of cfip.ips) {
        const l = replaceAddr(n.link, e.ip, e.port);
        if (l) out.push({ node: n, link: l, name: base + " · 优选IP" + (e.country || "") + (e.speed ? " · " + e.speed : ""), variant: true });
      }
      for (const d of cfip.domains) {
        const l = replaceAddr(n.link, d);
        if (l) out.push({ node: n, link: l, name: base + " · 优选域名", variant: true });
      }
    }
  }
  return out;
}

// ---------- Clash/Mihomo 转换（尽力转换常见协议，失败的节点跳过） ----------
function yamlStr(v) { return JSON.stringify(String(v ?? "")); }
function toClash(nodes) {
  const proxies = [];
  for (const n of nodes) {
    try {
      const link = n.link;
      if (link.startsWith("vmess://")) {
        const j = JSON.parse(b64decode(link.slice(8)));
        const p = { name: j.ps || nodeName(link) || j.add, type: "vmess", server: j.add, port: +j.port, uuid: j.id, alterId: +(j.aid || 0), cipher: "auto", udp: true };
        if (j.tls) { p.tls = true; p.servername = j.sni || j.host || ""; }
        if (j.net === "ws") { p.network = "ws"; p["ws-opts"] = { path: j.path || "/", headers: j.host ? { Host: j.host } : {} }; }
        else if (j.net) p.network = j.net;
        proxies.push(p);
      } else if (link.startsWith("vless://") || link.startsWith("trojan://")) {
        const u = new URL(link);
        const q = u.searchParams;
        const isTrojan = link.startsWith("trojan://");
        const p = { name: nodeName(link) || u.hostname, type: isTrojan ? "trojan" : "vless", server: u.hostname, port: +(u.port || 443), udp: true };
        if (isTrojan) { p.password = decodeURIComponent(u.username); p.sni = q.get("sni") || q.get("peer") || ""; }
        else {
          p.uuid = decodeURIComponent(u.username); p.tls = ["tls", "reality"].includes(q.get("security") || ""); p.servername = q.get("sni") || "";
          if (q.get("flow")) p.flow = q.get("flow");
          if (q.get("security") === "reality") p["reality-opts"] = { "public-key": q.get("pbk") || "", "short-id": q.get("sid") || "" };
          p.clientFingerprint = q.get("fp") || "chrome";
        }
        const net = q.get("type") || "tcp";
        if (net === "ws") { p.network = "ws"; p["ws-opts"] = { path: q.get("path") || "/", headers: q.get("host") ? { Host: q.get("host") } : {} }; }
        else if (net === "grpc") { p.network = "grpc"; p["grpc-opts"] = { "grpc-service-name": q.get("serviceName") || "" }; }
        proxies.push(p);
      } else if (link.startsWith("ss://")) {
        const main = link.slice(5).split("#")[0];
        let method = "", password = "", host = "", port = "";
        if (main.includes("@")) {
          const [user, hp] = main.split("@");
          let ui; try { ui = b64decode(user); } catch { ui = decodeURIComponent(user); }
          [method, password] = ui.split(/:(.*)/s).filter((_, i) => i < 2);
          const m = hp.match(/^(.+):(\d+)$/); if (m) { host = m[1]; port = m[2]; }
        } else {
          const d = b64decode(main);
          const m = d.match(/^(.+?):(.*)@(.+):(\d+)$/s);
          if (m) { method = m[1]; password = m[2]; host = m[3]; port = m[4]; }
        }
        if (host) proxies.push({ name: nodeName(link) || host, type: "ss", server: host, port: +port, cipher: method, password, udp: true });
      } else if (link.startsWith("hysteria2://") || link.startsWith("hy2://")) {
        const u = new URL(link.replace(/^hy2:\/\//, "hysteria2://"));
        const q = u.searchParams;
        proxies.push({ name: nodeName(link) || u.hostname, type: "hysteria2", server: u.hostname, port: +(u.port || 443), password: decodeURIComponent(u.username || ""), sni: q.get("sni") || "", "skip-cert-verify": q.get("insecure") === "1", alpn: ["h3"] });
      }
      // ssr/tuic/wireguard 暂不转 Clash，仍在通用订阅里
    } catch {}
  }
  const names = proxies.map(p => p.name);
  const lines = ["proxies:"];
  for (const p of proxies) {
    lines.push("  - " + JSON.stringify(p).replace(/"([^"]+)":/g, "$1:"));
  }
  lines.push("proxy-groups:");
  lines.push(`  - {name: PROXY, type: select, proxies: ${JSON.stringify(["AUTO", ...names])}}`);
  lines.push(`  - {name: AUTO, type: url-test, url: "http://www.gstatic.com/generate_204", interval: 300, proxies: ${JSON.stringify(names)}}`);
  lines.push("rules:");
  lines.push("  - MATCH,PROXY");
  return lines.join("\n") + "\n";
}

// ---------- 面板 ----------
function protoOf(link) {
  const m = link.match(/^(\w+):\/\//);
  let p = m ? m[1].toLowerCase() : "unknown";
  return p === "hy2" ? "hysteria2" : p;
}
function endpointOf(link) {
  try {
    if (link.startsWith("vmess://")) {
      const j = JSON.parse(b64decode(link.slice(8)));
      return j.add ? `${j.add}:${j.port}` : "";
    }
    const u = new URL(link.replace(/^hy2:\/\//, "hysteria2://"));
    return u.hostname ? `${u.hostname}:${u.port || 443}` : "";
  } catch { return ""; }
}
function relTime(ts) {
  const s = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (s < 60) return "刚刚";
  if (s < 3600) return Math.floor(s / 60) + " 分钟前";
  if (s < 86400) return Math.floor(s / 3600) + " 小时前";
  return Math.floor(s / 86400) + " 天前";
}
function fmtTime(ts) {
  return new Date(ts).toLocaleString("zh-CN", { hour12: false, timeZone: "Asia/Tokyo", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
const PROTO_COLORS = { vless: "#6366f1", vmess: "#8b5cf6", trojan: "#ec4899", ss: "#0ea5e9", ssr: "#06b6d4", hysteria2: "#f59e0b", tuic: "#10b981", wireguard: "#64748b" };

function panelHTML(nodes, sources, url, env, hbs = {}, aliases = {}, sites = {}, sshxs = {}, tagsMap = {}, cfip = { ips: [], domains: [] }) {
  const subToken = tokenOf(env, "sub");
  const adminToken = tokenOf(env, "admin");
  const base = url.origin;
  const allSub = `${base}/sub?token=${encodeURIComponent(subToken)}`;
  const allClash = `${base}/clash?token=${encodeURIComponent(subToken)}`;
  const allLinks = `${base}/links?token=${encodeURIComponent(subToken)}`;
  const totalPushes = nodes.reduce((a, n) => a + (n.count || 1), 0);
  const protos = [...new Set(nodes.map(n => protoOf(n.link)))];
  const lastSeen = nodes.length ? Math.max(...nodes.map(n => n.lastSeen)) : null;
  const sourceProtos = {};
  const sourceNodes = {};
  const dispName = src => (aliases[src] || "").trim() || src;
  const nodeDispName = src => dispName(src) + locSuffix((hbs[src] || {}).loc);
  const expanded = expandCfip(nodes, cfip, nodeDispName, dispName);
  for (const n of nodes) (sourceProtos[n.source] = sourceProtos[n.source] || new Set()).add(protoOf(n.link));
  for (const e of expanded) (sourceNodes[e.node.source] = sourceNodes[e.node.source] || []).push(renameLink(e.link, e.name));

  const nowMs = Date.now();
  const levelOf = src => { const s0 = sources.find(x => x.source === src); if (!s0) return 0; const age = nowMs - s0.lastSeen; return age > OFFLINE_MS ? 2 : age > STALE_MS ? 1 : 0; };
  const staleSet = new Set(sources.filter(x => nowMs - x.lastSeen > STALE_MS && nowMs - x.lastSeen <= OFFLINE_MS).map(x => x.source));
  const offlineSet = new Set(sources.filter(x => nowMs - x.lastSeen > OFFLINE_MS).map(x => x.source));
  const allTags = [...new Set(Object.values(tagsMap).flat())];
  const srcCards = sources.map(s => {
    const stale = staleSet.has(s.source);
    const offline = offlineSet.has(s.source);
    const disp = dispName(s.source);
    const subUrl = `${base}/sub/${encodeURIComponent(s.source)}?token=${encodeURIComponent(subToken)}`;
    const clashUrl = `${base}/clash/${encodeURIComponent(s.source)}?token=${encodeURIComponent(subToken)}`;
    const linksUrl = `${base}/links/${encodeURIComponent(s.source)}?token=${encodeURIComponent(subToken)}`;
    const chips = [...(sourceProtos[s.source] || [])].map(p => `<span class="chip" style="--c:${PROTO_COLORS[p] || "#64748b"}">${esc(p)}</span>`).join("");
    const sx = sshxs[s.source] || {};
    return `<article class="src-card">
      <div class="src-head"><div class="avatar">${esc(disp.slice(0, 1).toUpperCase())}</div>
      <div class="src-title"><h3>${esc(disp)}${disp !== s.source ? ` <small style="color:var(--mut);font-size:11.5px;font-weight:400">${esc(s.source)}</small>` : ""}</h3><p><span class="dot"${offline ? ' style="background:#f87171;box-shadow:0 0 0 4px rgba(248,113,113,.15)"' : stale ? ' style="background:#fbbf24;box-shadow:0 0 0 4px rgba(251,191,36,.15)"' : ""}></span>最后推送 ${esc(relTime(s.lastSeen))} · ${esc(fmtTime(s.lastSeen))}</p>${offline ? '<p class="offline-badge">已离线 · 已超过 12 个周期未推送</p>' : stale ? '<p class="stale-badge">可能离线 · 已超过 3 个周期未推送</p>' : ""}${(() => { const hb = hbs[s.source] || {}; if (!hb.lastStatus || hb.lastStatus === "ok") return ""; const label = hb.lastStatus === "missing" ? "未找到节点文件" : hb.lastStatus === "empty" ? "节点文件里没有节点" : hb.lastStatus; return `<p class="stale-badge">${esc(label)}${hb.lastNote ? " · " + esc(hb.lastNote) : ""} · ${esc(relTime(hb.statusAt || s.lastSeen))}</p>`; })()}</div>
      <div class="src-count"><strong>${s.count}</strong><span>节点</span></div></div>
      <div class="chips">${chips}${(tagsMap[s.source] || []).map(t => `<span class="chip" style="--c:#38bdf8"># ${esc(t)}</span>`).join("")}</div>
      <div class="src-actions">
        <button class="btn primary" data-copy="${esc(subUrl)}" title="点击复制这台服务器的通用订阅地址">通用订阅</button>
        <button class="btn ghost" data-copy="${esc(clashUrl)}" title="点击复制这台服务器的 Clash 订阅地址">Clash订阅</button>
        <button class="btn primary" data-preview="${esc(s.source)}">节点详情</button>
        <button class="btn ghost" data-rename="${esc(s.source)}" data-alias="${esc(aliases[s.source] || "")}" data-tags="${esc((tagsMap[s.source] || []).join(","))}">改名</button>
        <button class="btn primary" data-site-btn="${esc(s.source)}" data-site="${esc(sites[s.source] || "")}" data-sshx="${esc(sx.url || "")}" data-sshx-ts="${sx.ts || ""}" title="点击弹出卡片：查看、修改网址，或直接打开">${sites[s.source] ? "服务器网址" : "设置网址"}</button>
        <button class="btn ghost" data-del-server="${esc(s.source)}" style="border-color:rgba(244,63,94,.55);color:#fda4af">删除</button>
      </div></article>`;
  }).join("");

  const rows = expanded.map(e => {
    const n = e.node;
    const p = protoOf(e.link);
    const origName = nodeName(n.link) || "";
    const name = e.name;
    const ep = endpointOf(e.link);
    const shownLink = renameLink(e.link, name);
    return `<article class="node" data-source="${esc(n.source)}" data-proto="${esc(p)}" data-search="${esc((name + " " + origName + " " + n.source + " " + ep + " " + p).toLowerCase())}">
      <span class="badge" style="--c:${PROTO_COLORS[p] || "#64748b"}">${esc(p)}</span>
      <div class="node-main"><h4>${esc(name)}</h4><p>${ep ? esc(ep) + " · " : ""}<span class="mono">${esc(shownLink.slice(0, 72))}${shownLink.length > 72 ? "…" : ""}</span></p></div>
      <div class="node-meta"><span class="src-tag">${esc(dispName(n.source))}${offlineSet.has(n.source) ? ' <span class="offline-tag">已离线</span>' : staleSet.has(n.source) ? ' <span class="stale-tag">可能离线</span>' : ""}</span><time title="${esc(fmtTime(n.firstSeen))} 首次">${esc(relTime(n.lastSeen))}</time>${e.variant ? '<span class="push-n">优选变体</span>' : `<span class="push-n">推 ${n.count || 1} 次</span>`}</div>
      <div class="node-actions">
        <button class="icon-btn" title="复制节点链接" data-copy="${esc(shownLink)}">复制</button>
        ${e.variant ? "" : `<button class="icon-btn danger" title="删除这个节点" data-del="${esc(n.id || "")}">删除</button>`}
      </div></article>`;
  }).join("");

  const protoOptions = protos.map(p => `<button class="filter-chip" data-proto-filter="${esc(p)}">${esc(p)}</button>`).join("");
  const srcOptions = sources.map(s => `<option value="${esc(s.source)}">${esc(dispName(s.source))}</option>`).join("");

  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Node Hub · 节点汇聚面板</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#0b0e1a;--card:rgba(255,255,255,.045);--card2:rgba(255,255,255,.07);--line:rgba(255,255,255,.09);--txt:#eef0ff;--mut:#9aa3c7;--acc:#6366f1;--acc2:#a855f7;--ok:#34d399;--radius:18px}
body{font-family:"Inter",system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--txt);min-height:100vh}
.bg{position:fixed;inset:0;z-index:-1;background:radial-gradient(700px 400px at 15% -5%,rgba(99,102,241,.35),transparent 60%),radial-gradient(650px 380px at 90% 0%,rgba(168,85,247,.25),transparent 60%),radial-gradient(500px 500px at 50% 110%,rgba(14,165,233,.16),transparent 60%),var(--bg)}
.wrap{max-width:1120px;margin:0 auto;padding:28px 18px 60px}
header{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.logo{width:46px;height:46px;border-radius:14px;background:linear-gradient(135deg,var(--acc),var(--acc2));display:grid;place-items:center;font-size:22px;font-weight:800;color:#fff;box-shadow:0 8px 24px rgba(99,102,241,.45)}
header h1{font-size:22px;letter-spacing:.2px}header .sub{color:var(--mut);font-size:13px;margin-top:2px}
header .sp{flex:1}
.pill{display:inline-flex;align-items:center;gap:7px;padding:7px 13px;border:1px solid var(--line);border-radius:999px;background:var(--card);font-size:12.5px;color:var(--mut)}
.pill .dot{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 4px rgba(52,211,153,.15);animation:pulse 2s infinite}
@keyframes pulse{50%{box-shadow:0 0 0 7px rgba(52,211,153,.04)}}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:22px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:16px 18px;backdrop-filter:blur(8px)}
.stat b{display:block;font-size:28px;line-height:1.1;background:linear-gradient(90deg,#fff,#c7cbff);-webkit-background-clip:text;background-clip:text;color:transparent}
.stat span{color:var(--mut);font-size:12.5px}
.hero{background:linear-gradient(135deg,rgba(99,102,241,.22),rgba(168,85,247,.12));border:1px solid rgba(129,140,248,.35);border-radius:var(--radius);padding:18px}
.hero h2{font-size:15px;margin-bottom:12px}
.sub-row{display:flex;gap:10px;align-items:center;background:rgba(0,0,0,.28);border:1px solid var(--line);border-radius:12px;padding:9px 9px 9px 14px;margin-top:8px}
.sub-row label{font-size:12px;color:#c7cbff;white-space:nowrap;font-weight:600}
.sub-row code{flex:1;font-size:12.5px;word-break:break-all;color:#dbeafe;font-family:ui-monospace,Menlo,Consolas,monospace}
.btn{border:1px solid var(--line);background:var(--card2);color:var(--txt);padding:8px 14px;border-radius:10px;font-size:13px;cursor:pointer;white-space:nowrap;text-decoration:none;display:inline-block;transition:.15s}
.btn:hover{transform:translateY(-1px);border-color:rgba(255,255,255,.25)}
.btn.primary{background:linear-gradient(135deg,var(--acc),var(--acc2));border:none;color:#fff;font-weight:600;box-shadow:0 6px 18px rgba(99,102,241,.35)}
.btn.ghost{background:transparent}
h2.sec{font-size:16px;margin:28px 0 12px;display:flex;align-items:center;gap:9px}
h2.sec::after{content:"";flex:1;height:1px;background:var(--line)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(390px,1fr));gap:12px}
.src-card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:16px;backdrop-filter:blur(8px)}
.src-head{display:flex;gap:12px;align-items:center}
.avatar{width:42px;height:42px;border-radius:12px;background:linear-gradient(135deg,#0ea5e9,#6366f1);display:grid;place-items:center;font-weight:800;font-size:18px;color:#fff}
.src-title{flex:1;min-width:0}.src-title h3{font-size:15.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.src-title p{color:var(--mut);font-size:12px;margin-top:2px}.dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--ok);margin-right:5px}
.src-count{text-align:right}.src-count strong{display:block;font-size:22px}.src-count span{color:var(--mut);font-size:11.5px}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin:12px 0;min-height:22px}
.chip{font-size:11px;padding:3px 9px;border-radius:999px;color:var(--c);border:1px solid var(--c);background:transparent;font-weight:600}
.src-actions{display:flex;gap:6px;flex-wrap:nowrap;overflow-x:auto;padding-bottom:2px}.src-actions .btn{padding:6px 9px;font-size:12.5px;flex-shrink:0}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.search{flex:1;min-width:200px;display:flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:0 13px}
.search input{flex:1;background:none;border:none;outline:none;color:var(--txt);font-size:14px;padding:11px 0}
.search input::placeholder{color:var(--mut)}
select{background:var(--card);border:1px solid var(--line);color:var(--txt);border-radius:12px;padding:11px 12px;font-size:13.5px;outline:none}
select option{background:#151830;color:var(--txt)}
.filter-chip{border:1px solid var(--line);background:transparent;color:var(--mut);padding:7px 13px;border-radius:999px;font-size:12.5px;cursor:pointer}
.filter-chip.on{background:linear-gradient(135deg,var(--acc),var(--acc2));color:#fff;border:none}
.nodes{display:flex;flex-direction:column;gap:9px}
.node{display:flex;gap:13px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:15px;padding:13px 15px;backdrop-filter:blur(8px)}
.node.hide{display:none}
.badge{font-size:11px;font-weight:700;padding:4px 10px;border-radius:8px;color:#fff;background:var(--c);white-space:nowrap;text-transform:uppercase;letter-spacing:.4px}
.node-main{flex:1;min-width:0}.node-main h4{font-size:14.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.node-main p{color:var(--mut);font-size:12px;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.node-meta{display:flex;flex-direction:column;align-items:flex-end;gap:3px;font-size:12px;color:var(--mut);white-space:nowrap}
.src-tag{color:#c7cbff;font-weight:600}.push-n{opacity:.75}
.stale-badge{display:inline-block;margin-top:4px;font-size:11px;font-weight:700;color:#fcd34d;background:rgba(251,191,36,.12);border:1px solid rgba(251,191,36,.45);padding:2px 8px;border-radius:999px}
.stale-tag{font-size:10.5px;font-weight:700;color:#fcd34d;background:rgba(251,191,36,.12);border:1px solid rgba(251,191,36,.45);padding:1px 7px;border-radius:999px;margin-left:4px}
.offline-badge{display:inline-block;margin-top:4px;font-size:11px;font-weight:700;color:#fca5a5;background:rgba(248,113,113,.13);border:1px solid rgba(248,113,113,.55);padding:2px 8px;border-radius:999px}
.offline-tag{font-size:10.5px;font-weight:700;color:#fca5a5;background:rgba(248,113,113,.13);border:1px solid rgba(248,113,113,.55);padding:1px 7px;border-radius:999px;margin-left:4px}
.node-actions{display:flex;flex-direction:column;gap:6px}
.icon-btn{border:1px solid var(--line);background:transparent;color:var(--mut);font-size:12px;padding:5px 11px;border-radius:8px;cursor:pointer}
.icon-btn:hover{color:var(--txt);border-color:rgba(255,255,255,.3)}
.icon-btn.danger:hover{color:#fda4af;border-color:rgba(244,63,94,.5)}
.empty{background:var(--card);border:1px dashed var(--line);border-radius:var(--radius);padding:44px 20px;text-align:center;color:var(--mut)}
#nameModal{position:fixed;inset:0;background:rgba(4,6,16,.72);display:grid;place-items:center;z-index:8;padding:16px}
#nameModal[hidden]{display:none}
#siteModal{position:fixed;inset:0;background:rgba(4,6,16,.72);display:grid;place-items:center;z-index:8;padding:16px}
#siteModal[hidden]{display:none}
#pwModal{position:fixed;inset:0;background:rgba(4,6,16,.72);display:grid;place-items:center;z-index:8;padding:16px}
#pwModal[hidden]{display:none}
#cfipModal{position:fixed;inset:0;background:rgba(4,6,16,.72);display:grid;place-items:center;z-index:8;padding:16px}
#cfipModal[hidden]{display:none}
.m-textarea{width:100%;background:rgba(0,0,0,.3);border:1px solid var(--line);border-radius:10px;padding:11px 13px;color:var(--txt);font-size:13.5px;outline:none;margin-top:10px;font-family:ui-monospace,Menlo,Consolas,monospace;line-height:1.7;resize:vertical}
.m-textarea:focus{border-color:rgba(129,140,248,.7)}
.builder-inline{border-top:1px dashed var(--line);margin-top:14px;padding-top:6px}
.b-group{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:10px 0}
.b-label{color:var(--mut);font-size:12.5px;min-width:40px}
.b-opt{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);border-radius:999px;padding:5px 12px;font-size:12.5px;cursor:pointer;background:rgba(255,255,255,.03)}
.b-opt input{accent-color:#818cf8}
.b-none{color:var(--mut);font-size:12.5px}
.m-input{width:100%;background:rgba(0,0,0,.3);border:1px solid var(--line);border-radius:10px;padding:11px 13px;color:var(--txt);font-size:14px;outline:none;margin-top:10px}
.m-input:focus{border-color:rgba(129,140,248,.7)}
#modal{position:fixed;inset:0;background:rgba(4,6,16,.72);display:grid;place-items:center;z-index:8;padding:16px}
#modal[hidden]{display:none}
.modal-box{background:#141830;border:1px solid rgba(129,140,248,.4);border-radius:18px;max-width:680px;width:100%;max-height:82vh;overflow:auto;padding:20px;box-shadow:0 24px 60px rgba(0,0,0,.55)}
.modal-box h3{font-size:16px;margin-bottom:4px}
.modal-box .m-sub{color:var(--mut);font-size:12px;word-break:break-all;margin-bottom:12px}
.modal-box pre{white-space:pre-wrap;word-break:break-all;background:rgba(0,0,0,.3);border:1px solid var(--line);border-radius:12px;padding:12px;font-size:12px;line-height:1.7;font-family:ui-monospace,Menlo,Consolas,monospace}
.modal-box .m-actions{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}
#toast{position:fixed;left:50%;bottom:26px;transform:translate(-50%,80px);background:#1e2242;border:1px solid rgba(129,140,248,.5);color:#fff;padding:11px 20px;border-radius:12px;font-size:13.5px;box-shadow:0 12px 32px rgba(0,0,0,.5);transition:.25s;z-index:9}
#toast.show{transform:translate(-50%,0)}
footer{color:var(--mut);font-size:12px;text-align:center;margin-top:36px}
@media(max-width:640px){.node{flex-wrap:wrap}.node-meta{flex-direction:row;align-items:center}.node-actions{flex-direction:row}}
</style></head><body><div class="bg"></div><div class="wrap">
<header>
  <div class="logo">N</div>
  <div><h1>Node Hub</h1><div class="sub">节点汇聚面板 · 各服务器推送实时汇总</div></div>
  <div class="sp"></div>
  <span class="pill"><span class="dot"></span>${lastSeen ? "最近推送 " + esc(relTime(lastSeen)) : "暂无推送"}</span>${offlineSet.size ? `<span class="pill" style="border-color:rgba(248,113,113,.6);color:#fca5a5"><span class="dot" style="background:#f87171;box-shadow:0 0 0 4px rgba(248,113,113,.15)"></span>${offlineSet.size} 台已离线</span>` : ""}${staleSet.size ? `<span class="pill" style="border-color:rgba(251,191,36,.55);color:#fcd34d"><span class="dot" style="background:#fbbf24;box-shadow:0 0 0 4px rgba(251,191,36,.15)"></span>${staleSet.size} 台可能离线</span>` : ""}
  <button class="btn ghost" onclick="location.reload()">刷新</button>
  <button class="btn ghost" id="cfipBtn" title="填优选 IP / 优选域名，支持优选的节点自动生成变体链接">优选${(cfip.ips.length + cfip.domains.length) ? " · " + (cfip.ips.length + cfip.domains.length) + " 条" : ""}</button>
  <button class="btn ghost" id="pwBtn">改密码</button>
  <a class="btn ghost" href="/logout" style="text-decoration:none">退出登录</a>
</header>

<section class="stats">
  <div class="stat"><b>${nodes.length}</b><span>节点总数（已去重）</span></div>
  <div class="stat"><b>${sources.length}</b><span>推送服务器</span></div>
  <div class="stat"><b>${totalPushes}</b><span>累计推送次数</span></div>
  <div class="stat"><b>${protos.length}</b><span>协议种类 ${protos.length ? "· " + esc(protos.join(" / ")) : ""}</span></div>
</section>

<section class="hero">
  <h2>总订阅 · 客户端拉这个</h2>
  <div class="sub-row"><label>通用 Base64</label><code>${esc(allSub)}</code><button class="btn primary" data-copy="${esc(allSub)}">复制</button></div>
  <div class="sub-row"><label>Clash / Mihomo</label><code>${esc(allClash)}</code><button class="btn primary" data-copy="${esc(allClash)}">复制</button></div>
</section>


<h2 class="sec">服务器 · 每台一个订阅</h2>
<div class="grid">${srcCards || '<div class="empty">还没有服务器推送过节点</div>'}</div>

<h2 class="sec">全部节点</h2>
<div class="toolbar">
  <div class="search"><span style="color:var(--mut)">⌕</span><input id="q" type="text" placeholder="搜索节点名 / 服务器 / 地址…"></div>
  <select id="srcSel"><option value="">全部服务器</option>${srcOptions}</select>
  <button class="filter-chip on" data-proto-filter="">全部协议</button>${protoOptions}
</div>
<div class="builder-inline">
  <div class="b-group"><span class="b-label">自选订阅</span><span style="color:var(--mut);font-size:12px">勾服务器 / 点标签 / 点类型，取交集生成订阅链接；什么都不选 = 全部节点</span></div>
  <div class="b-group"><span class="b-label">服务器</span>${sources.map(s => `<label class="b-opt"><input type="checkbox" class="b-src" value="${esc(s.source)}">${esc(dispName(s.source))}</label>`).join("") || '<span class="b-none">暂无服务器</span>'}</div>
  <div class="b-group"><span class="b-label">标签</span>${allTags.map(t => `<button class="filter-chip" data-btag="${esc(t)}"># ${esc(t)}</button>`).join("") || '<span class="b-none">还没有标签 — 在服务器卡片的「改名」里加</span>'}</div>
  <div class="b-group"><span class="b-label">类型</span>${protos.map(p => `<button class="filter-chip" data-bproto="${esc(p)}">${esc(p)}</button>`).join("") || '<span class="b-none">暂无节点</span>'}</div>
  <div class="sub-row"><label>通用 Base64</label><code id="bSubUrl"></code><button class="btn primary" id="bCopySub">复制</button></div>
  <div class="sub-row"><label>Clash / Mihomo</label><code id="bClashUrl"></code><button class="btn primary" id="bCopyClash">复制</button></div>
</div>
<div class="nodes" id="nodes">${rows || '<div class="empty">暂无节点，等 VPS / 容器 / 机器人推送</div>'}</div>
<p id="noHit" class="empty" style="display:none">没有符合筛选的节点</p>

<footer>cf-node-hub · Cloudflare Workers + KV · 面板时间均为最后推送时间</footer>
</div>
<div id="modal" hidden><div class="modal-box">
<h3 id="mTitle">节点预览</h3><div class="m-sub" id="mSub"></div>
<pre id="mBody"></pre>
<div class="m-actions"><button class="btn primary" id="mCopyLinks">复制全部节点链接</button><button class="btn ghost" id="mCopySub">复制订阅地址</button><button class="btn ghost" id="mClose">关闭</button></div>
</div></div>
<div id="nameModal" hidden><div class="modal-box">
<h3 id="nTitle">服务器改名</h3>
<div class="m-sub" style="margin-top:8px">当前显示名称</div>
<div id="nCurrent" style="word-break:break-all;background:rgba(0,0,0,.3);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:13px;margin-top:6px">-</div>
<input class="m-input" id="nInput" type="text" maxlength="40" placeholder="输入新的显示名称，如：东京主力机">
<div class="m-sub" style="margin-top:14px">标签（多个用逗号隔开，最多 10 个）</div>
<input class="m-input" id="nTags" type="text" placeholder="如：主力,日本,大带宽">
<div class="m-actions"><button class="btn primary" id="nSave">保存修改</button><button class="btn ghost" id="nReset">恢复默认</button><button class="btn ghost" id="nCancel">关闭</button></div>
<div class="m-sub" style="margin-top:10px;margin-bottom:0">改名和标签一起保存；只改面板显示，推送用的原始名称和订阅地址不变；保存后页面会自动刷新。「恢复默认」只清改名，标签清空请把标签框删空后保存。</div>
</div></div>
<div id="siteModal" hidden><div class="modal-box">
<h3 id="sTitle">服务器网址</h3>
<div class="m-sub" style="margin-top:8px">当前网址</div>
<div id="sCurrent" style="word-break:break-all;background:rgba(0,0,0,.3);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:13px;color:#93c5fd;margin-top:6px">尚未设置</div>
<input class="m-input" id="sInput" type="url" placeholder="输入或修改网址，如 https://example.com/panel">
<div class="m-actions"><button class="btn primary" id="sOpen">打开</button><button class="btn ghost" id="sSave">保存修改</button><button class="btn ghost" id="sClear">清除</button><button class="btn ghost" id="sCancel">关闭</button></div>
<div class="m-sub" style="margin-top:10px;margin-bottom:0">没写 http(s):// 会自动补 https://；改了网址先点“保存修改”，再点“打开”。</div>
<div class="m-sub" style="margin-top:18px">SSHX 链接</div>
<div id="xCurrent" style="word-break:break-all;background:rgba(0,0,0,.3);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:13px;color:#93c5fd;margin-top:6px">尚未收到</div>
<div class="m-sub" id="xTime" style="margin-top:6px"></div>
<div class="m-actions"><button class="btn primary" id="xOpen">打开 SSHX</button></div>
<div class="m-sub" style="margin-top:10px;margin-bottom:0">SSHX 链接由这台机器的脚本自动上报，这里只展示、不能改；脚本重启后链接会变，面板会自动更新成新的。链接等于这台机器的终端钥匙，别外传。</div>
</div></div>
<div id="pwModal" hidden><div class="modal-box">
<h3>修改登录密码</h3>
<input class="m-input" id="pwCur" type="password" placeholder="当前密码（没改过就是 admin，也可填 TOKEN）" autocomplete="current-password">
<input class="m-input" id="pwNew" type="password" placeholder="新密码（4 到 64 位）" autocomplete="new-password">
<input class="m-input" id="pwNew2" type="password" placeholder="再输一次新密码" autocomplete="new-password">
<div class="m-actions"><button class="btn primary" id="pwSave">保存新密码</button><button class="btn ghost" id="pwReset">恢复默认 admin</button><button class="btn ghost" id="pwCancel">关闭</button></div>
<div class="m-sub" style="margin-top:10px;margin-bottom:0">只改面板登录密码，不影响推送和订阅用的 TOKEN；忘了新密码时，用 TOKEN 当密码登录后可再改。</div>
</div></div>
<div id="cfipModal" hidden><div class="modal-box">
<h3>优选 IP / 优选域名</h3>
<div class="m-sub" style="margin-top:8px">优选 IP（一行一个，或直接粘贴测速结果 / 节点链接，自动提取 IP、速度和地区；最多 20 个）</div>
<textarea class="m-textarea" id="cfIps" rows="5" placeholder="104.16.1.1 7.61MB/s&#10;172.67.1.1&#10;也可以把测速表格整段粘进来">${esc(cfip.ips.map(e => e.ip + (e.port ? ":" + e.port : "") + (e.speed ? " " + e.speed : "") + (e.country ? " " + e.country : "")).join("\n"))}</textarea>
<div class="m-sub" style="margin-top:14px">优选域名（一行一个，最多 20 个）</div>
<textarea class="m-textarea" id="cfDomains" rows="3" placeholder="cf.example.com&#10;cdn.example.net">${esc(cfip.domains.join("\n"))}</textarea>
<div class="m-actions"><button class="btn primary" id="cfSave">保存</button><button class="btn ghost" id="cfTidy">整理</button><button class="btn ghost" id="cfClear">清除全部</button><button class="btn ghost" id="cfCancel">关闭</button></div>
<div class="m-sub" style="margin-top:10px;margin-bottom:0">保存后，支持优选的节点（Argo 隧道、走 Cloudflare 的 WS/XHTTP 等）在订阅、节点详情和全部节点列表里，每条优选多生成一个变体链接：只换连接地址，SNI 和 Host 不变。变体名如「服务器名 · 优选IP美国 · 7.61MB/s」「服务器名 · 优选域名」。优选 IP 带非 443 端口时（如 8443）变体自动用那个端口，整理后写成「IP:端口 速度 国家」，可手改。HY2、TUIC、Reality 等直连节点不生成。IP 的归属国家优先从测速数据里取，没有的保存时自动查；整理后每行是「IP 速度 国家」，国家不对可直接改字再保存。</div>
</div></div>
<div id="toast">已复制</div>
<script>
const toast=document.getElementById('toast');let tt;
function showToast(t){toast.textContent=t;toast.classList.add('show');clearTimeout(tt);tt=setTimeout(()=>toast.classList.remove('show'),1600)}
document.addEventListener('click',async e=>{
  const c=e.target.closest('[data-copy]');
  if(c){try{await navigator.clipboard.writeText(c.dataset.copy);showToast('已复制到剪贴板')}catch{showToast('复制失败，请长按/右键复制')}return}
  const d=e.target.closest('[data-del]');
  if(d){
    if(!d.dataset.del){showToast('这个节点缺少 id，无法删除');return}
    if(!confirm('确定删除这个节点？删后它会从所有订阅里消失'))return;
    const r=await fetch('/node?token='+encodeURIComponent(${JSON.stringify(adminToken)})+'&id='+encodeURIComponent(d.dataset.del),{method:'DELETE'});
    if(r.ok){d.closest('.node').remove();showToast('已删除')}else showToast('删除失败 '+r.status);
    return;
  }
  const ds=e.target.closest('[data-del-server]');
  if(ds){
    if(!confirm('确定删除整台服务器「'+ds.dataset.delServer+'」？它的全部节点、心跳、改名、网址、标签都会清掉。机器还活着的话，下次推送会重新出现。'))return;
    const r=await fetch('/server?token='+encodeURIComponent(${JSON.stringify(adminToken)})+'&source='+encodeURIComponent(ds.dataset.delServer),{method:'DELETE'});
    if(r.ok)location.reload();else showToast('删除失败 '+r.status);
    return;
  }
  const f=e.target.closest('[data-proto-filter]');
  if(f){document.querySelectorAll('[data-proto-filter]').forEach(x=>x.classList.toggle('on',x===f));applyFilter()}
});
const SRC_NODES=${JSON.stringify(sourceNodes)};
const SRC_SUB=${JSON.stringify(Object.fromEntries(sources.map(x=>[x.source, base + "/sub/" + encodeURIComponent(x.source) + "?token=" + encodeURIComponent(subToken)])))};
const modal=document.getElementById('modal');let curSrc='';
document.addEventListener('click',e=>{
  const pv=e.target.closest('[data-preview]');if(!pv)return;
  curSrc=pv.dataset.preview;
  document.getElementById('mTitle').textContent=curSrc+' · '+(SRC_NODES[curSrc]||[]).length+' 个节点';
  document.getElementById('mSub').textContent='订阅地址：'+(SRC_SUB[curSrc]||'');
  document.getElementById('mBody').textContent=(SRC_NODES[curSrc]||[]).join('\\n')||'(暂无节点)';
  modal.hidden=false;
});
document.getElementById('mClose').onclick=()=>modal.hidden=true;
modal.addEventListener('click',e=>{if(e.target===modal)modal.hidden=true});
document.getElementById('mCopyLinks').onclick=async()=>{await navigator.clipboard.writeText((SRC_NODES[curSrc]||[]).join('\\n'));showToast('已复制该服务器的全部节点链接')};
document.getElementById('mCopySub').onclick=async()=>{await navigator.clipboard.writeText(SRC_SUB[curSrc]||'');showToast('已复制订阅地址')};
document.addEventListener('click',e=>{
  const rn=e.target.closest('[data-rename]');if(!rn)return;
  renameSrc=rn.dataset.rename;
  const card=rn.closest('.src-card');const h3=card?card.querySelector('.src-title h3'):null;
  const disp=h3&&h3.childNodes[0]?h3.childNodes[0].textContent.trim():renameSrc;
  document.getElementById('nTitle').textContent='服务器改名 · '+renameSrc;
  nCurrent.textContent=disp!==renameSrc?disp+'（原始名称 '+renameSrc+'）':disp;
  nInput.value=rn.dataset.alias||'';
  nTags.value=rn.dataset.tags||'';
  nameModal.hidden=false;setTimeout(()=>nInput.focus(),50);
});
let renameSrc='';
const nameModal=document.getElementById('nameModal'),nInput=document.getElementById('nInput'),nCurrent=document.getElementById('nCurrent'),nTags=document.getElementById('nTags');
async function saveAlias(a){
  const r=await fetch('/alias?token='+encodeURIComponent(${JSON.stringify(adminToken)}),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({source:renameSrc,alias:a})});
  return r.ok;
}
async function saveTags(t){
  const r=await fetch('/tags?token='+encodeURIComponent(${JSON.stringify(adminToken)}),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({source:renameSrc,tags:t})});
  return r.ok;
}
document.getElementById('nSave').onclick=async()=>{const a=await saveAlias(nInput.value.trim());const b=await saveTags(nTags.value.trim());if(a&&b)location.reload();else showToast('保存失败')};
document.getElementById('nReset').onclick=async()=>{if(await saveAlias(''))location.reload();else showToast('改名失败')};
document.getElementById('nCancel').onclick=()=>nameModal.hidden=true;
nameModal.addEventListener('click',e=>{if(e.target===nameModal)nameModal.hidden=true});
let siteBtn=null,siteSrc='';
const siteModal=document.getElementById('siteModal'),sInput=document.getElementById('sInput'),sCurrent=document.getElementById('sCurrent'),sOpen=document.getElementById('sOpen');
function siteNorm(u){u=(u||'').trim();if(u&&!u.startsWith('http://')&&!u.startsWith('https://'))u='https://'+u;return u}
function renderSiteCard(){
  const site=siteBtn?(siteBtn.dataset.site||''):'';
  sCurrent.textContent=site||'尚未设置';
  sOpen.disabled=!site;sOpen.style.opacity=site?'1':'.45';sOpen.style.pointerEvents=site?'auto':'none';
  renderSshx();
}
async function saveSite(u){
  const r=await fetch('/site?token='+encodeURIComponent(${JSON.stringify(adminToken)}),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({source:siteSrc,url:u})});
  if(!r.ok){showToast('保存失败 '+r.status);return null}
  return (await r.json()).url||'';
}
document.addEventListener('click',e=>{
  const sb=e.target.closest('[data-site-btn]');if(!sb)return;
  siteBtn=sb;siteSrc=sb.dataset.siteBtn;
  document.getElementById('sTitle').textContent='服务器网址 · '+siteSrc;
  sInput.value=sb.dataset.site||'';
  renderSiteCard();siteModal.hidden=false;setTimeout(()=>sInput.focus(),50);
});
sOpen.onclick=()=>{const u=siteNorm(sInput.value)||(siteBtn?siteBtn.dataset.site||'':'');if(u)window.open(u,'_blank','noopener')};
const xCurrent=document.getElementById('xCurrent'),xTime=document.getElementById('xTime'),xOpen=document.getElementById('xOpen');
function renderSshx(){
  const u=siteBtn?(siteBtn.dataset.sshx||''):'';
  const ts=siteBtn?parseInt(siteBtn.dataset.sshxTs||'0',10):0;
  xCurrent.textContent=u||'尚未收到';
  xTime.textContent=u&&ts?('收到时间：'+new Date(ts).toLocaleString('zh-CN',{hour12:false})+' · '+((Math.floor((Date.now()-ts)/60000)<1)?'刚刚':Math.floor((Date.now()-ts)/60000)+' 分钟前')):'';
  xOpen.disabled=!u;xOpen.style.opacity=u?'1':'.45';xOpen.style.pointerEvents=u?'auto':'none';
}
xOpen.onclick=()=>{const u=siteBtn?(siteBtn.dataset.sshx||''):'';if(u)window.open(u,'_blank','noopener')};
document.getElementById('sSave').onclick=async()=>{
  const u=await saveSite(sInput.value.trim());if(u===null)return;
  sInput.value=u;
  if(siteBtn){siteBtn.dataset.site=u;siteBtn.textContent=u?'服务器网址':'设置网址'}
  renderSiteCard();showToast(u?'已保存':'已清除');
};
document.getElementById('sClear').onclick=async()=>{
  const u=await saveSite('');if(u===null)return;
  sInput.value='';if(siteBtn){siteBtn.dataset.site='';siteBtn.textContent='设置网址'}
  renderSiteCard();showToast('已清除服务器网址');
};
document.getElementById('sCancel').onclick=()=>siteModal.hidden=true;
siteModal.addEventListener('click',e=>{if(e.target===siteModal)siteModal.hidden=true});
const pwModal=document.getElementById('pwModal'),pwCur=document.getElementById('pwCur'),pwNew=document.getElementById('pwNew'),pwNew2=document.getElementById('pwNew2');
document.getElementById('pwBtn').onclick=()=>{pwCur.value='';pwNew.value='';pwNew2.value='';pwModal.hidden=false;setTimeout(()=>pwCur.focus(),50)};
document.getElementById('pwCancel').onclick=()=>pwModal.hidden=true;
pwModal.addEventListener('click',e=>{if(e.target===pwModal)pwModal.hidden=true});
async function postPassword(body){
  const r=await fetch('/password?token='+encodeURIComponent(${JSON.stringify(adminToken)}),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json().catch(()=>({}));
  if(!r.ok||!j.ok)throw new Error(j.error||('失败 '+r.status));
  return j;
}
document.getElementById('pwSave').onclick=async()=>{
  if(pwNew.value!==pwNew2.value){showToast('两次输入的新密码不一致');return}
  try{await postPassword({current:pwCur.value,next:pwNew.value});pwModal.hidden=true;showToast('密码已修改，下次登录用新密码')}
  catch(e){showToast(e.message)}
};
document.getElementById('pwReset').onclick=async()=>{
  try{await postPassword({current:pwCur.value,reset:true});pwModal.hidden=true;showToast('已恢复默认密码 admin')}
  catch(e){showToast(e.message)}
};
const cfipModal=document.getElementById('cfipModal'),cfIps=document.getElementById('cfIps'),cfDomains=document.getElementById('cfDomains');
document.getElementById('cfipBtn').onclick=()=>{cfipModal.hidden=false;setTimeout(()=>cfIps.focus(),50)};
document.getElementById('cfCancel').onclick=()=>cfipModal.hidden=true;
cfipModal.addEventListener('click',e=>{if(e.target===cfipModal)cfipModal.hidden=true});
async function postCfip(ips,domains,preview){
  const r=await fetch('/cfip?token='+encodeURIComponent(${JSON.stringify(adminToken)}),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ips,domains,preview:!!preview})});
  const j=await r.json().catch(()=>({}));
  if(!r.ok||!j.ok)throw new Error(j.error||('保存失败 '+r.status));
  return j;
}
document.getElementById('cfTidy').onclick=async()=>{
  try{
    const j=await postCfip(cfIps.value,cfDomains.value,true);
    cfIps.value=j.ips.map(e=>e.ip+(e.port?':'+e.port:'')+(e.speed?' '+e.speed:'')+(e.country?' '+e.country:'')).join('\\n');
    cfDomains.value=j.domains.join('\\n');
    showToast('已整理：'+j.ips.length+' 个优选 IP，'+j.domains.length+' 个优选域名，确认后点保存');
  }catch(e){showToast(e.message)}
};
document.getElementById('cfSave').onclick=async()=>{
  try{const j=await postCfip(cfIps.value,cfDomains.value);showToast('已保存：'+j.ips.length+' 个优选 IP，'+j.domains.length+' 个优选域名');setTimeout(()=>location.reload(),600)}
  catch(e){showToast(e.message)}
};
document.getElementById('cfClear').onclick=async()=>{
  try{await postCfip('','');location.reload()}catch(e){showToast(e.message)}
};
const bSel={tags:new Set(),protos:new Set()};
function buildSubUrl(kind){
  const srcs=[...document.querySelectorAll('.b-src:checked')].map(x=>x.value);
  const qs=new URLSearchParams({token:${JSON.stringify(subToken)}});
  if(srcs.length)qs.set('src',srcs.join(','));
  if(bSel.tags.size)qs.set('tag',[...bSel.tags].join(','));
  if(bSel.protos.size)qs.set('proto',[...bSel.protos].join(','));
  return location.origin+'/'+kind+'?'+qs.toString();
}
function refreshBuilder(){
  const a=document.getElementById('bSubUrl'),b=document.getElementById('bClashUrl');
  if(a)a.textContent=buildSubUrl('sub');if(b)b.textContent=buildSubUrl('clash');
}
document.addEventListener('click',e=>{
  const bt=e.target.closest('[data-btag]');
  if(bt){bt.classList.toggle('on');if(bt.classList.contains('on'))bSel.tags.add(bt.dataset.btag);else bSel.tags.delete(bt.dataset.btag);refreshBuilder();return}
  const bp=e.target.closest('[data-bproto]');
  if(bp){bp.classList.toggle('on');if(bp.classList.contains('on'))bSel.protos.add(bp.dataset.bproto);else bSel.protos.delete(bp.dataset.bproto);refreshBuilder();return}
});
document.addEventListener('change',e=>{if(e.target.classList&&e.target.classList.contains('b-src'))refreshBuilder()});
const bcS=document.getElementById('bCopySub'),bcC=document.getElementById('bCopyClash');
if(bcS)bcS.onclick=async()=>{await navigator.clipboard.writeText(buildSubUrl('sub'));showToast('已复制自选通用订阅')};
if(bcC)bcC.onclick=async()=>{await navigator.clipboard.writeText(buildSubUrl('clash'));showToast('已复制自选 Clash 订阅')};
refreshBuilder();
const q=document.getElementById('q'),srcSel=document.getElementById('srcSel');
function applyFilter(){
  const kw=q.value.trim().toLowerCase(),src=srcSel.value;
  const pf=(document.querySelector('[data-proto-filter].on')||{}).dataset?.protoFilter||'';
  let hit=0;
  document.querySelectorAll('.node').forEach(el=>{
    const ok=(!kw||el.dataset.search.includes(kw))&&(!src||el.dataset.source===src)&&(!pf||el.dataset.proto===pf);
    el.classList.toggle('hide',!ok);if(ok)hit++;
  });
  document.getElementById('noHit').style.display=hit?'none':'block';
}
q.addEventListener('input',applyFilter);srcSel.addEventListener('change',applyFilter);
</script></body></html>`;
}


export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;

    if (!env.NODE_KV) return new Response("NODE_KV binding missing", { status: 500 });

    // 推送
    if (path === "/push" && req.method === "POST") {
      if (!checkAuth(req, url, env, "push")) return new Response("unauthorized", { status: 401 });
      const text = await req.text();
      let source = url.searchParams.get("source") || req.headers.get("X-Source") || "";
      let links = [];
      let report = null;
      try {
        const j = JSON.parse(text);
        source = j.source || source;
        links = extractLinks([].concat(j.links || j.link || []).join("\n"));
        if (j.status || j.note) report = { status: String(j.status || "note").slice(0, 20), note: String(j.note || "").slice(0, 200) };
      } catch { links = extractLinks(text); }
      source = sanitizeSource(source);
      const now = Date.now();
      // 归属地：Cloudflare 在每个请求上附带来源 IP 的国家/城市，存进心跳，节点名后面带上
      const cfLoc = (req.cf && req.cf.country && req.cf.country !== "XX" && req.cf.country !== "T1")
        ? { country: req.cf.country, city: req.cf.city || "" } : null;
      if (!links.length) {
        // 状态上报：没找到节点文件 / 文件里没节点时，客户端会带 status+note 推一次，面板上要留痕并保活
        if (report) {
          const hbKey = "hb:" + source;
          let hb = { source, lastSeen: now, pushes: 0, nodeIds: [], counts: {} };
          const hbRaw = await env.NODE_KV.get(hbKey);
          if (hbRaw) { try { hb = JSON.parse(hbRaw); } catch {} }
          hb.lastSeen = now; hb.pushes = (hb.pushes || 0) + 1;
          hb.lastStatus = report.status; hb.lastNote = report.note; hb.statusAt = now;
          if (cfLoc) hb.loc = cfLoc;
          await env.NODE_KV.put(hbKey, JSON.stringify(hb));
          return Response.json({ ok: true, source, reported: report.status, added: 0, updated: 0, skipped_unchanged: 0, kv_writes: 1, total_received: 0 });
        }
        return Response.json({ ok: false, error: "no valid node link found" }, { status: 400 });
      }
      let added = 0, updated = 0, skipped = 0;
      const ids = [];
      for (const link of links) {
        const id = await sha256(link);
        ids.push(id);
        const key = "node:" + id;
        const oldRaw = await env.NODE_KV.get(key);
        if (!oldRaw) {
          await env.NODE_KV.put(key, JSON.stringify({ id, link, source, firstSeen: now, lastSeen: now, count: 1 })); added++;
        } else {
          const old = JSON.parse(oldRaw);
          if (old.source !== source) { // 节点换了归属才值得写一次
            old.source = source; old.lastSeen = now; old.count = (old.count || 1) + 1;
            await env.NODE_KV.put(key, JSON.stringify(old)); updated++;
          } else skipped++; // 没变化：不写 KV，靠下面的心跳记录时间和次数
        }
      }
      // 全量快照语义：每次推送就是这台机器当前的全部节点；它名下这次没推上来的旧链接一律清掉
      // （改端口/换配置后旧链接不会再和新链接并存；状态上报走上面的分支，不会触发清理）
      let pruned = 0;
      const idSet = new Set(ids);
      for (const nd of await listNodes(env)) {
        if (nd.source === source && !idSet.has(nd.id)) { await env.NODE_KV.delete("node:" + nd.id); pruned++; }
      }
      // 心跳汇总：每次推送只写这 1 条，面板的最后推送时间/次数从这里合并
      const hbKey = "hb:" + source;
      let hb = { source, lastSeen: now, pushes: 0, nodeIds: [], counts: {} };
      const hbRaw = await env.NODE_KV.get(hbKey);
      if (hbRaw) { try { hb = JSON.parse(hbRaw); } catch {} }
      hb.lastSeen = now; hb.pushes = (hb.pushes || 0) + 1; hb.nodeIds = ids;
      hb.lastStatus = "ok"; hb.lastNote = ""; hb.statusAt = now;
      if (cfLoc) hb.loc = cfLoc;
      hb.counts = hb.counts || {};
      for (const id of ids) hb.counts[id] = (hb.counts[id] || 0) + 1;
      await env.NODE_KV.put(hbKey, JSON.stringify(hb));
      return Response.json({ ok: true, source, added, updated, pruned, skipped_unchanged: skipped, kv_writes: added + updated + pruned + 1, total_received: links.length });
    }

    // 订阅：/sub  /sub/<source>  /clash  /clash/<source>
    const subMatch = path.match(/^\/(sub|clash|links)(?:\/(.+))?$/);
    if (subMatch && req.method === "GET") {
      if (!checkAuth(req, url, env, "sub")) return new Response("unauthorized", { status: 401 });
      let nodes = await listNodes(env);
      if (subMatch[2]) {
        const src = sanitizeSource(decodeURIComponent(subMatch[2]));
        nodes = nodes.filter(n => n.source === src);
      }
      // 自选订阅筛选（与路径里的单台筛选叠加，取交集）：?src=a,b &tag=x,y &proto=vless,ss
      const qSrc = (url.searchParams.get("src") || "").split(",").map(s => sanitizeSource(s.trim())).filter(s => s && s !== "unknown");
      if (qSrc.length) { const set = new Set(qSrc); nodes = nodes.filter(n => set.has(n.source)); }
      const qTag = (url.searchParams.get("tag") || "").split(/[,，]/).map(s => s.trim()).filter(Boolean);
      if (qTag.length) {
        const tm = await listTags(env);
        const okSrc = new Set(Object.entries(tm).filter(([, ts]) => ts.some(t => qTag.includes(t))).map(([s]) => s));
        nodes = nodes.filter(n => okSrc.has(n.source));
      }
      const qProto = (url.searchParams.get("proto") || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
      if (qProto.length) { const set = new Set(qProto); nodes = nodes.filter(n => set.has(protoOf(n.link))); }
      // 所有订阅输出（总订阅 / 自选订阅 / 单台订阅）：每个节点的名字统一改成它所属服务器的显示名（改过名用改名，没改用原始名）+ IP 归属地；
      // 支持优选的节点再按面板里填的优选 IP / 域名展开变体链接
      const amap = await listAliases(env);
      const hbMap = await listHeartbeats(env);
      const baseOf = s => (amap[s] || "").trim() || s;
      const dispOf = s => baseOf(s) + locSuffix((hbMap[s] || {}).loc);
      const cfip = await loadCfip(env);
      const expanded = expandCfip(nodes, cfip, dispOf, baseOf);
      if (subMatch[1] === "clash") {
        // Clash 里代理名不能重复：同名第 2 个起加 -2、-3 序号；通用订阅和节点详情不加，全同名
        const seenCount = {};
        nodes = expanded.map(e => {
          seenCount[e.name] = (seenCount[e.name] || 0) + 1;
          return { ...e.node, link: renameLink(e.link, seenCount[e.name] > 1 ? e.name + "-" + seenCount[e.name] : e.name) };
        });
      } else {
        nodes = expanded.map(e => ({ ...e.node, link: renameLink(e.link, e.name) }));
      }
      if (subMatch[1] === "clash") return new Response(toClash(nodes), { headers: { "Content-Type": "text/yaml; charset=utf-8", "Content-Disposition": 'inline; filename="clash.yaml"' } });
      if (subMatch[1] === "links") return new Response(nodes.map(n => n.link).join("\n") + (nodes.length ? "\n" : ""), { headers: { "Content-Type": "text/plain; charset=utf-8" } });
      const body = nodes.map(n => n.link).join("\n");
      return new Response(b64encode(body), { headers: { "Content-Type": "text/plain; charset=utf-8", "Profile-Update-Interval": "24" } });
    }

    // 面板密码登录：POST /login 校验密码（=TOKEN）后发会话 Cookie；GET /logout 清除
    if (path === "/login" && req.method === "POST") {
      const form = await req.formData().catch(() => null);
      const pw = form ? String(form.get("password") || "") : "";
      if (await passwordMatches(env, pw)) {
        const sv = await sessionValue(env);
        return new Response(null, { status: 302, headers: { "Location": "/", "Set-Cookie": `hub_auth=${sv}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000` } });
      }
      return new Response(null, { status: 302, headers: { "Location": "/?e=1" } });
    }
    // 修改面板登录密码：POST /password {current, next} 改密；{current, reset:true} 恢复默认 admin
    if (path === "/password" && req.method === "POST") {
      if (!checkAuth(req, url, env, "admin") && !(await hasSession(req, env))) return new Response("unauthorized", { status: 401 });
      let j = {};
      try { j = await req.json(); } catch { return Response.json({ ok: false, error: "bad json" }, { status: 400 }); }
      if (!(await passwordMatches(env, String(j.current || "")))) return Response.json({ ok: false, error: "当前密码不对" }, { status: 403 });
      if (j.reset) {
        await env.NODE_KV.delete("cfg:password");
        return Response.json({ ok: true, reset: true });
      }
      const next = String(j.next || "");
      if (next.length < 4 || next.length > 64) return Response.json({ ok: false, error: "新密码长度要在 4 到 64 位之间" }, { status: 400 });
      await env.NODE_KV.put("cfg:password", JSON.stringify({ hash: await sha256(next), updatedAt: Date.now() }));
      return Response.json({ ok: true });
    }
    if (path === "/logout" && req.method === "GET") {
      return new Response(null, { status: 302, headers: { "Location": "/", "Set-Cookie": "hub_auth=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" } });
    }

    // 面板 + API（带 token 或登录 Cookie 都能进；都没有就给登录页）
    if ((path === "/" || path === "/admin") && req.method === "GET") {
      if (!checkAuth(req, url, env, "admin") && !(await hasSession(req, env))) return new Response(loginHTML(url.searchParams.get("e")), { headers: { "Content-Type": "text/html; charset=utf-8" } });
      const nodes = await listNodes(env);
      const hbs = await listHeartbeats(env);
      const map = {};
      for (const n of nodes) {
        if (!map[n.source]) map[n.source] = { source: n.source, count: 0, lastSeen: 0 };
        map[n.source].count++; map[n.source].lastSeen = Math.max(map[n.source].lastSeen, n.lastSeen);
      }
      for (const src of Object.keys(map)) if (hbs[src]) map[src].lastSeen = hbs[src].lastSeen;
      // 只有状态上报、没有任何节点的机器也要出卡片（0 节点 + 状态说明）
      for (const src of Object.keys(hbs)) if (!map[src]) map[src] = { source: src, count: 0, lastSeen: hbs[src].lastSeen };
      const aliases = await listAliases(env);
      const sites = await listSites(env);
      const sshxs = await listSshx(env);
      const tagsMap = await listTags(env);
      const cfip = await loadCfip(env);
      return new Response(panelHTML(nodes, Object.values(map).sort((a, b) => b.lastSeen - a.lastSeen), url, env, hbs, aliases, sites, sshxs, tagsMap, cfip), { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
    if (path === "/api/nodes" && req.method === "GET") {
      if (!checkAuth(req, url, env, "admin")) return new Response("unauthorized", { status: 401 });
      return Response.json(await listNodes(env));
    }

    // 删除单个节点：DELETE /node?token=ADMIN&link=... 或 id=...
    if (path === "/node" && req.method === "DELETE") {
      if (!checkAuth(req, url, env, "admin")) return new Response("unauthorized", { status: 401 });
      const link = url.searchParams.get("link");
      const id = url.searchParams.get("id") || (link ? await sha256(link) : null);
      if (!id) return Response.json({ ok: false, error: "need id or link" }, { status: 400 });
      await env.NODE_KV.delete("node:" + id);
      return Response.json({ ok: true });
    }

    // 设置服务器显示名称：POST /alias {source, alias}，alias 为空 = 恢复默认
    if (path === "/alias" && req.method === "POST") {
      if (!checkAuth(req, url, env, "admin")) return new Response("unauthorized", { status: 401 });
      let source = "", alias = "";
      try { const j = await req.json(); source = sanitizeSource(j.source); alias = String(j.alias || "").trim().slice(0, 40); }
      catch { return Response.json({ ok: false, error: "bad json" }, { status: 400 }); }
      if (!source || source === "unknown") return Response.json({ ok: false, error: "need source" }, { status: 400 });
      if (alias) await env.NODE_KV.put("alias:" + source, JSON.stringify({ source, alias }));
      else await env.NODE_KV.delete("alias:" + source);
      return Response.json({ ok: true, source, alias });
    }

    // 设置服务器标签：POST /tags {source, tags}，tags 可为逗号分隔字符串或数组，空 = 清除
    if (path === "/tags" && req.method === "POST") {
      if (!checkAuth(req, url, env, "admin")) return new Response("unauthorized", { status: 401 });
      let source = "", tags = [];
      try {
        const j = await req.json();
        source = sanitizeSource(j.source);
        const raw = Array.isArray(j.tags) ? j.tags.join(",") : String(j.tags || "");
        tags = [...new Set(raw.split(/[,，、\s]+/).map(t => t.trim().slice(0, 20)).filter(Boolean))].slice(0, 10);
      } catch { return Response.json({ ok: false, error: "bad json" }, { status: 400 }); }
      if (!source || source === "unknown") return Response.json({ ok: false, error: "need source" }, { status: 400 });
      if (tags.length) await env.NODE_KV.put("tags:" + source, JSON.stringify({ source, tags }));
      else await env.NODE_KV.delete("tags:" + source);
      return Response.json({ ok: true, source, tags });
    }
    // 删除整台服务器：DELETE /server?source=X — 清掉它的全部节点 + 心跳/改名/网址/标签/sshx 记录
    if (path === "/server" && req.method === "DELETE") {
      if (!checkAuth(req, url, env, "admin")) return new Response("unauthorized", { status: 401 });
      const source = sanitizeSource(url.searchParams.get("source") || "");
      if (!source || source === "unknown") return Response.json({ ok: false, error: "need source" }, { status: 400 });
      const all = await listNodes(env);
      let n = 0;
      for (const nd of all) if (nd.source === source) { await env.NODE_KV.delete("node:" + nd.id); n++; }
      for (const p of ["hb:", "alias:", "site:", "tags:", "sshx:"]) await env.NODE_KV.delete(p + source);
      return Response.json({ ok: true, source, deleted: n });
    }
    // 设置服务器网址：POST /site {source, url}，url 为空 = 清除；没写协议自动补 https://
    if (path === "/site" && req.method === "POST") {
      if (!checkAuth(req, url, env, "admin")) return new Response("unauthorized", { status: 401 });
      let source = "", siteUrl = "";
      try {
        const j = await req.json();
        source = sanitizeSource(j.source);
        siteUrl = String(j.url || "").trim().slice(0, 500);
      } catch { return Response.json({ ok: false, error: "bad json" }, { status: 400 }); }
      if (!source || source === "unknown") return Response.json({ ok: false, error: "need source" }, { status: 400 });
      if (siteUrl) {
        if (!/^https?:\/\//i.test(siteUrl)) siteUrl = "https://" + siteUrl;
        try { new URL(siteUrl); } catch { return Response.json({ ok: false, error: "bad url" }, { status: 400 }); }
        await env.NODE_KV.put("site:" + source, JSON.stringify({ source, url: siteUrl }));
      } else await env.NODE_KV.delete("site:" + source);
      return Response.json({ ok: true, source, url: siteUrl });
    }

    // 接收 sshx 链接上报：POST /sshx {source, url}（push 令牌鉴权，和 /push 一样），url 为空 = 清除；只收 https://sshx.io 的链接
    if (path === "/sshx" && req.method === "POST") {
      if (!checkAuth(req, url, env, "push")) return new Response("unauthorized", { status: 401 });
      let source = "", sshxUrl = "";
      try {
        const j = await req.json();
        source = sanitizeSource(j.source);
        sshxUrl = String(j.url || "").trim().slice(0, 1000);
      } catch { return Response.json({ ok: false, error: "bad json" }, { status: 400 }); }
      if (!source || source === "unknown") return Response.json({ ok: false, error: "need source" }, { status: 400 });
      if (sshxUrl) {
        let u;
        try { u = new URL(sshxUrl); } catch { return Response.json({ ok: false, error: "bad url" }, { status: 400 }); }
        if (u.protocol !== "https:" || u.hostname !== "sshx.io") return Response.json({ ok: false, error: "url must be https://sshx.io/..." }, { status: 400 });
        await env.NODE_KV.put("sshx:" + source, JSON.stringify({ source, url: sshxUrl, ts: Date.now() }));
      } else await env.NODE_KV.delete("sshx:" + source);
      return Response.json({ ok: true, source, url: sshxUrl });
    }

    // 设置优选 IP / 优选域名：POST /cfip {ips, domains}，ips 可为一行一个、"IP 速度"或整段测速结果；两者都空 = 清除
    if (path === "/cfip" && req.method === "POST") {
      if (!checkAuth(req, url, env, "admin") && !(await hasSession(req, env))) return new Response("unauthorized", { status: 401 });
      let j = {};
      try { j = await req.json(); } catch { return Response.json({ ok: false, error: "bad json" }, { status: 400 }); }
      const ipsText = Array.isArray(j.ips) ? j.ips.join("\n") : String(j.ips || "");
      const domainsText = Array.isArray(j.domains) ? j.domains.join("\n") : String(j.domains || "");
      const ips = parseCfipIps(ipsText);
      if (ipsText.trim() && !ips.length) return Response.json({ ok: false, error: "没从输入里识别出 IP，请检查格式" }, { status: 400 });
      if (ips.length > 20) return Response.json({ ok: false, error: `识别出 ${ips.length} 个 IP，最多保留 20 个，请删减后再保存` }, { status: 400 });
      const domains = [...new Set(domainsText.split(/[\r\n,，\s]+/).map(s => s.trim().toLowerCase()).filter(Boolean))];
      const badDomain = domains.find(d => !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d));
      if (badDomain) return Response.json({ ok: false, error: "域名格式不对：" + badDomain }, { status: 400 });
      if (domains.length > 20) return Response.json({ ok: false, error: `填了 ${domains.length} 个域名，最多 20 个` }, { status: 400 });
      // 归属国家：测速数据里没带的，先复用旧配置，再在线查（查不到就留空，名字里不带国家）
      const old = await loadCfip(env);
      const oldCountry = Object.fromEntries(old.ips.map(e => [e.ip, e.country || ""]));
      await Promise.all(ips.map(async e => {
        if (e.country) return;
        if (oldCountry[e.ip]) { e.country = oldCountry[e.ip]; return; }
        try {
          const r = await fetch("https://ipwho.is/" + e.ip, { signal: AbortSignal.timeout(3000) });
          const g = await r.json();
          if (g && g.country_code) e.country = COUNTRY_ZH[g.country_code] || g.country_code;
        } catch {}
      }));
      const sortedIps = sortCfipIps(ips); // 国家补齐后再排一次，存的和返回的顺序都对
      if (j.preview) return Response.json({ ok: true, preview: true, ips: sortedIps, domains }); // 整理预览：只解析不存
      if (!sortedIps.length && !domains.length) await env.NODE_KV.delete("cfg:cfip");
      else await env.NODE_KV.put("cfg:cfip", JSON.stringify({ ips: sortedIps, domains, updatedAt: Date.now() }));
      return Response.json({ ok: true, ips: sortedIps, domains });
    }

    if (path === "/health") return Response.json({ ok: true, time: new Date().toISOString() });
    return new Response("cf-node-hub: POST /push | GET /sub | GET /clash | GET / (panel)", { status: 404 });
  }
};
