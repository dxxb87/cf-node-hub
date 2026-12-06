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
  return new Date(ts).toLocaleString("zh-CN", { hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
const PROTO_COLORS = { vless: "#6366f1", vmess: "#8b5cf6", trojan: "#ec4899", ss: "#0ea5e9", ssr: "#06b6d4", hysteria2: "#f59e0b", tuic: "#10b981", wireguard: "#64748b" };

function panelHTML(nodes, sources, url, env, hbs = {}, aliases = {}, sites = {}) {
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
  for (const n of nodes) {
    (sourceProtos[n.source] = sourceProtos[n.source] || new Set()).add(protoOf(n.link));
    (sourceNodes[n.source] = sourceNodes[n.source] || []).push(n.link);
  }

  const nowMs = Date.now();
  const dispName = src => (aliases[src] || "").trim() || src;
  const levelOf = src => { const s0 = sources.find(x => x.source === src); if (!s0) return 0; const age = nowMs - s0.lastSeen; return age > OFFLINE_MS ? 2 : age > STALE_MS ? 1 : 0; };
  const staleSet = new Set(sources.filter(x => nowMs - x.lastSeen > STALE_MS && nowMs - x.lastSeen <= OFFLINE_MS).map(x => x.source));
  const offlineSet = new Set(sources.filter(x => nowMs - x.lastSeen > OFFLINE_MS).map(x => x.source));
  const srcCards = sources.map(s => {
    const stale = staleSet.has(s.source);
    const offline = offlineSet.has(s.source);
    const disp = dispName(s.source);
    const subUrl = `${base}/sub/${encodeURIComponent(s.source)}?token=${encodeURIComponent(subToken)}`;
    const clashUrl = `${base}/clash/${encodeURIComponent(s.source)}?token=${encodeURIComponent(subToken)}`;
    const linksUrl = `${base}/links/${encodeURIComponent(s.source)}?token=${encodeURIComponent(subToken)}`;
    const chips = [...(sourceProtos[s.source] || [])].map(p => `<span class="chip" style="--c:${PROTO_COLORS[p] || "#64748b"}">${esc(p)}</span>`).join("");
    return `<article class="src-card">
      <div class="src-head"><div class="avatar">${esc(disp.slice(0, 1).toUpperCase())}</div>
      <div class="src-title"><h3>${esc(disp)}${disp !== s.source ? ` <small style="color:var(--mut);font-size:11.5px;font-weight:400">${esc(s.source)}</small>` : ""}</h3><p><span class="dot"${offline ? ' style="background:#f87171;box-shadow:0 0 0 4px rgba(248,113,113,.15)"' : stale ? ' style="background:#fbbf24;box-shadow:0 0 0 4px rgba(251,191,36,.15)"' : ""}></span>最后推送 ${esc(relTime(s.lastSeen))} · ${esc(fmtTime(s.lastSeen))}</p>${offline ? '<p class="offline-badge">已离线 · 已超过 12 个周期未推送</p>' : stale ? '<p class="stale-badge">可能离线 · 已超过 3 个周期未推送</p>' : ""}</div>
      <div class="src-count"><strong>${s.count}</strong><span>节点</span></div></div>
      <div class="chips">${chips}</div>
      <div class="src-actions">
        <button class="btn primary" data-copy="${esc(subUrl)}" title="点击复制这台服务器的通用订阅地址">通用订阅</button>
        <button class="btn ghost" data-copy="${esc(clashUrl)}" title="点击复制这台服务器的 Clash 订阅地址">Clash订阅</button>
        <a class="btn primary" href="${esc(linksUrl)}" target="_blank" rel="noopener">节点详情</a>
        <button class="btn ghost" data-rename="${esc(s.source)}" data-alias="${esc(aliases[s.source] || "")}">改名</button>
        <button class="btn primary" data-site-btn="${esc(s.source)}" data-site="${esc(sites[s.source] || "")}" title="点击弹出卡片：查看、修改网址，或直接打开">${sites[s.source] ? "服务器网址" : "设置网址"}</button>
      </div></article>`;
  }).join("");

  const rows = nodes.map(n => {
    const p = protoOf(n.link);
    const name = nodeName(n.link) || "(无备注)";
    const ep = endpointOf(n.link);
    return `<article class="node" data-source="${esc(n.source)}" data-proto="${esc(p)}" data-search="${esc((name + " " + n.source + " " + dispName(n.source) + " " + ep + " " + p).toLowerCase())}">
      <span class="badge" style="--c:${PROTO_COLORS[p] || "#64748b"}">${esc(p)}</span>
      <div class="node-main"><h4>${esc(name)}</h4><p>${ep ? esc(ep) + " · " : ""}<span class="mono">${esc(n.link.slice(0, 72))}${n.link.length > 72 ? "…" : ""}</span></p></div>
      <div class="node-meta"><span class="src-tag">${esc(dispName(n.source))}${offlineSet.has(n.source) ? ' <span class="offline-tag">已离线</span>' : staleSet.has(n.source) ? ' <span class="stale-tag">可能离线</span>' : ""}</span><time title="${esc(fmtTime(n.firstSeen))} 首次">${esc(relTime(n.lastSeen))}</time><span class="push-n">推 ${n.count || 1} 次</span></div>
      <div class="node-actions">
        <button class="icon-btn" title="复制节点链接" data-copy="${esc(n.link)}">复制</button>
        <button class="icon-btn danger" title="删除这个节点" data-del="${esc(n.id || "")}">删除</button>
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
<div class="m-actions"><button class="btn primary" id="nSave">保存修改</button><button class="btn ghost" id="nReset">恢复默认</button><button class="btn ghost" id="nCancel">关闭</button></div>
<div class="m-sub" style="margin-top:10px;margin-bottom:0">只改面板显示名称，推送用的原始名称和订阅地址不变；保存后页面会自动刷新。</div>
</div></div>
<div id="siteModal" hidden><div class="modal-box">
<h3 id="sTitle">服务器网址</h3>
<div class="m-sub" style="margin-top:8px">当前网址</div>
<div id="sCurrent" style="word-break:break-all;background:rgba(0,0,0,.3);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:13px;color:#93c5fd;margin-top:6px">尚未设置</div>
<input class="m-input" id="sInput" type="url" placeholder="输入或修改网址，如 https://example.com/panel">
<div class="m-actions"><button class="btn primary" id="sOpen">打开</button><button class="btn ghost" id="sSave">保存修改</button><button class="btn ghost" id="sClear">清除</button><button class="btn ghost" id="sCancel">关闭</button></div>
<div class="m-sub" style="margin-top:10px;margin-bottom:0">没写 http(s):// 会自动补 https://；改了网址先点“保存修改”，再点“打开”。</div>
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
  nameModal.hidden=false;setTimeout(()=>nInput.focus(),50);
});
let renameSrc='';
const nameModal=document.getElementById('nameModal'),nInput=document.getElementById('nInput'),nCurrent=document.getElementById('nCurrent');
async function saveAlias(a){
  const r=await fetch('/alias?token='+encodeURIComponent(${JSON.stringify(adminToken)}),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({source:renameSrc,alias:a})});
  return r.ok;
}
document.getElementById('nSave').onclick=async()=>{if(await saveAlias(nInput.value.trim()))location.reload();else showToast('改名失败')};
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
      try {
        const j = JSON.parse(text);
        source = j.source || source;
        links = extractLinks([].concat(j.links || j.link || []).join("\n"));
      } catch { links = extractLinks(text); }
      source = sanitizeSource(source);
      if (!links.length) return Response.json({ ok: false, error: "no valid node link found" }, { status: 400 });
      const now = Date.now();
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
      // 心跳汇总：每次推送只写这 1 条，面板的最后推送时间/次数从这里合并
      const hbKey = "hb:" + source;
      let hb = { source, lastSeen: now, pushes: 0, nodeIds: [], counts: {} };
      const hbRaw = await env.NODE_KV.get(hbKey);
      if (hbRaw) { try { hb = JSON.parse(hbRaw); } catch {} }
      hb.lastSeen = now; hb.pushes = (hb.pushes || 0) + 1; hb.nodeIds = ids;
      hb.counts = hb.counts || {};
      for (const id of ids) hb.counts[id] = (hb.counts[id] || 0) + 1;
      await env.NODE_KV.put(hbKey, JSON.stringify(hb));
      return Response.json({ ok: true, source, added, updated, skipped_unchanged: skipped, kv_writes: added + updated + 1, total_received: links.length });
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
      if (subMatch[1] === "clash") return new Response(toClash(nodes), { headers: { "Content-Type": "text/yaml; charset=utf-8", "Content-Disposition": 'inline; filename="clash.yaml"' } });
      if (subMatch[1] === "links") return new Response(nodes.map(n => n.link).join("\n") + (nodes.length ? "\n" : ""), { headers: { "Content-Type": "text/plain; charset=utf-8" } });
      const body = nodes.map(n => n.link).join("\n");
      return new Response(b64encode(body), { headers: { "Content-Type": "text/plain; charset=utf-8", "Profile-Update-Interval": "24" } });
    }

    // 面板 + API
    if ((path === "/" || path === "/admin") && req.method === "GET") {
      if (!checkAuth(req, url, env, "admin")) return new Response("unauthorized — 在地址后加 ?token=你的ADMIN_TOKEN", { status: 401 });
      const nodes = await listNodes(env);
      const hbs = await listHeartbeats(env);
      const map = {};
      for (const n of nodes) {
        if (!map[n.source]) map[n.source] = { source: n.source, count: 0, lastSeen: 0 };
        map[n.source].count++; map[n.source].lastSeen = Math.max(map[n.source].lastSeen, n.lastSeen);
      }
      for (const src of Object.keys(map)) if (hbs[src]) map[src].lastSeen = hbs[src].lastSeen;
      const aliases = await listAliases(env);
      const sites = await listSites(env);
      return new Response(panelHTML(nodes, Object.values(map).sort((a, b) => b.lastSeen - a.lastSeen), url, env, hbs, aliases, sites), { headers: { "Content-Type": "text/html; charset=utf-8" } });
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

    if (path === "/health") return Response.json({ ok: true, time: new Date().toISOString() });
    return new Response("cf-node-hub: POST /push | GET /sub | GET /clash | GET / (panel)", { status: 404 });
  }
};
