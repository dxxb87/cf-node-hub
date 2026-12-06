// 本地预览：用内存 Map 模拟 KV，直接跑 worker.js 的真实逻辑
import http from "node:http";
import worker from "./worker.js";

const store = new Map();
const NODE_KV = {
  async get(k) { return store.has(k) ? store.get(k) : null; },
  async put(k, v) { store.set(k, v); },
  async delete(k) { store.delete(k); },
  async list({ prefix = "", limit = 1000, cursor } = {}) {
    const keys = [...store.keys()].filter(k => k.startsWith(prefix)).sort();
    const start = cursor ? parseInt(cursor) : 0;
    const slice = keys.slice(start, start + limit);
    const done = start + limit >= keys.length;
    return { keys: slice.map(name => ({ name })), list_complete: done, cursor: done ? undefined : String(start + limit) };
  }
};
const env = { NODE_KV, TOKEN: "demo-token-123" };

async function call(path, opts = {}) {
  const req = new Request("http://localhost:8787" + path, opts);
  return worker.fetch(req, env);
}
const H = { "Authorization": "Bearer demo-token-123", "Content-Type": "application/json" };
const post = (source, links) => call("/push", { method: "POST", headers: H, body: JSON.stringify({ source, links }) });

// 演示数据：3 台机器，假节点（文档保留 IP 段 203.0.113.x，连不通，只看面板效果）
const vmess = "vmess://" + Buffer.from(JSON.stringify({ v: "2", ps: "yexu-vmess-东京", add: "203.0.113.10", port: "443", id: "11111111-2222-3333-4444-555555555555", aid: "0", net: "ws", type: "none", host: "example.com", path: "/ws", tls: "tls", sni: "example.com" })).toString("base64");
await post("yexu-vps", [
  "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&security=tls&sni=example.com&type=ws&host=example.com&path=%2Fws#yexu-vless-%E4%B8%9C%E4%BA%AC",
  vmess
]);
await post("docker-home", [
  "trojan://demo-password@203.0.113.20:443?sni=example.com#docker-home-trojan",
  "ss://YWVzLTI1Ni1nY206ZGVtby1wYXNzd29yZA@203.0.113.20:8388#docker-home-ss"
]);
await post("tg-bot", [
  "hysteria2://demo-password@203.0.113.30:443?sni=example.com&insecure=0#bot-hy2"
]);
// yexu 再推一次同一个 vless，验证去重 + 次数+1 + 最后时间更新
await new Promise(r => setTimeout(r, 1100));
await post("yexu-vps", ["vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&security=tls&sni=example.com&type=ws&host=example.com&path=%2Fws#yexu-vless-%E4%B8%9C%E4%BA%AC"]);

// 演示改名：给 yexu-vps 设置显示名称
await call("/alias?token=demo-token-123", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source: "yexu-vps", alias: "东京主力机" }) });

await call("/site?token=demo-token-123", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source: "yexu-vps", url: "https://example.com/yexu-panel" }) });

const server = http.createServer(async (req, res) => {
  const chunks = []; for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks);
  const request = new Request("http://localhost:8787" + req.url, {
    method: req.method, headers: req.headers, body: ["GET", "HEAD"].includes(req.method) ? undefined : body
  });
  const resp = await worker.fetch(request, env);
  res.writeHead(resp.status, Object.fromEntries(resp.headers));
  res.end(Buffer.from(await resp.arrayBuffer()));
});
server.listen(8787, () => console.log("preview on http://localhost:8787  token=demo-token-123"));
