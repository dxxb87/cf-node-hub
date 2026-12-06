# cf-node-hub — CF 节点汇聚器

各 VPS / 容器 / 机器人把节点链接推过来，统一存 Cloudflare KV，去重后在面板查看，并生成总订阅 + 每台服务器的单独订阅。

支持链接：`vmess:// vless:// trojan:// ss:// ssr:// hysteria2:// hy2:// tuic:// wireguard://`
通用订阅包含全部协议；Clash 订阅尽力转换 vmess/vless/trojan/ss/hysteria2，其余协议自动跳过（通用订阅里仍有）。

## 接口

| 用途 | 地址 |
|---|---|
| 推送 | `POST /push`，Header `Authorization: Bearer <TOKEN>`，Body JSON `{"source":"机器名","links":["vless://..."]}`，也支持纯文本一行一个 + `?source=机器名` |
| 面板 | `GET /?token=<TOKEN>` — 按时间倒序看：什么时间、哪台服务器、推了什么节点、推了几次；每台的订阅链接也在面板里 |
| 总订阅（通用/Base64） | `GET /sub?token=<TOKEN>` — v2rayN / Nekoray / Shadowrocket 拉这个 |
| 总订阅（Clash） | `GET /clash?token=<TOKEN>` |
| 单台订阅（通用） | `GET /sub/<机器名>?token=<TOKEN>` 例：`/sub/yexu-vps?token=...` |
| 打开查看明文链接 | `GET /links/<机器名>?token=<TOKEN>` — 浏览器打开直接看到一行一个 `vless://…` 协议开头链接，总的用 `GET /links?token=<TOKEN>` |
| 单台订阅（Clash） | `GET /clash/<机器名>?token=<TOKEN>` |
| 数据 JSON | `GET /api/nodes?token=<TOKEN>` |
| 删一个节点 | `DELETE /node?token=<TOKEN>&link=<完整链接>` |

机器名（source）就是推送时填的名字，只能用字母数字和 `-_.`，每台固定用同一个名字，它就拥有自己的订阅链接。

## 部署方法 A：CF 网页粘贴（最简单，不用装工具）

1. Cloudflare 面板 → Storage & Databases → KV → Create namespace，名字填 `NODE_KV`
2. Workers & Pages → Create → Worker，名字 `cf-node-hub`，Deploy
3. 进这个 Worker → Settings → Bindings → Add → KV namespace：Variable name 填 `NODE_KV`，选刚建的 namespace，保存
4. Settings → Variables and Secrets → Add：名字 `TOKEN`，类型 Secret，值填一个长随机字符串（自己编，如 32 位字母数字），保存。这是推送、面板、订阅共用的钥匙，别外传
5. Worker → Edit code → 把 `worker.js` 全部内容粘贴替换 → Deploy
6. 打开 `https://cf-node-hub.<你的子域>.workers.dev/?token=<TOKEN>` 能看到面板就是通了

> 想要更细的权限可分别设 `PUSH_TOKEN` / `ADMIN_TOKEN` / `SUB_TOKEN` 三个 Secret；只设 `TOKEN` 时三者共用它。

## 部署方法 B：Wrangler 命令行

```bash
npm i -g wrangler && wrangler login
wrangler kv namespace create NODE_KV   # 把输出 id 填进 wrangler.toml
wrangler secret put TOKEN               # 粘贴你的长随机字符串
wrangler deploy
```

## 推送测试

```bash
curl -X POST "https://cf-node-hub.<你的子域>.workers.dev/push" \
  -H "Authorization: Bearer <TOKEN>" -H "Content-Type: application/json" \
  -d '{"source":"test-vps","links":["vless://这里换成真实节点链接"]}'
# 返回 {"ok":true,"source":"test-vps","added":1,...} 即成功，再刷新面板看
```

各机器的推送脚本见 `examples/push.sh`（Shell/curl）和 `examples/push.py`（机器人/Python）。

## 推送频率与额度优化

- 推荐每台 **1 小时推送一次**，另加开机/配置变更时立刻推一次。
- 服务端已做心跳优化：链接没变化时不写节点记录，每次推送只写 1 条 `hb:<服务器>` 心跳汇总，面板的最后推送时间和推送次数从心跳合并显示。所以写入量约等于 `机器数 × 24/天`，和每台有几个节点无关，免费 KV 每天 1000 次写入足够几十台机器用。推送接口返回里的 `kv_writes` 可以核对。
- 离线分档（周期 = 1 小时）：超过 **3 个周期**未推送，服务器卡片和节点标黄“可能离线”；超过 **12 个周期**未推送，标红“已离线”，面板顶部也会汇总提示。

## 服务器改名

面板每台服务器卡片上有“改名”按钮，点一下输入显示名称即可（留空恢复原始名）。改的只是面板显示名，推送用的 `source` 和订阅地址 `/sub/<source>` 不变。也可以调接口：`POST /alias?token=<TOKEN>`，Body `{"source":"yexu-vps","alias":"东京主力机"}`。

## 服务器网址

面板每台服务器卡片上有网址按钮，网址自己输入（服务商面板、探针页等都可以）：没设置时按钮显示“设置网址”，点它弹出表单，填好保存即可；设置后按钮变成“服务器网址”，点它直接新标签打开；**按住 Shift 再点**打开表单修改，表单里也能一键清除。没写 `http(s)://` 会自动补 `https://`。也可以调接口：`POST /site?token=<TOKEN>`，Body `{"source":"yexu-vps","url":"https://..."}`。

## 说明

- 去重按完整链接算：同一链接重复推只更新最后推送时间和次数，不会重复出现在订阅里。节点参数变了（链接变了）会算新节点，旧的需在面板/API 删除或用 DELETE 接口删。
- KV 免费额度：每天 10 万读、1000 写，个人节点汇聚足够。节点数建议控制在几百以内（面板每次会遍历全部节点）。
