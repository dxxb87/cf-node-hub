# cf-node-hub 同步脚本 · Python 版（只用标准库）
# 功能：读取节点文件 → 自动识别明文链接 / Base64 订阅 → 推送到节点中心
# 文件位置：默认读当前目录 .npm/list.txt，没有就读 .npm/sub.txt
# 可调变量（环境变量）：NODE_DIR=目录（默认 .npm）/ NODE_FILE=直接指定文件 / SOURCE=机器名 / HUB / TOKEN
# 用法：python3 sync.py（放 cron 里每小时跑一次即可）
import base64, json, os, re, socket, sys, time, urllib.request

HUB = os.environ.get("HUB", "https://cf-node-hub.YOUR_SUBDOMAIN.workers.dev")
TOKEN = os.environ.get("TOKEN", "YOUR_TOKEN_HERE")
SOURCE = os.environ.get("SOURCE", socket.gethostname() or "unknown")
DIR = os.environ.get("NODE_DIR", ".npm")


def find_file():
    f = os.environ.get("NODE_FILE")
    if f:
        return f
    for name in ("list.txt", "sub.txt"):
        p = os.path.join(DIR, name)
        if os.path.isfile(p):
            return p
    return None


def extract(text):
    links = []
    for line in text.replace(",", "\n").splitlines():
        line = line.strip()
        if "://" in line and not line.startswith("#"):
            links.append(line)
    return links


def decode_maybe(text):
    """内容里没有明文链接时，尝试按 Base64 解码（兼容 URL 安全格式和缺失的 = 填充）。"""
    if "://" in text:
        return text
    compact = re.sub(r"\s+", "", text)
    if len(compact) < 16 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return text
    try:
        dec = base64.b64decode(compact + "=" * (-len(compact) % 4), altchars=b"-_").decode("utf-8", "ignore")
        return dec if "://" in dec else text
    except Exception:
        return text


def push(links):
    data = json.dumps({"source": SOURCE, "links": links}).encode()
    req = urllib.request.Request(HUB + "/push", data=data, method="POST",
        headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    last = None
    for i in range(3):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                res = json.loads(r.read().decode())
            if res.get("ok"):
                return res
            raise RuntimeError(str(res))
        except Exception as e:
            last = e
            if i < 2:
                time.sleep(3)
    raise RuntimeError(f"推送失败，已重试 3 次: {last}")


def report(status, note):
    """文件缺失/为空时也向面板上报一次状态（机器保活 + 面板留痕），失败不抛异常。"""
    data = json.dumps({"source": SOURCE, "links": [], "status": status, "note": note}).encode()
    req = urllib.request.Request(HUB + "/push", data=data, method="POST",
        headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    for i in range(2):
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                r.read()
            return True
        except Exception:
            if i == 0:
                time.sleep(2)
    return False


if __name__ == "__main__":
    path = find_file()
    if not path:
        note = f"{DIR}/ 下没有 list.txt 或 sub.txt"
        report("missing", note)
        print(f"找不到节点文件（已上报面板）：{note}", file=sys.stderr)
        sys.exit(1)
    text = open(path, encoding="utf-8", errors="ignore").read()
    links = extract(decode_maybe(text))
    if not links:
        note = f"{path} 里没有读到有效的节点链接"
        report("empty", note)
        print(f"{note}（已上报面板）", file=sys.stderr)
        sys.exit(1)
    try:
        res = push(links)
        print(f"已推送 [{res.get('source')}] {len(links)} 个链接（来自 {path}）-> {res}")
    except Exception as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
