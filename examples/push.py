# cf-node-hub 推送客户端 · Python 版（只用标准库，不用 pip 装任何东西，Python 3.7+）
# 用法：
#   python3 push.py "vless://..." "trojan://..."     直接把链接当参数
#   python3 push.py -f links.txt                     从文件读（一行一个链接）
#   cat links.txt | python3 push.py                  从管道读
#   在机器人代码里：from push import push; push(["vless://..."], source="my-bot")
# 环境变量可覆盖：HUB / TOKEN / SOURCE（SOURCE 默认主机名，每台/每个机器人固定用一个名字）
import json, os, socket, sys, time, urllib.request, urllib.error

HUB = os.environ.get("HUB", "https://cf-node-hub.YOUR_SUBDOMAIN.workers.dev")
TOKEN = os.environ.get("TOKEN", "YOUR_TOKEN_HERE")
SOURCE = os.environ.get("SOURCE", socket.gethostname() or "unknown")


def push(links, source=None, hub=None, token=None):
    """把节点链接推到 cf-node-hub，成功返回服务端 JSON，失败抛异常（已自动重试 3 次）。"""
    links = [x.strip() for x in links if x and "://" in x]
    if not links:
        raise ValueError("没有有效的节点链接")
    data = json.dumps({"source": source or SOURCE, "links": links}).encode()
    req = urllib.request.Request(
        (hub or HUB) + "/push", data=data, method="POST",
        headers={"Authorization": f"Bearer {token or TOKEN}", "Content-Type": "application/json"})
    last_err = None
    for i in range(3):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                result = json.loads(r.read().decode())
            if result.get("ok"):
                return result
            raise RuntimeError(f"服务端拒绝: {result}")
        except Exception as e:  # 网络错误/超时/服务端错误都重试
            last_err = e
            if i < 2:
                time.sleep(3)
    raise RuntimeError(f"推送失败，已重试 3 次: {last_err}")


def _read_links(argv):
    if len(argv) >= 2 and argv[0] == "-f":
        with open(argv[1], encoding="utf-8") as f:
            return f.read().splitlines()
    if argv:
        return argv
    return sys.stdin.read().splitlines()


if __name__ == "__main__":
    try:
        res = push(_read_links(sys.argv[1:]))
        print(f"推送成功 [{res.get('source')}] -> {res}")
    except Exception as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
