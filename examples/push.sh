#!/bin/sh
# cf-node-hub 推送客户端 · Shell 版（只需要 curl，任何 VPS/容器都能跑）
# 用法：
#   ./push.sh "vless://..." "trojan://..."        直接把链接当参数
#   ./push.sh -f links.txt                        从文件读（一行一个链接）
#   cat links.txt | ./push.sh                     从管道读
# 环境变量可覆盖：HUB / TOKEN / SOURCE（SOURCE 默认主机名，每台机器固定用一个名字）
# 定时：crontab 里加一行（每小时 + 开机各推一次）
#   0 * * * * /path/push.sh -f /path/links.txt >> /var/log/node-push.log 2>&1
#   @reboot sleep 30 && /path/push.sh -f /path/links.txt
set -u

HUB="${HUB:-https://cf-node-hub.YOUR_SUBDOMAIN.workers.dev}"
TOKEN="${TOKEN:-YOUR_TOKEN_HERE}"
SOURCE="${SOURCE:-$(hostname 2>/dev/null || echo unknown)}"

# 收集链接：参数 / 文件 / 标准输入
LINKS_FILE=""
if [ "${1:-}" = "-f" ]; then
  LINKS_FILE="${2:-}"
  [ -n "$LINKS_FILE" ] && [ -f "$LINKS_FILE" ] || { echo "文件不存在: $LINKS_FILE" >&2; exit 1; }
  INPUT=$(cat "$LINKS_FILE")
elif [ $# -gt 0 ]; then
  INPUT=$(printf '%s\n' "$@")
else
  INPUT=$(cat)
fi

# 组装 JSON（链接里的 \ 和 " 做转义）
json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
ITEMS=""
COUNT=0
OLD_IFS=$IFS; IFS='
'
for line in $INPUT; do
  line=$(printf '%s' "$line" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
  case "$line" in
    ''|'#'*) continue ;;
    *://*) ;;
    *) continue ;;
  esac
  COUNT=$((COUNT + 1))
  ITEMS="$ITEMS,\"$(json_escape "$line")\""
done
IFS=$OLD_IFS
[ "$COUNT" -gt 0 ] || { echo "没有找到有效的节点链接" >&2; exit 1; }
PAYLOAD="{\"source\":\"$(json_escape "$SOURCE")\",\"links\":[${ITEMS#,}]}"

# 发送，失败自动重试 3 次
try=1
while [ $try -le 3 ]; do
  RESP=$(curl -s -m 20 -X POST "$HUB/push" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d "$PAYLOAD") && case "$RESP" in
      *'"ok":true'*) echo "推送成功 [$SOURCE] $COUNT 个链接 -> $RESP"; exit 0 ;;
    esac
  echo "第 $try 次推送失败: ${RESP:-无响应}" >&2
  try=$((try + 1)); sleep 3
done
echo "推送失败，已重试 3 次" >&2; exit 1
