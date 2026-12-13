#!/bin/sh
# cf-node-hub 同步脚本 · Shell 版（只需要 curl + base64 命令）
# 功能：读取节点文件 → 自动识别明文链接 / Base64 订阅 → 推送到节点中心
# 文件位置：默认读当前目录 .npm/list.txt，没有就读 .npm/sub.txt
# 可调变量（环境变量）：NODE_DIR=目录（默认 .npm）/ NODE_FILE=直接指定文件 / SOURCE=机器名 / HUB / TOKEN
# 用法：./sync.sh（放 crontab 里每小时跑一次即可）
set -u

HUB="${HUB:-https://cf-node-hub.YOUR_SUBDOMAIN.workers.dev}"
TOKEN="${TOKEN:-YOUR_TOKEN_HERE}"
SOURCE="${SOURCE:-$(hostname 2>/dev/null || echo unknown)}"
DIR="${NODE_DIR:-.npm}"

json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

# 文件缺失/为空时也向面板上报一次状态（机器保活 + 面板留痕）
report() {
  RP="{\"source\":\"$(json_escape "$SOURCE")\",\"links\":[],\"status\":\"$1\",\"note\":\"$(json_escape "$2")\"}"
  curl -s -m 15 -X POST "$HUB/push" -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" -d "$RP" > /dev/null 2>&1 || true
}

# 找节点文件：NODE_FILE 优先，其次 list.txt，再 sub.txt
FILE="${NODE_FILE:-}"
if [ -z "$FILE" ]; then
  if [ -f "$DIR/list.txt" ]; then FILE="$DIR/list.txt";
  elif [ -f "$DIR/sub.txt" ]; then FILE="$DIR/sub.txt"; fi
fi
if [ -z "$FILE" ] || [ ! -f "$FILE" ]; then
  report "missing" "$DIR/ 下没有 list.txt 或 sub.txt"
  echo "找不到节点文件（已上报面板）：$DIR/ 下没有 list.txt 或 sub.txt" >&2; exit 1
fi
CONTENT=$(cat "$FILE")

# 没有明文链接时，尝试 Base64 解码（解码后含 :// 才采用）
TEXT="$CONTENT"
case "$CONTENT" in
  *://*) ;;
  *)
    COMPACT=$(printf '%s' "$CONTENT" | tr -d ' \t\r\n')
    DECODED=$(printf '%s' "$COMPACT" | base64 -d 2>/dev/null)
    case "$DECODED" in *://*) TEXT="$DECODED" ;; esac
    ;;
esac

# 提取链接并组装 JSON
ITEMS=""; COUNT=0
OLD_IFS=$IFS; IFS='
'
for line in $TEXT; do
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
[ "$COUNT" -gt 0 ] || { report "empty" "$FILE 里没有读到有效的节点链接"; echo "$FILE 里没有读到有效的节点链接（已上报面板）" >&2; exit 1; }
PAYLOAD="{\"source\":\"$(json_escape "$SOURCE")\",\"links\":[${ITEMS#,}]}"

# 发送，失败自动重试 3 次
try=1
while [ $try -le 3 ]; do
  RESP=$(curl -s -m 20 -X POST "$HUB/push" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d "$PAYLOAD") && case "$RESP" in
      *'"ok":true'*) echo "已推送 [$SOURCE] $COUNT 个链接（来自 $FILE）-> $RESP"; exit 0 ;;
    esac
  echo "第 $try 次推送失败: ${RESP:-无响应}" >&2
  try=$((try + 1)); sleep 3
done
echo "推送失败，已重试 3 次" >&2; exit 1
