#!/usr/bin/env bash
# 一条命令把本仓库建到 GitHub 并推上去（需要 GitHub Personal Access Token，scope: repo）
#   GH_TOKEN=ghp_xxx ./push.sh
#   GH_TOKEN=ghp_xxx ./push.sh --public
#   GH_TOKEN=ghp_xxx OWNER=myuser REPO=freecode2api ./push.sh
set -euo pipefail

: "${GH_TOKEN:?需要 GitHub token：GH_TOKEN=ghp_xxx ./push.sh}"
REPO="${REPO:-freecode2api}"
OWNER="${OWNER:-}"
PRIVATE=true
[[ "${1:-}" == "--public" ]] && PRIVATE=false

api() { curl -fsS -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" \
              -H "X-GitHub-Api-Version: 2022-11-28" -H "User-Agent: freecode2api-push" "$@"; }

if [[ -z "$OWNER" ]]; then
  OWNER="$(api https://api.github.com/user | python -c 'import json,sys;print(json.load(sys.stdin)["login"])')"
fi
echo "GitHub 用户: $OWNER"

if ! api -X POST https://api.github.com/user/repos \
      -d "{\"name\":\"$REPO\",\"private\":$PRIVATE,\"description\":\"把 freecode 云端推理包装成标准 OpenAI 端点\"}" >/dev/null 2>&1; then
  echo "仓库已存在或创建失败，继续推送"
fi

git remote remove origin >/dev/null 2>&1 || true
git remote add origin "https://x-access-token:$GH_TOKEN@github.com/$OWNER/$REPO.git"
trap 'git remote set-url origin "https://github.com/$OWNER/$REPO.git"' EXIT
git push -u origin main
echo "完成: https://github.com/$OWNER/$REPO"
