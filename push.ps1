<#
.SYNOPSIS
  一条命令把本仓库建到 GitHub 并推上去（需要 GitHub Personal Access Token）。

.EXAMPLE
  $env:GH_TOKEN = "ghp_xxx"; .\push.ps1
  .\push.ps1 -Token "ghp_xxx" -Public
  .\push.ps1 -Token "ghp_xxx" -Owner myuser -Repo freecode2api

说明：
  * token 只在本机进程里使用，不会写进任何提交内容；
  * 推送完成后会把 remote URL 改回不含 token 的形式。
#>
[CmdletBinding()]
param(
  [string]$Token = $env:GH_TOKEN,
  [string]$Owner = "",
  [string]$Repo = "freecode2api",
  [switch]$Public
)

$ErrorActionPreference = "Stop"
if (-not $Token) { throw "需要 GitHub token：设置 `$env:GH_TOKEN 或用 -Token 传入（scope: repo）" }

$headers = @{
  Authorization = "Bearer $Token"
  Accept        = "application/vnd.github+json"
  "User-Agent"  = "freecode2api-push"
  "X-GitHub-Api-Version" = "2022-11-28"
}

if (-not $Owner) {
  $me = Invoke-RestMethod -Uri "https://api.github.com/user" -Headers $headers
  $Owner = $me.login
  Write-Host "GitHub 用户: $Owner"
}

$body = @{ name = $Repo; private = (-not $Public); description = "把 freecode 云端推理包装成标准 OpenAI 端点" } | ConvertTo-Json
try {
  Invoke-RestMethod -Uri "https://api.github.com/user/repos" -Method Post -Headers $headers -Body $body -ContentType "application/json" | Out-Null
  Write-Host "已创建仓库 $Owner/$Repo"
} catch {
  if ($_.Exception.Response.StatusCode -eq 422) { Write-Host "仓库已存在，继续推送" }
  else { throw }
}

$remote = "https://github.com/$Owner/$Repo.git"
$authed = "https://x-access-token:$Token@github.com/$Owner/$Repo.git"

git remote remove origin 2>$null
git remote add origin $authed
try {
  git push -u origin main
} finally {
  git remote set-url origin $remote
  Write-Host "remote 已改回: $remote"
}
Write-Host "完成: https://github.com/$Owner/$Repo"
