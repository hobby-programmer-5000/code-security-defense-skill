$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "code-security-defense"
$dst = Join-Path $HOME ".gemini\config\skills\code-security-defense"

New-Item -ItemType Directory -Force -Path (Split-Path $dst -Parent) | Out-Null
if (Test-Path $dst) {
    Remove-Item -Recurse -Force $dst
}
Copy-Item -Recurse -Force $src $dst
Write-Host "Installed code-security-defense skill to: $dst"
