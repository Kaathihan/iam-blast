$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir = Split-Path -Parent $ScriptDir
$Cli = Join-Path $RepoDir ".venv\Scripts\iam-blast.exe"
if (-not (Test-Path $Cli)) {
    $Cli = "iam-blast"
}

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("iam-blast-demo-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

try {
    Write-Host "Running iam-blast demo in $WorkDir..."
    $TenantJson = Join-Path $WorkDir "tenant.json"
    & $Cli init-sample --out $TenantJson
    & $Cli audit --input $TenantJson --md (Join-Path $WorkDir "audit.md")
    & $Cli offboard --input $TenantJson --user "bob.ops@contoso-msp.com" --md (Join-Path $WorkDir "offboard.md")

    Write-Host ""
    Write-Host "Generated files in ${WorkDir}:"
    Get-ChildItem $WorkDir | Format-Table Name, Length
} finally {
    Remove-Item -Path $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
