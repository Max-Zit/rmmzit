<#
  Builds the RMMZit Server MSI for Windows Server.

    .\packaging\windows\build-server-msi.ps1 -Version 0.1.0

  The MSI does not install PostgreSQL. Set RMMZITDB during installation.
#>
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$SignThumbprint = $env:RMMZIT_SIGN_THUMBPRINT,
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)
$ErrorActionPreference = "Stop"

$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$dist = Join-Path $root "dist"
$work = Join-Path $root "bin\msi-server"
New-Item -ItemType Directory -Force $dist, $work | Out-Null

$msiVersion = ($Version -replace '[^0-9.].*$', '')
if ($msiVersion -notmatch '^\d+\.\d+\.\d+$') { throw "Version must start with major.minor.patch, got '$Version'" }

Push-Location $root
try {
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:CGO_ENABLED = "0"
    $exe = Join-Path $work "rmmzit-server.exe"

    $serverDir = Join-Path $root "cmd\rmmzit-server"
    Push-Location $serverDir
    try {
        go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64 --manifest cli --icon (Join-Path $root "brand\rmmzit-icon-256.png") `
            --product-name "RMMZit Server" --file-description "RMMZit Server" --copyright "MaxZit" `
            --original-filename rmmzit-server.exe --product-version "$msiVersion.0" --file-version "$msiVersion.0"
        if ($LASTEXITCODE -ne 0) { throw "go-winres failed" }
    } finally { Pop-Location }
    try {
        go build -trimpath -ldflags "-s -w -X main.version=$Version" -o $exe ./cmd/rmmzit-server
        if ($LASTEXITCODE -ne 0) { throw "server build failed" }
    } finally { Remove-Item (Join-Path $serverDir "rsrc_windows_amd64.syso") -ErrorAction SilentlyContinue }

    if ($SignThumbprint) {
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        if (-not $signtool) { throw "signtool.exe not found; install the Windows SDK (Signing Tools)" }
        & $signtool.FullName sign /sha1 $SignThumbprint /fd sha256 /tr $TimestampUrl /td sha256 /d "RMMZit Server" $exe
        if ($LASTEXITCODE -ne 0) { throw "signing $exe failed" }
    }

    $wix = Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"
    if (-not (Test-Path $wix)) { $wix = "wix" }
    $msi = Join-Path $dist "rmmzit-server-$Version-x64.msi"
    & $wix build -ext WixToolset.UI.wixext -arch x64 `
        -d "Version=$msiVersion" -d "ServerExe=$exe" -d "ArtDir=$PSScriptRoot" -d "RootDir=$root" `
        -o $msi (Join-Path $PSScriptRoot "server.wxs")
    if ($LASTEXITCODE -ne 0) { throw "wix build failed" }

    if ($SignThumbprint) {
        & $signtool.FullName sign /sha1 $SignThumbprint /fd sha256 /tr $TimestampUrl /td sha256 /d "RMMZit Server" $msi
        if ($LASTEXITCODE -ne 0) { throw "signing $msi failed" }
    }
    Write-Host "built $msi"
}
finally {
    Pop-Location
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
}
