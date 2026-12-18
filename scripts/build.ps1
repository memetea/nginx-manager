param([string]$Version = 'dev')
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$oldGOOS = $env:GOOS
$oldGOARCH = $env:GOARCH
$oldCGO = $env:CGO_ENABLED
Push-Location $projectRoot
try {
    New-Item -ItemType Directory -Force -Path dist | Out-Null
    $env:GOOS = 'linux'
    $env:CGO_ENABLED = '0'
    foreach ($architecture in @('amd64', 'arm64')) {
        $env:GOARCH = $architecture
        go build -trimpath -ldflags "-s -w -X main.version=$Version" -o "dist/ngm-linux-$architecture" ./cmd/ngm
        if ($LASTEXITCODE -ne 0) { throw "Build failed: $architecture" }
    }
    $checksums = foreach ($architecture in @('amd64', 'arm64')) {
        $file = "dist/ngm-linux-$architecture"
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
        "$hash  ngm-linux-$architecture"
    }
    [IO.File]::WriteAllText((Join-Path $projectRoot 'dist/SHA256SUMS'), (($checksums -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
} finally {
    $env:GOOS = $oldGOOS
    $env:GOARCH = $oldGOARCH
    $env:CGO_ENABLED = $oldCGO
    Pop-Location
}
