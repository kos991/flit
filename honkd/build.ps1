param(
    [string]$Version = "0.1.0",
    [switch]$BuildPanel,
    [Nullable[bool]]$EmbedBundle = $null
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$repoRoot   = (Resolve-Path "..").Path
$panelDir   = Join-Path $repoRoot "honk-panel"
$panelDist  = Join-Path $panelDir "dist"
$embedDist  = Join-Path $PSScriptRoot "internal\webui\dist"
$bundleRoot = Join-Path $PSScriptRoot "internal\bundle\assets"
$outDist    = Join-Path $PSScriptRoot "dist"

function Test-PanelNeedsBuild {
    param([string]$PanelRoot, [string]$DistDir)
    if (-not (Test-Path $DistDir)) {
        return $true
    }
    $indexHtml = Join-Path $DistDir "index.html"
    if (-not (Test-Path $indexHtml)) {
        return $true
    }
    $distTime = (Get-Item $indexHtml).LastWriteTimeUtc
    $watchPaths = @(
        (Join-Path $PanelRoot "src"),
        (Join-Path $PanelRoot "package.json"),
        (Join-Path $PanelRoot "vite.config.js"),
        (Join-Path $PanelRoot "index.html")
    )
    foreach ($p in $watchPaths) {
        if (-not (Test-Path $p)) { continue }
        $item = Get-Item $p
        if ($item.PSIsContainer) {
            $newest = Get-ChildItem -Path $p -Recurse -File -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTimeUtc -Descending |
                Select-Object -First 1
            if ($newest -and $newest.LastWriteTimeUtc -gt $distTime) {
                return $true
            }
        } elseif ($item.LastWriteTimeUtc -gt $distTime) {
            return $true
        }
    }
    return $false
}

if ($BuildPanel -or (Test-PanelNeedsBuild -PanelRoot $panelDir -DistDir $panelDist)) {
    if (Test-Path (Join-Path $panelDir "package.json")) {
        Write-Host "==> Building honk-panel (npm run build)"
        Push-Location $panelDir
        try {
            & npm run build
            if ($LASTEXITCODE -ne 0) {
                throw "npm run build failed with exit code $LASTEXITCODE"
            }
        } finally {
            Pop-Location
        }
    } elseif (-not (Test-Path $panelDist)) {
        throw "Source panel directory/dist not found: $panelDist"
    }
}

Write-Host "==> Syncing honk-panel/dist -> internal/webui/dist"
if (-not (Test-Path $panelDist)) {
    throw "Source panel dist directory not found: $panelDist"
}
if (Test-Path $embedDist) {
    Remove-Item -Path $embedDist -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $embedDist | Out-Null
Copy-Item -Path (Join-Path $panelDist "*") -Destination $embedDist -Recurse -Force

Write-Host "==> Running go test ./..."
& go test -v ./...
if ($LASTEXITCODE -ne 0) {
    throw "go test failed with exit code $LASTEXITCODE"
}

$commit = "none"
try {
    $gitOut = & git rev-parse --short HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and $gitOut) {
        $commit = $gitOut.Trim()
    }
} catch {
    $commit = "none"
}
$buildTime = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$ldflags = "-s -w -X honkd/internal/version.Version=$Version -X honkd/internal/version.Commit=$commit -X honkd/internal/version.BuildTime=$buildTime"

New-Item -ItemType Directory -Force -Path $outDist | Out-Null

$targets = @(
    @{ GOOS = "linux"; GOARCH = "amd64"; Name = "honkd-linux-amd64" },
    @{ GOOS = "linux"; GOARCH = "arm64"; Name = "honkd-linux-arm64" }
)

$commonDir = Join-Path $bundleRoot "common"
$commonAssets = @()
if (Test-Path $commonDir) {
    $commonAssets = @(Get-ChildItem -Path $commonDir -Filter "*.gz" -File -ErrorAction SilentlyContinue)
}

$prevCgo  = $env:CGO_ENABLED
$prevGOOS = $env:GOOS
$prevArch = $env:GOARCH
$utf8NoBOM = New-Object System.Text.UTF8Encoding($false)
$summary = @()

try {
    $env:CGO_ENABLED = "0"
    foreach ($t in $targets) {
        $env:GOOS   = $t.GOOS
        $env:GOARCH = $t.GOARCH
        $binPath    = Join-Path $outDist $t.Name

        $archAssetDir = Join-Path $bundleRoot $t.GOARCH
        $archAssets = @()
        if (Test-Path $archAssetDir) {
            $archAssets = @(Get-ChildItem -Path $archAssetDir -Filter "*.gz" -File -ErrorAction SilentlyContinue)
        }

        $hasStagedBundle = ($archAssets.Count -gt 0 -and $commonAssets.Count -gt 0)
        $useEmbed = $false
        if ($null -eq $EmbedBundle) {
            $useEmbed = $hasStagedBundle
        } elseif ($EmbedBundle -eq $true) {
            if ($hasStagedBundle) {
                $useEmbed = $true
            } else {
                Write-Warning "Skipping -tags embedbundle for $($t.GOARCH): staged assets missing in $archAssetDir or $commonDir"
            }
        }

        $buildArgs = @("build", "-trimpath")
        if ($useEmbed) {
            $buildArgs += @("-tags", "embedbundle")
        }
        $buildArgs += @("-ldflags", $ldflags, "-o", $binPath, "./cmd/honkd")

        $modeLabel = if ($useEmbed) { "with embedded runtime bundle" } else { "core only (no embedded bundle)" }
        Write-Host "==> Building $($t.Name) ($($t.GOOS)/$($t.GOARCH), $modeLabel)"
        if ($useEmbed) {
            $allEmbedded = @($archAssets) + @($commonAssets)
            foreach ($af in $allEmbedded) {
                Write-Host ("    + embed {0} ({1:N0} bytes gz)" -f $af.Name, $af.Length)
            }
        }

        & go @buildArgs
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed for $($t.Name) with exit code $LASTEXITCODE"
        }

        $hash    = (Get-FileHash -Algorithm SHA256 -Path $binPath).Hash.ToLowerInvariant()
        $sumPath = "$binPath.sha256sum"
        [System.IO.File]::WriteAllText($sumPath, "$hash  $($t.Name)`n", $utf8NoBOM)

        $size = (Get-Item $binPath).Length
        Write-Host ("    {0} ({1:N0} bytes) sha256={2}" -f $t.Name, $size, $hash)

        $summary += [PSCustomObject]@{
            Binary   = $t.Name
            Embedded = $useEmbed
            Assets   = if ($useEmbed) { ($archAssets.Count + $commonAssets.Count) } else { 0 }
            Bytes    = $size
            SHA256   = $hash.Substring(0, 12)
        }
    }
} finally {
    $env:CGO_ENABLED = $prevCgo
    $env:GOOS        = $prevGOOS
    $env:GOARCH      = $prevArch
}

Write-Host ""
Write-Host "==> Build Summary (artifacts in $outDist)"
$summary | Format-Table -AutoSize
