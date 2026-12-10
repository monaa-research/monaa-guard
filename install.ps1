$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = if ($env:MONAA_GUARD_REPO) { $env:MONAA_GUARD_REPO } else { 'monaa-research/monaa-guard' }
$DefaultVersion = 'v0.2.0'

function Resolve-LatestTag {
    param([string]$RepoSlug, [string]$Fallback)
    try {
        $Req = [System.Net.HttpWebRequest]::Create("https://github.com/$RepoSlug/releases/latest")
        $Req.AllowAutoRedirect = $true
        $Req.Timeout = 10000
        $Resp = $Req.GetResponse()
        try {
            $FinalUri = $Resp.ResponseUri.AbsoluteUri
            $Tag = ($FinalUri -split '/')[-1]
            if ($Tag -match '^v[0-9]+') {
                return $Tag
            }
        } finally {
            $Resp.Close()
        }
    } catch {
        # Offline / rate-limited fallback uses $DefaultVersion.
    }
    return $Fallback
}

if ($env:MONAA_GUARD_VERSION -and $env:MONAA_GUARD_VERSION -ne 'latest') {
    $Version = $env:MONAA_GUARD_VERSION
} elseif ($env:MONAA_GUARD_BASE_URL) {
    $Version = $DefaultVersion
} else {
    $Version = Resolve-LatestTag -RepoSlug $Repo -Fallback $DefaultVersion
}

$InstallDir = if ($env:MONAA_GUARD_INSTALL_DIR) { $env:MONAA_GUARD_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'monaa-guard\bin' }
$BaseUrl = if ($env:MONAA_GUARD_BASE_URL) { $env:MONAA_GUARD_BASE_URL } else { "https://github.com/$Repo/releases/download/$Version" }

Write-Host "[monaa-guard] Installing Apache-2.0 Pure-Rust MCP firewall & local token compactor ($Version for Windows)..."

$Target = 'x86_64-pc-windows-gnu'
$Archive = "monaa-guard-$Version-$Target.zip"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("monaa-guard-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'

    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive" -OutFile $ZipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $ExpectedSum = $null
    foreach ($Line in (Get-Content -Path $SumsPath)) {
        $Parts = ($Line.Trim() -split '\s+')
        if ($Parts.Count -ge 2) {
            $Name = $Parts[1].TrimStart('*', '.', '/')
            if ($Name -eq $Archive) {
                $ExpectedSum = $Parts[0].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $ExpectedSum) {
        throw "[monaa-guard] Error: checksum entry for $Archive missing in SHA256SUMS.txt."
    }

    $ActualSum = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
    if ($ActualSum -ne $ExpectedSum) {
        throw "[monaa-guard] Error: SHA-256 mismatch for $Archive (expected $ExpectedSum, got $ActualSum)."
    }

    $ExtractDir = Join-Path $TmpDir 'extracted'
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
    $ExeSrc = Get-ChildItem -Path $ExtractDir -Filter 'monaa-guard.exe' -Recurse | Select-Object -First 1
    if (-not $ExeSrc) {
        throw "[monaa-guard] Error: monaa-guard.exe missing from $Archive."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $ExeDst = Join-Path $InstallDir 'monaa-guard.exe'
    $ExeTmp = Join-Path $InstallDir (".monaa-guard-" + [System.Guid]::NewGuid().ToString('N') + ".tmp.exe")
    Copy-Item -Path $ExeSrc.FullName -Destination $ExeTmp -Force
    Move-Item -Path $ExeTmp -Destination $ExeDst -Force

    $ExpectedSemver = $Version.TrimStart('v')
    $ActualVersion = (& $ExeDst --version | Out-String).Trim()
    if ($ActualVersion -notlike "*$ExpectedSemver*") {
        throw "[monaa-guard] Error: stale or mismatched binary version at $ExeDst (expected $ExpectedSemver, got '$ActualVersion')."
    }
    Write-Host "[monaa-guard] Verified SHA-256 ($ActualSum) + version ($Version) -> $ExeDst"

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $PathEntries = if ($UserPath) { $UserPath -split ';' | Where-Object { $_ } } else { @() }
    if ($PathEntries -notcontains $InstallDir) {
        $NewUserPath = (($PathEntries + $InstallDir) -join ';')
        [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
        Write-Host "[monaa-guard] Added $InstallDir to User PATH."
    }
    if (($env:Path -split ';') -notcontains $InstallDir) {
        $env:Path = "$InstallDir;$env:Path"
    }

    if (-not (Test-Path '.mcp.json')) {
        $McpJson = @'
{
  "mcpServers": {
    "guarded-tools": {
      "command": "monaa-guard",
      "args": [
        "proxy",
        "--upstream",
        "npx -y @modelcontextprotocol/server-filesystem ."
      ]
    }
  }
}
'@
        Set-Content -Path '.mcp.json' -Value $McpJson -Encoding UTF8
        Write-Host '[monaa-guard] Created .mcp.json wired to monaa-guard proxy.'
    } else {
        Write-Host '[monaa-guard] Existing .mcp.json preserved.'
    }

    Write-Host ''
    Write-Host '[monaa-guard] Ready (100% BYOK · Unlimited free local compactor active):'
    Write-Host '  1. Benchmark wire shield: monaa-guard doctor'
    Write-Host '  2. View compacted tokens: monaa-guard savings'
    Write-Host '  3. Start 7-day M-PrefixLock Cloud KV-Prefix alignment trial (17.8x billing ratio ref) + MONAA Native AI Model Day-1 priority:'
    Write-Host '       monaa-guard trial <you@company.com> --github <github_id>'
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
