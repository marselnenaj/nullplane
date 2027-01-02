<#
.SYNOPSIS
Nullplane - Zero-Dependency Windows PowerShell SHA-256-Verified Binary Installer.

.DESCRIPTION
Downloads the release checksum manifest (SHA256SUMS) and Windows x86_64 binary
from GitHub Releases over HTTPS (TLS 1.2+), verifies SHA-256 fail-closed before
atomically installing to %LOCALAPPDATA%\Nullplane\bin\nullplane.exe, optionally adds
the install directory to the User PATH without duplicates, and cleans up temporary files.

.EXAMPLE
irm https://nullplane.dev/install.ps1 | iex

.EXAMPLE
pwsh deploy/install.ps1 -Version v0.9.2 -DryRun

.EXAMPLE
pwsh deploy/install.ps1 -Version v0.9.2 -Prefix "$env:LOCALAPPDATA\Nullplane\bin"
#>
[CmdletBinding()]
param(
    [string]$Version = $(if ($env:NULLPLANE_VERSION) { $env:NULLPLANE_VERSION } else { "v0.9.2" }),
    [string]$Prefix = $(if ($env:NULLPLANE_PREFIX) { $env:NULLPLANE_PREFIX } else { "" }),
    [switch]$DryRun,
    [switch]$NoModifyPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Enforce TLS 1.2+ (enable TLS 1.3 where supported by the .NET runtime)
if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains "Tls13") {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

# Strict single-line release tag validation
if ([string]::IsNullOrEmpty($Version) -or ($Version -match "[\r\n]") -or (-not ($Version -cmatch "^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$"))) {
    throw "ERROR: Invalid release tag '$Version'."
}

# Architecture detection (Windows x86_64 / AMD64 only)
$Arch = ""
if ($env:PROCESSOR_ARCHITEW6432) {
    $Arch = $env:PROCESSOR_ARCHITEW6432
} elseif ($env:PROCESSOR_ARCHITECTURE) {
    $Arch = $env:PROCESSOR_ARCHITECTURE
} else {
    try {
        $Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $Arch = ""
    }
}

$ArchUpper = $Arch.Trim().ToUpperInvariant()
switch ($ArchUpper) {
    "AMD64"  { $Asset = "nullplane-windows-x86_64.exe" }
    "X64"    { $Asset = "nullplane-windows-x86_64.exe" }
    "X86_64" { $Asset = "nullplane-windows-x86_64.exe" }
    default {
        throw "ERROR: Unsupported Windows architecture '$Arch' (expected AMD64 or x86_64). Build from source with: cargo build --release --offline --locked"
    }
}

if ([string]::IsNullOrWhiteSpace($Prefix)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw "ERROR: LOCALAPPDATA is unset; pass -Prefix <dir> explicitly."
    }
    $Prefix = Join-Path $env:LOCALAPPDATA "Nullplane\bin"
}

# Validate -Prefix strictly (reject empty, leading '-', control chars, newlines, ';', '"')
$Prefix = $Prefix.Trim()
if ([string]::IsNullOrWhiteSpace($Prefix) -or $Prefix.StartsWith("-") -or ($Prefix -match "[\x00-\x1F\x7F]") -or ($Prefix -match '[;"]')) {
    throw "ERROR: Invalid -Prefix '$Prefix' (must be non-empty and must not start with '-' or contain control chars, ';', or '`"')."
}
# Strip trailing slashes/backslashes (preserving drive root like C:\)
while (($Prefix.Length -gt 1) -and ($Prefix.EndsWith("\") -or $Prefix.EndsWith("/"))) {
    if (($Prefix.Length -eq 3) -and ($Prefix[1] -eq ":")) {
        break
    }
    $Prefix = $Prefix.Substring(0, $Prefix.Length - 1)
}

$BaseUrl = "https://github.com/marselnenaj/nullplane/releases/download/$Version"
$BinUrl = "$BaseUrl/$Asset"
$SumUrl = "$BaseUrl/SHA256SUMS"

$BinUri = [Uri]$BinUrl
$SumUri = [Uri]$SumUrl
if (($BinUri.Scheme -cne "https") -or ($SumUri.Scheme -cne "https")) {
    throw "ERROR: Only HTTPS download URLs are permitted (fail-closed)."
}

$TargetPath = Join-Path $Prefix "nullplane.exe"

if ($DryRun) {
    Write-Output "[dry-run] arch    : $Arch"
    Write-Output "[dry-run] version : $Version"
    Write-Output "[dry-run] asset   : $Asset"
    Write-Output "[dry-run] bin_url : $BinUrl"
    Write-Output "[dry-run] sum_url : $SumUrl"
    Write-Output "[dry-run] target  : $TargetPath"
    Write-Output "[dry-run] OK (no files downloaded or modified)"
    return
}

function Invoke-HttpsDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile
    )

    $currentUrl = $Uri
    $maxHops = 5

    for ($hop = 0; $hop -le $maxHops; $hop++) {
        $parsedUri = [Uri]$currentUrl
        if ($parsedUri.Scheme -cne "https") {
            throw "ERROR: Refusing non-HTTPS URL '$currentUrl' (fail-closed)."
        }

        if (Test-Path -LiteralPath $OutFile) {
            Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
        }

        $params = @{
            Uri                = $currentUrl
            OutFile            = $OutFile
            MaximumRedirection = 0
            TimeoutSec         = 120
            PassThru           = $true
            ErrorAction        = "Stop"
        }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $params["UseBasicParsing"] = $true
        }

        $response = $null
        $redirectStatus = $null
        $redirectLocation = $null

        try {
            $response = Invoke-WebRequest @params
        } catch {
            $errResp = $null
            if ($_.Exception -and $_.Exception.PSObject.Properties["Response"]) {
                $errResp = $_.Exception.Response
            }
            if ($errResp) {
                $code = [int]$errResp.StatusCode
                if ($code -in @(301, 302, 303, 307, 308)) {
                    $redirectStatus = $code
                    if ($errResp.Headers) {
                        if ($errResp.Headers.PSObject.Properties["Location"] -and $errResp.Headers.Location) {
                            $redirectLocation = $errResp.Headers.Location.ToString()
                        } else {
                            try {
                                $redirectLocation = $errResp.Headers["Location"]
                            } catch {
                                $redirectLocation = $null
                            }
                        }
                    }
                }
            }
            if (-not $redirectStatus) {
                throw
            }
        }

        if ($response -and (-not $redirectStatus)) {
            $statusCode = [int]$response.StatusCode
            if ($statusCode -in @(301, 302, 303, 307, 308)) {
                $redirectStatus = $statusCode
                if ($response.Headers -and $response.Headers["Location"]) {
                    $locVal = $response.Headers["Location"]
                    $redirectLocation = if ($locVal -is [array]) { [string]$locVal[0] } else { [string]$locVal }
                }
            }
        }

        if ($redirectStatus) {
            if ($hop -ge $maxHops) {
                throw "ERROR: Exceeded maximum HTTPS redirects ($maxHops) for '$Uri' (fail-closed)."
            }
            if ([string]::IsNullOrWhiteSpace($redirectLocation)) {
                throw "ERROR: Redirect HTTP $redirectStatus missing Location header for '$currentUrl' (fail-closed)."
            }
            $nextUri = $null
            try {
                $nextUri = [Uri]::new($parsedUri, $redirectLocation.Trim())
            } catch {
                throw "ERROR: Malformed redirect Location '$redirectLocation' for '$currentUrl' (fail-closed)."
            }
            if ($nextUri.Scheme -cne "https") {
                throw "ERROR: Refusing non-HTTPS redirect '$($nextUri.AbsoluteUri)' (fail-closed)."
            }
            $currentUrl = $nextUri.AbsoluteUri
            continue
        }

        $finalScheme = $null
        if ($response -and $response.BaseResponse) {
            if ($response.BaseResponse.PSObject.Properties["ResponseUri"] -and $response.BaseResponse.ResponseUri) {
                $finalScheme = $response.BaseResponse.ResponseUri.Scheme
            } elseif ($response.BaseResponse.PSObject.Properties["RequestMessage"] -and $response.BaseResponse.RequestMessage -and $response.BaseResponse.RequestMessage.RequestUri) {
                $finalScheme = $response.BaseResponse.RequestMessage.RequestUri.Scheme
            }
        }
        if ([string]::IsNullOrEmpty($finalScheme) -or ($finalScheme -cne "https")) {
            throw "ERROR: Refusing unverified or non-HTTPS final response scheme '$finalScheme' for '$Uri' (fail-closed)."
        }
        return
    }

    throw "ERROR: Exceeded maximum HTTPS redirects ($maxHops) for '$Uri' (fail-closed)."
}

function Assert-NotReparsePoint {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label
    )

    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "ERROR: Refusing symlink or junction $Label '$Path' (fail-closed)."
        }
    }
}

function Assert-NoParentReparsePoints {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label
    )

    $cursor = $Path
    $seen = @{}
    while (-not [string]::IsNullOrWhiteSpace($cursor)) {
        if ($seen.ContainsKey($cursor)) { break }
        $seen[$cursor] = $true
        Assert-NotReparsePoint -Path $cursor -Label $Label
        $parent = Split-Path -Path $cursor -Parent
        if ([string]::IsNullOrWhiteSpace($parent) -or ($parent -ceq $cursor)) {
            break
        }
        $cursor = $parent
    }
}

function Parse-ExpectedSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$ChecksumFile,
        [Parameter(Mandatory = $true)][string]$AssetName
    )

    $matchesFound = @()
    $lines = Get-Content -LiteralPath $ChecksumFile -Encoding UTF8
    foreach ($rawLine in $lines) {
        $line = $rawLine.TrimEnd("`r")
        if ($line -cmatch "^([0-9a-fA-F]{64})[ \t]+\*?([^\s/\\]+)$") {
            $digest = $Matches[1].ToLowerInvariant()
            $fileName = $Matches[2]
            if ($fileName -ceq $AssetName) {
                $matchesFound += $digest
            }
        }
    }

    if ($matchesFound.Count -ne 1) {
        throw "ERROR: Expected exactly 1 valid SHA-256 entry for '$AssetName' in SHA256SUMS (found $($matchesFound.Count); aborting fail-closed)."
    }

    return $matchesFound[0]
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nullplane-install-" + [Guid]::NewGuid().ToString("N"))
$StagePath = $null
$PrevProgressPreference = $ProgressPreference

try {
    $ProgressPreference = "SilentlyContinue"
    New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

    $BinFile = Join-Path $TempDir $Asset
    $SumFile = Join-Path $TempDir "SHA256SUMS"

    Write-Output "Downloading Nullplane $Version ($Asset)..."
    Invoke-HttpsDownload -Uri $SumUrl -OutFile $SumFile
    Invoke-HttpsDownload -Uri $BinUrl -OutFile $BinFile

    $ExpectedSha = Parse-ExpectedSha256 -ChecksumFile $SumFile -AssetName $Asset
    $ActualSha = (Get-FileHash -LiteralPath $BinFile -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($ActualSha -cne $ExpectedSha) {
        throw "ERROR: SHA-256 checksum mismatch for $Asset!`n  expected: $ExpectedSha`n  actual  : $ActualSha"
    }

    Assert-NoParentReparsePoints -Path $Prefix -Label "install directory"
    if (-not (Test-Path -LiteralPath $Prefix)) {
        New-Item -ItemType Directory -Path $Prefix -Force | Out-Null
    }
    Assert-NoParentReparsePoints -Path $Prefix -Label "install directory"
    Assert-NotReparsePoint -Path $TargetPath -Label "target file"
    if (Test-Path -LiteralPath $TargetPath -PathType Container) {
        throw "ERROR: Refusing to overwrite directory target '$TargetPath' (fail-closed)."
    }

    $StagePath = Join-Path $Prefix (".nullplane." + [Guid]::NewGuid().ToString("N") + ".tmp")
    Copy-Item -LiteralPath $BinFile -Destination $StagePath -Force

    Assert-NotReparsePoint -Path $TargetPath -Label "target file"
    if (Test-Path -LiteralPath $TargetPath -PathType Container) {
        throw "ERROR: Refusing to overwrite directory target '$TargetPath' (fail-closed)."
    }
    Move-Item -LiteralPath $StagePath -Destination $TargetPath -Force
    $StagePath = $null

    Write-Output "Installed $TargetPath (SHA-256 verified: $ActualSha)"

    if (-not $NoModifyPath -and ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)) {
        $normalizedPrefix = $Prefix.Trim().TrimEnd("\", "/")
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if (-not [string]::IsNullOrWhiteSpace($userPath)) {
            $entries = @($userPath.Split(";") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }

        $alreadyPresent = $false
        foreach ($entry in $entries) {
            if ($entry.Trim().TrimEnd("\", "/").Equals($normalizedPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                $alreadyPresent = $true
                break
            }
        }

        if (-not $alreadyPresent) {
            $newEntries = @($entries + $Prefix)
            [Environment]::SetEnvironmentVariable("Path", ($newEntries -join ";"), "User")
            Write-Output "Added '$Prefix' to User PATH."
        }

        # Also update the current session PATH if missing
        $procEntries = @()
        if (-not [string]::IsNullOrWhiteSpace($env:Path)) {
            $procEntries = @($env:Path.Split(";") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
        $inProcessPath = $false
        foreach ($entry in $procEntries) {
            if ($entry.Trim().TrimEnd("\", "/").Equals($normalizedPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                $inProcessPath = $true
                break
            }
        }
        if (-not $inProcessPath) {
            $env:Path = (@($Prefix) + $procEntries) -join ";"
        }
    }

    Write-Output ""
    Write-Output "Next step - run the 3-second offline read-only AI agent & MCP exposure scan (0 network calls):"
    Write-Output "  nullplane scan"
} finally {
    $ProgressPreference = $PrevProgressPreference
    if ($StagePath -and (Test-Path -LiteralPath $StagePath)) {
        Remove-Item -LiteralPath $StagePath -Force -ErrorAction SilentlyContinue
    }
    if ($TempDir -and (Test-Path -LiteralPath $TempDir)) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
