<#
.SYNOPSIS
    Automated LinkPulse Release Compliance & Security Red-Line Verification Script.

.DESCRIPTION
    Windows PowerShell 5.1 strictly compatible, repeatable release gate verifier.
    Checks all LinkPulse GPLv3 compliance, driver manifest hygiene (including staged
    payload binary/INF/SYS/DLL/CAT inspection), privacy red lines, mock-data removal,
    pinned upstream moonlight-common-c tree provenance, corresponding-source manifest
    contract alignment, and GitHub Actions release security gates.
    Outputs per-item PASS/FAIL results and exits 0 only if all checks pass.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-release.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-release.ps1 -StagingDir dist/win-allinone-stage
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-release.ps1 -StagingDir dist/win-allinone-stage -StagingOnly
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$StagingDir = "",
    [switch]$StagingOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
} catch {
    # Ignore if stdout is redirected in a non-interactive host.
}
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $RepoRoot = Split-Path -Parent $scriptDir
}
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

$script:ApprovedMoonlightTreeSha = "5836567e1c5e3412bf6ded4ddd67658767b16172"
$script:PinnedFfmpegSourceTarballSha256 = "733984395e0dbbe5c046abda2dc49a5544e7e0e1e2366bba849222ae9e3a03b1"
$script:PinnedFfmpegCommitSha = "db69d06eeeab4f46da15030a80d539efb4503ca8"
$script:PinnedFfmpegUpstreamConfigureSha256 = "e7c000ab52464fe5bf1e88b07ff2118875e79c056cd85ff0b877415f7d9deb54"
$script:EmptyPatchSeriesSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
$script:CheckResults = New-Object System.Collections.ArrayList

function Add-CheckResult {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][bool]$Passed,
        [Parameter(Mandatory = $true)][string]$Detail
    )

    $entry = New-Object PSObject -Property @{
        Id     = $Id
        Name   = $Name
        Passed = $Passed
        Detail = $Detail
    }
    [void]$script:CheckResults.Add($entry)

    if ($Passed) {
        Write-Host ("[PASS] [{0}] {1} -- {2}" -f $Id, $Name, $Detail) -ForegroundColor Green
    } else {
        Write-Host ("[FAIL] [{0}] {1} -- {2}" -f $Id, $Name, $Detail) -ForegroundColor Red
    }
}

function Resolve-RepoPath {
    param(
        [Parameter(Mandatory = $true)][string]$RelativePath
    )
    $normalized = $RelativePath -replace "/", "\"
    return [System.IO.Path]::Combine($RepoRoot, $normalized)
}

function Read-Utf8Text {
    param(
        [Parameter(Mandatory = $true)][string]$FullPath
    )
    return [System.IO.File]::ReadAllText($FullPath, [System.Text.Encoding]::UTF8)
}

function Get-JsonProp {
    param(
        [Parameter(Mandatory = $false)]$Object,
        [Parameter(Mandatory = $true)][string]$Name
    )
    if ($null -eq $Object) { return $null }
    $props = $Object.PSObject.Properties.Match($Name)
    if ($props.Count -gt 0) {
        return $props[0].Value
    }
    return $null
}

function Invoke-GitCapture {
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "git"
    $allArgs = @("-C", $RepoRoot) + $Arguments
    $escapedArgs = @()
    foreach ($a in $allArgs) {
        if ($a -match '[\s"]') {
            $escapedArgs += ('"' + ($a -replace '"', '\"') + '"')
        } else {
            $escapedArgs += $a
        }
    }
    $psi.Arguments = ($escapedArgs -join " ")
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $proc.WaitForExit()
    $exitCode = $proc.ExitCode
    $proc.Dispose()

    return New-Object PSObject -Property @{
        ExitCode = $exitCode
        StdOut   = $stdout.Trim()
        StdErr   = $stderr.Trim()
    }
}

function Get-RepoRelativePath {
    param(
        [Parameter(Mandatory = $true)][string]$FullPath
    )
    $prefix = $RepoRoot.TrimEnd("\") + "\"
    if ($FullPath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return ($FullPath.Substring($prefix.Length) -replace "\\", "/")
    }
    return ($FullPath -replace "\\", "/")
}

function Get-ScopedFiles {
    param(
        [Parameter(Mandatory = $true)][string[]]$RelativeRoots,
        [Parameter(Mandatory = $true)][string[]]$AllowedExtensions,
        [string[]]$ExcludedRelativePaths = @()
    )

    $results = New-Object System.Collections.ArrayList
    $skipDirPattern = "(?i)(^|\\)(node_modules|target|dist|build|\.git|\.turbo|\.next|coverage)(\\|$)"

    foreach ($relRoot in $RelativeRoots) {
        $rootFull = Resolve-RepoPath $relRoot
        if (-not (Test-Path -LiteralPath $rootFull)) {
            continue
        }
        $files = @(Get-ChildItem -LiteralPath $rootFull -Recurse -File -ErrorAction SilentlyContinue)
        foreach ($f in $files) {
            if ($f.FullName -match $skipDirPattern) {
                continue
            }
            $rel = Get-RepoRelativePath $f.FullName
            if ($ExcludedRelativePaths -contains $rel) {
                continue
            }
            $ext = $f.Extension.ToLowerInvariant()
            $isSpecial = ($f.Name -eq "CMakeLists.txt") -or ($f.Name -eq "Makefile")
            if ($isSpecial -or ($AllowedExtensions -contains $ext)) {
                [void]$results.Add($f)
            }
        }
    }
    return $results
}

function Test-StagingDirForProhibitedDrivers {
    param(
        [Parameter(Mandatory = $true)][string]$TargetDir
    )

    $hits = New-Object System.Collections.ArrayList
    $scannedCount = 0

    if (-not (Test-Path -LiteralPath $TargetDir -PathType Container)) {
        [void]$hits.Add("StagingDir does not exist or is not a directory: $TargetDir")
        return New-Object PSObject -Property @{
            Hits         = $hits
            ScannedCount = 0
        }
    }

    $resolvedStage = (Resolve-Path -LiteralPath $TargetDir).Path
    $prefix = $resolvedStage.TrimEnd("\") + "\"

    $prohibitedNamePattern = "(?i)(ViGEmBus|ViGEmClient|ViGEm|VB-Cable|VBCable|VBCABLE_Setup|vbaudio|SteamStreamingSpeakers|SteamStreamingMicrophone|Steam_Streaming|VirtualAudioCable|BlackHole|Soundflower)"
    $prohibitedContentPattern = "(?i)(ViGEmBus|ViGEmClient|VB-Cable|VBCable|VBCABLE_Setup|VBAudioVACWDM|ROOT\\ViGEmBus|SteamStreamingSpeakers|SteamStreamingMicrophone|Steam\s+Streaming\s+(Speakers|Microphone))"
    $allowedDriverInfCatNames = @("sudovda.inf", "sudovda.cat")
    $noticeDocSkipNames = @(
        "license",
        "third_party_notices.md",
        "corresponding_source_manifest.json",
        "corresponding-source-provenance.json",
        "ffmpeg-license.txt",
        "ffmpeg-readme.txt"
    )
    $rawContentScanExts = @(
        ".inf", ".sys", ".cat", ".dll", ".msi", ".cab",
        ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".nsi", ".nsh",
        ".xml", ".ini", ".cfg", ".conf", ".json", ".txt"
    )
    $peMetaExts = @(".exe", ".dll", ".sys")

    $allFiles = @(Get-ChildItem -LiteralPath $resolvedStage -Recurse -File -ErrorAction Stop)
    $scannedCount = $allFiles.Count

    foreach ($f in $allFiles) {
        $rel = $f.FullName
        if ($rel.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            $rel = $rel.Substring($prefix.Length)
        }
        $relNorm = $rel -replace "\\", "/"
        $ext = $f.Extension.ToLowerInvariant()
        $nameLower = $f.Name.ToLowerInvariant()

        # 1. Filename & relative path check across all files
        if ($relNorm -match $prohibitedNamePattern) {
            [void]$hits.Add(("staging path '{0}' matched prohibited driver name '{1}'" -f $relNorm, $Matches[0]))
            continue
        }

        # 2. Strict kernel driver (.sys) ban anywhere in staged payload
        if ($ext -eq ".sys") {
            [void]$hits.Add(("staging path '{0}' is a prohibited kernel driver (.sys)" -f $relNorm))
            continue
        }

        # 3. Strict .inf / .cat allowlist (ONLY approved SudoVDA.inf & sudovda.cat permitted)
        if (($ext -eq ".inf" -or $ext -eq ".cat") -and (-not ($allowedDriverInfCatNames -contains $nameLower))) {
            [void]$hits.Add(("staging path '{0}' is an unapproved driver manifest/catalog (only SudoVDA.inf/sudovda.cat allowed)" -f $relNorm))
        }

        # 4. Strict drivers/ directory executable check (only nefconc.exe permitted inside drivers/)
        $inDriversSubtree = ($relNorm -match "(?i)(^|/)drivers/")
        if ($inDriversSubtree -and $ext -eq ".exe" -and $nameLower -ne "nefconc.exe") {
            [void]$hits.Add(("staging path '{0}' is an unapproved executable inside drivers/ (only nefconc.exe allowed)" -f $relNorm))
        }

        # 5. PE FileVersionInfo check on every .exe, .dll, .sys (catches renamed driver/setup binaries)
        if ($peMetaExts -contains $ext) {
            try {
                $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName)
                $metaFields = @(
                    $vi.OriginalFilename,
                    $vi.ProductName,
                    $vi.FileDescription,
                    $vi.InternalName,
                    $vi.CompanyName
                )
                $metaCombined = ($metaFields | Where-Object { -not [string]::IsNullOrEmpty($_) }) -join " | "
                if ($metaCombined -match $prohibitedContentPattern) {
                    [void]$hits.Add(("staging binary '{0}' PE metadata matched prohibited driver '{1}'" -f $relNorm, $Matches[0]))
                }
            } catch {
                # Non-PE or unreadable version resource; raw scan below handles driver artifacts.
            }
        }

        # 6. Raw binary/text content scan (ASCII + UTF-16LE) on INF/SYS/DLL/CAT/scripts/configs and any exe inside drivers/
        $shouldScanRaw = (($rawContentScanExts -contains $ext) -and (-not ($noticeDocSkipNames -contains $nameLower))) -or ($inDriversSubtree -and $ext -eq ".exe")
        if ($shouldScanRaw) {
            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
            if ($bytes.Length -gt 0) {
                $asciiText = [System.Text.Encoding]::ASCII.GetString($bytes)
                if ($asciiText -match $prohibitedContentPattern) {
                    [void]$hits.Add(("staging file '{0}' ASCII content matched prohibited driver '{1}'" -f $relNorm, $Matches[0]))
                    continue
                }
                $utf16Text = [System.Text.Encoding]::Unicode.GetString($bytes)
                if ($utf16Text -match $prohibitedContentPattern) {
                    [void]$hits.Add(("staging file '{0}' UTF-16LE content matched prohibited driver '{1}'" -f $relNorm, $Matches[0]))
                }
            }
        }
    }

    return New-Object PSObject -Property @{
        Hits         = $hits
        ScannedCount = $scannedCount
    }
}

function Test-ObjectContainsPlaceholder {
    param(
        [Parameter(Mandatory = $false)]$Node,
        [Parameter(Mandatory = $true)][string]$PathLabel,
        [Parameter(Mandatory = $true)][string[]]$Patterns,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.ArrayList]$OutHits
    )
    if ($null -eq $Node) { return }
    if ($Node -is [string]) {
        foreach ($pat in $Patterns) {
            if ($Node -match ("(?i)(^|[^a-z0-9])" + [regex]::Escape($pat) + "([^a-z0-9]|$)")) {
                [void]$OutHits.Add(("{0} matched placeholder '{1}'" -f $PathLabel, $pat))
            }
        }
        return
    }
    if ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) {
        $idx = 0
        foreach ($item in $Node) {
            Test-ObjectContainsPlaceholder -Node $item -PathLabel ("{0}[{1}]" -f $PathLabel, $idx) -Patterns $Patterns -OutHits $OutHits
            $idx++
        }
        return
    }
    if ($Node -is [PSCustomObject]) {
        foreach ($prop in $Node.PSObject.Properties) {
            Test-ObjectContainsPlaceholder -Node $prop.Value -PathLabel ("{0}.{1}" -f $PathLabel, $prop.Name) -Patterns $Patterns -OutHits $OutHits
        }
    }
}

function Test-YamlPowerShellBlocksAst {
    param(
        [Parameter(Mandatory = $true)][string]$YamlText,
        [Parameter(Mandatory = $true)][string]$WorkflowName
    )

    $errorsOut = New-Object System.Collections.ArrayList
    $lines = $YamlText -split "\r?\n"
    $currentStepName = "(unnamed)"
    $currentShell = ""
    $blocksChecked = 0
    $i = 0

    while ($i -lt $lines.Count) {
        $line = $lines[$i]
        if ($line -match '^\s*-\s+name:\s*(.+)$') {
            $currentStepName = $Matches[1].Trim()
            $currentShell = ""
            $i++
            continue
        }
        if ($line -match '^\s*-\s+(id|uses|run):') {
            $currentStepName = "(unnamed)"
            $currentShell = ""
        }
        if ($line -match '^\s*shell:\s*([A-Za-z0-9_\-]+)\s*$') {
            $currentShell = $Matches[1].Trim().ToLowerInvariant()
            $i++
            continue
        }
        if ($line -match '^(\s*)run:\s*\|[\-\+]?\s*$') {
            $runIndent = $Matches[1].Length
            $startLine = $i + 2
            $i++
            $rawBlockLines = New-Object System.Collections.ArrayList
            while ($i -lt $lines.Count) {
                $bodyLine = $lines[$i]
                if ([string]::IsNullOrWhiteSpace($bodyLine)) {
                    [void]$rawBlockLines.Add("")
                    $i++
                    continue
                }
                $leadSpaces = 0
                while ($leadSpaces -lt $bodyLine.Length -and $bodyLine[$leadSpaces] -eq ' ') {
                    $leadSpaces++
                }
                if ($leadSpaces -le $runIndent) {
                    break
                }
                [void]$rawBlockLines.Add($bodyLine)
                $i++
            }

            if ($currentShell -eq "pwsh" -or $currentShell -eq "powershell") {
                $minIndent = -1
                foreach ($bl in $rawBlockLines) {
                    if ([string]::IsNullOrWhiteSpace($bl)) { continue }
                    $sp = 0
                    while ($sp -lt $bl.Length -and $bl[$sp] -eq ' ') { $sp++ }
                    if ($minIndent -lt 0 -or $sp -lt $minIndent) {
                        $minIndent = $sp
                    }
                }
                $dedented = New-Object System.Collections.ArrayList
                foreach ($bl in $rawBlockLines) {
                    if ([string]::IsNullOrWhiteSpace($bl)) {
                        [void]$dedented.Add("")
                    } elseif ($minIndent -gt 0 -and $bl.Length -ge $minIndent) {
                        [void]$dedented.Add($bl.Substring($minIndent))
                    } else {
                        [void]$dedented.Add($bl)
                    }
                }
                $scriptBody = $dedented -join "`n"
                $tokens = $null
                $parseErrors = $null
                [void][System.Management.Automation.Language.Parser]::ParseInput($scriptBody, [ref]$tokens, [ref]$parseErrors)
                $blocksChecked++
                if ($null -ne $parseErrors -and $parseErrors.Count -gt 0) {
                    foreach ($pe in $parseErrors) {
                        $errLine = $startLine + $pe.Extent.StartLineNumber - 1
                        [void]$errorsOut.Add(("{0} (step '{1}', line {2}): PS 5.1 AST parse error: {3}" -f $WorkflowName, $currentStepName, $errLine, $pe.Message))
                    }
                }
            }
            continue
        }
        $i++
    }

    return New-Object PSObject -Property @{
        BlocksChecked = $blocksChecked
        Errors        = $errorsOut
    }
}

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  LinkPulse Release Verification Suite (PowerShell $($PSVersionTable.PSVersion))" -ForegroundColor Cyan
Write-Host "  Repository Root: $RepoRoot" -ForegroundColor Cyan
if (-not [string]::IsNullOrWhiteSpace($StagingDir)) {
    Write-Host "  Staging Dir    : $StagingDir" -ForegroundColor Cyan
}
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host ""

# Fast compile-time staging-only mode (invoked by scripts/windows/installer.nsi !system gate)
if ($StagingOnly) {
    if ([string]::IsNullOrWhiteSpace($StagingDir)) {
        Add-CheckResult -Id "RL-04" -Name "Staged payload prohibited driver scan" -Passed $false -Detail "-StagingOnly requires -StagingDir <path>"
        exit 1
    }
    $stageScan = Test-StagingDirForProhibitedDrivers -TargetDir $StagingDir
    if ($stageScan.Hits.Count -eq 0) {
        Add-CheckResult -Id "RL-04" -Name "Staged payload prohibited driver scan" -Passed $true -Detail ("Scanned {0} staged files (names, PE metadata, INF/SYS/DLL/CAT content); 0 prohibited drivers found" -f $stageScan.ScannedCount)
        exit 0
    } else {
        Add-CheckResult -Id "RL-04" -Name "Staged payload prohibited driver scan" -Passed $false -Detail ("Prohibited driver artifacts found in StagingDir: " + ($stageScan.Hits -join "; "))
        exit 1
    }
}

# ----------------------------------------------------------------------------
# Check 1: Required compliance, security, and frozen C-ABI files exist & non-empty
# ----------------------------------------------------------------------------
$requiredFiles = @(
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "docs/compliance/corresponding_source_manifest.json",
    "docs/security/engine_gate_verification.md",
    "docs/compliance/ios_gplv3_review.md",
    "crates/linkpulse-ffi/include/linkpulse_ffi.h"
)

$missingOrEmpty = New-Object System.Collections.ArrayList
$fileSizes = New-Object System.Collections.ArrayList
foreach ($rel in $requiredFiles) {
    $full = Resolve-RepoPath $rel
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        [void]$missingOrEmpty.Add("$rel (missing)")
        continue
    }
    $item = Get-Item -LiteralPath $full
    if ($item.Length -le 0) {
        [void]$missingOrEmpty.Add("$rel (0 bytes)")
        continue
    }
    $text = Read-Utf8Text $full
    if ([string]::IsNullOrWhiteSpace($text)) {
        [void]$missingOrEmpty.Add("$rel (whitespace-only)")
        continue
    }
    [void]$fileSizes.Add(("{0}={1}B" -f $rel, $item.Length))
}

if ($missingOrEmpty.Count -eq 0) {
    Add-CheckResult -Id "RL-01" -Name "Required compliance, security & FFI contract files" -Passed $true -Detail ("All {0} files present & non-empty ({1})" -f $requiredFiles.Count, ($fileSizes -join ", "))
} else {
    Add-CheckResult -Id "RL-01" -Name "Required compliance, security & FFI contract files" -Passed $false -Detail ("Missing or empty: " + ($missingOrEmpty -join "; "))
}

# ----------------------------------------------------------------------------
# Check 2: THIRD_PARTY_NOTICES.md Wave 0-2 dependencies, SudoVDA, prohibited drivers & manifest ref
# ----------------------------------------------------------------------------
$noticesPath = Resolve-RepoPath "THIRD_PARTY_NOTICES.md"
if (Test-Path -LiteralPath $noticesPath -PathType Leaf) {
    $noticesText = Read-Utf8Text $noticesPath
    $noticesMissing = New-Object System.Collections.ArrayList
    $requiredTokens = @(
        "rustls",
        "tokio-rustls",
        "hyper",
        "hyper-util",
        "h2",
        "rcgen",
        "rustls-pemfile",
        "portable-pty",
        "arboard",
        "vitest",
        "CN=sudovda@su.mk",
        "ViGEmBus",
        "VB-Cable",
        "Steam",
        "FFmpeg 7.1.1",
        "linkpulse-engine-win",
        "linkpulse-engine-mac",
        "docs/compliance/ios_gplv3_review.md",
        "docs/compliance/corresponding_source_manifest.json",
        $script:ApprovedMoonlightTreeSha,
        "in-repo verified sources",
        "CI-bundled"
    )
    foreach ($tok in $requiredTokens) {
        if ($noticesText.IndexOf($tok, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
            [void]$noticesMissing.Add($tok)
        }
    }
    # Ensure THIRD_PARTY_NOTICES.md does not falsely claim SudoVDA is WHQL-signed
    $falseWhqlClaim = $noticesText -match "(?i)preserve its Authenticode\s*/\s*WHQL signature"
    if ($falseWhqlClaim) {
        [void]$noticesMissing.Add("false SudoVDA WHQL signature claim still present")
    }
    if ($noticesMissing.Count -eq 0) {
        Add-CheckResult -Id "RL-02" -Name "THIRD_PARTY_NOTICES.md audit coverage" -Passed $true -Detail "Wave 0-2 deps, SudoVDA self-sign disclosure, prohibited driver policy, corresponding_source_manifest.json & pinned Moonlight provenance verified"
    } else {
        Add-CheckResult -Id "RL-02" -Name "THIRD_PARTY_NOTICES.md audit coverage" -Passed $false -Detail ("Gaps in THIRD_PARTY_NOTICES.md: " + ($noticesMissing -join ", "))
    }
} else {
    Add-CheckResult -Id "RL-02" -Name "THIRD_PARTY_NOTICES.md audit coverage" -Passed $false -Detail "THIRD_PARTY_NOTICES.md not found"
}

# ----------------------------------------------------------------------------
# Check 3: scripts/windows/installer.nsi SudoVDA honesty & Section /o opt-in
# ----------------------------------------------------------------------------
$nsiPath = Resolve-RepoPath "scripts/windows/installer.nsi"
if (Test-Path -LiteralPath $nsiPath -PathType Leaf) {
    $nsiText = Read-Utf8Text $nsiPath
    $nsiIssues = New-Object System.Collections.ArrayList

    # Unicode codepoints for Chinese "Microsoft-signed": U+5FAE U+8F6F U+7B7E U+540D (ASCII-safe for PS 5.1)
    $msSignedCn = ([string]([char]0x5FAE) + [char]0x8F6F + [char]0x7B7E + [char]0x540D)
    if ($nsiText.IndexOf($msSignedCn, [System.StringComparison]::Ordinal) -ge 0) {
        [void]$nsiIssues.Add("contains forbidden Microsoft-signed misstatement")
    }
    if ($nsiText -match "(?i)\bWHQL\b") {
        [void]$nsiIssues.Add("contains forbidden WHQL misstatement")
    }
    if ($nsiText.IndexOf("CN=sudovda@su.mk", [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
        [void]$nsiIssues.Add("missing explicit CN=sudovda@su.mk self-signed disclosure")
    }

    $nsiLines = $nsiText -split "\r?\n"
    $sudovdaSectionLine = $null
    foreach ($line in $nsiLines) {
        if ($line -match "^\s*Section\b" -and $line -match "\bSEC_SUDOVDA\b") {
            $sudovdaSectionLine = $line.Trim()
            break
        }
    }
    if ($null -eq $sudovdaSectionLine) {
        [void]$nsiIssues.Add("missing SEC_SUDOVDA section definition")
    } elseif (-not $sudovdaSectionLine.StartsWith("Section /o ", [System.StringComparison]::Ordinal)) {
        [void]$nsiIssues.Add("SEC_SUDOVDA is not unchecked by default ('Section /o '): $sudovdaSectionLine")
    }

    if ($nsiIssues.Count -eq 0) {
        Add-CheckResult -Id "RL-03" -Name "Windows installer.nsi SudoVDA honesty & opt-in" -Passed $true -Detail "No Microsoft-signed/WHQL misstatement; CN=sudovda@su.mk disclosed; SEC_SUDOVDA uses 'Section /o'"
    } else {
        Add-CheckResult -Id "RL-03" -Name "Windows installer.nsi SudoVDA honesty & opt-in" -Passed $false -Detail ($nsiIssues -join "; ")
    }
} else {
    Add-CheckResult -Id "RL-03" -Name "Windows installer.nsi SudoVDA honesty & opt-in" -Passed $false -Detail "scripts/windows/installer.nsi not found"
}

# ----------------------------------------------------------------------------
# Check 4: Zero ViGEmBus / VB-Cable / Steam proprietary audio drivers
#          (source/packaging static scan + NSIS refusal gate + optional -StagingDir binary/INF/SYS/DLL/CAT scan)
# ----------------------------------------------------------------------------
$driverScanExts = @(
    ".nsi", ".nsh", ".ps1", ".psm1", ".sh", ".bat", ".cmd",
    ".yml", ".yaml", ".rs", ".ts", ".tsx", ".js", ".jsx",
    ".c", ".cc", ".cpp", ".h", ".hpp", ".m", ".mm", ".swift",
    ".kt", ".java", ".toml", ".json", ".plist", ".xml", ".cmake", ".gradle", ".kts"
)
$driverScanFiles = @(Get-ScopedFiles `
    -RelativeRoots @("scripts", ".github/workflows", "crates", "apps", "server") `
    -AllowedExtensions $driverScanExts `
    -ExcludedRelativePaths @("scripts/verify-release.ps1"))

$prohibitedDriverPattern = "(?i)(ViGEmBus|ViGEmClient|VB-Cable|VBCable|VBCABLE_Setup|SteamStreamingSpeakers|SteamStreamingMicrophone|Steam\s+Streaming\s+(Speakers|Microphone))"
$driverHits = New-Object System.Collections.ArrayList
foreach ($f in $driverScanFiles) {
    $content = Read-Utf8Text $f.FullName
    if ($content -match $prohibitedDriverPattern) {
        $rel = Get-RepoRelativePath $f.FullName
        [void]$driverHits.Add(("{0} (matched '{1}')" -f $rel, $Matches[0]))
    }
}

# Verify NSIS installer.nsi enforces compile-time prohibited driver refusal & kernel .sys exclusion
if (Test-Path -LiteralPath $nsiPath -PathType Leaf) {
    $nsiCheckText = Read-Utf8Text $nsiPath
    if ($nsiCheckText -notmatch '(?i)!system\s+.*verify-release\.ps1.*-StagingDir.*-StagingOnly.*=\s*0') {
        [void]$driverHits.Add("scripts/windows/installer.nsi missing compile-time '!system ... verify-release.ps1 -StagingDir ... -StagingOnly = 0' driver gate")
    }
    if ($nsiCheckText -notmatch '(?i)File\s+(/nonfatal\s+)?/r\s+/x\s+"\*\.sys"\s+"\$\{STAGE_DIR\}\\core\\\*\.?\*?"') {
        [void]$driverHits.Add("scripts/windows/installer.nsi missing '/x `"*.sys`"' kernel driver exclusion on recursive core packaging")
    }
} else {
    [void]$driverHits.Add("scripts/windows/installer.nsi missing")
}

$stagingDetail = "no -StagingDir passed"
if (-not [string]::IsNullOrWhiteSpace($StagingDir)) {
    $stageScan = Test-StagingDirForProhibitedDrivers -TargetDir $StagingDir
    foreach ($sh in $stageScan.Hits) {
        [void]$driverHits.Add($sh)
    }
    $stagingDetail = ("StagingDir deep-scanned {0} files (names, PE metadata, INF/SYS/DLL/CAT content)" -f $stageScan.ScannedCount)
}

if ($driverHits.Count -eq 0) {
    Add-CheckResult -Id "RL-04" -Name "Prohibited drivers absent (ViGEmBus / VB-Cable / Steam audio)" -Passed $true -Detail ("Scanned {0} repo files + verified NSIS compile-time refusal gate + {1}; 0 violations" -f $driverScanFiles.Count, $stagingDetail)
} else {
    Add-CheckResult -Id "RL-04" -Name "Prohibited drivers absent (ViGEmBus / VB-Cable / Steam audio)" -Passed $false -Detail ("Violations found: " + ($driverHits -join "; "))
}

# ----------------------------------------------------------------------------
# Check 5: macOS Info.plist & Entitlements exclude microphone permissions
# ----------------------------------------------------------------------------
$infoPlistPath = Resolve-RepoPath "apps/desktop/src-tauri/Info.plist"
$entitlementsPath = Resolve-RepoPath "apps/desktop/src-tauri/Entitlements.mac.plist"
$macPkgScriptPath = Resolve-RepoPath "scripts/macos/package_and_notarize.sh"
$macIssues = New-Object System.Collections.ArrayList

if (-not (Test-Path -LiteralPath $infoPlistPath -PathType Leaf)) {
    [void]$macIssues.Add("apps/desktop/src-tauri/Info.plist not found")
} else {
    $plistText = Read-Utf8Text $infoPlistPath
    if ($plistText.IndexOf("NSMicrophoneUsageDescription", [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        [void]$macIssues.Add("apps/desktop/src-tauri/Info.plist contains forbidden NSMicrophoneUsageDescription")
    }
}

if (Test-Path -LiteralPath $entitlementsPath -PathType Leaf) {
    $entText = Read-Utf8Text $entitlementsPath
    if ($entText -match "(?i)com\.apple\.security\.device\.(audio-input|microphone)") {
        [void]$macIssues.Add("Entitlements.mac.plist requests forbidden microphone/audio-input entitlement")
    }
}

if (Test-Path -LiteralPath $macPkgScriptPath -PathType Leaf) {
    $macScriptText = Read-Utf8Text $macPkgScriptPath
    if ($macScriptText.IndexOf("NSMicrophoneUsageDescription", [System.StringComparison]::Ordinal) -lt 0) {
        [void]$macIssues.Add("scripts/macos/package_and_notarize.sh missing NSMicrophoneUsageDescription rejection check")
    }
}

if ($macIssues.Count -eq 0) {
    Add-CheckResult -Id "RL-05" -Name "macOS Info.plist & entitlements microphone ban" -Passed $true -Detail "Info.plist has no NSMicrophoneUsageDescription; entitlements clean; packaging script enforces ban"
} else {
    Add-CheckResult -Id "RL-05" -Name "macOS Info.plist & entitlements microphone ban" -Passed $false -Detail ($macIssues -join "; ")
}

# ----------------------------------------------------------------------------
# Check 6: apps/desktop/src/ui/mockData.ts absent & no INITIAL_MOCK_DEVICES / PARTNER_CODE residue
# ----------------------------------------------------------------------------
$mockIssues = New-Object System.Collections.ArrayList
$mockFilePath = Resolve-RepoPath "apps/desktop/src/ui/mockData.ts"
if (Test-Path -LiteralPath $mockFilePath) {
    [void]$mockIssues.Add("apps/desktop/src/ui/mockData.ts still exists")
}

$prodScanExts = @(
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".rs", ".swift", ".kt", ".java", ".c", ".h", ".m", ".mm", ".html", ".css"
)
$prodFiles = @(Get-ScopedFiles `
    -RelativeRoots @("apps", "crates", "server") `
    -AllowedExtensions $prodScanExts)

$mockResiduePattern = "\b(INITIAL_MOCK_DEVICES|PARTNER_CODE)\b"
$mockImportPattern = "(?i)(from\s+['""][^'""]*mockData['""]|import\s+['""][^'""]*mockData['""])"
foreach ($f in $prodFiles) {
    $content = Read-Utf8Text $f.FullName
    if ($content -match $mockResiduePattern) {
        $rel = Get-RepoRelativePath $f.FullName
        [void]$mockIssues.Add(("{0} contains residue '{1}'" -f $rel, $Matches[1]))
    }
    if ($content -match $mockImportPattern) {
        $rel = Get-RepoRelativePath $f.FullName
        [void]$mockIssues.Add(("{0} imports mockData" -f $rel))
    }
}

if ($mockIssues.Count -eq 0) {
    Add-CheckResult -Id "RL-06" -Name "Mock data removed & zero INITIAL_MOCK_DEVICES / PARTNER_CODE residue" -Passed $true -Detail ("mockData.ts absent; scanned {0} source files with 0 residue hits" -f $prodFiles.Count)
} else {
    Add-CheckResult -Id "RL-06" -Name "Mock data removed & zero INITIAL_MOCK_DEVICES / PARTNER_CODE residue" -Passed $false -Detail ($mockIssues -join "; ")
}

# ----------------------------------------------------------------------------
# Check 7: third_party/moonlight-common-c pinned upstream git tree SHA provenance & 0 C patches
# ----------------------------------------------------------------------------
$moonlightDir = Resolve-RepoPath "third_party/moonlight-common-c"
$moonlightIssues = New-Object System.Collections.ArrayList
$actualMoonlightTreeSha = ""

if (-not (Test-Path -LiteralPath $moonlightDir -PathType Container)) {
    [void]$moonlightIssues.Add("third_party/moonlight-common-c directory missing")
} else {
    $treeRes = Invoke-GitCapture -Arguments @("rev-parse", "HEAD:third_party/moonlight-common-c")
    if ($treeRes.ExitCode -ne 0) {
        [void]$moonlightIssues.Add("git rev-parse HEAD:third_party/moonlight-common-c failed: $($treeRes.StdErr)")
    } else {
        $actualMoonlightTreeSha = $treeRes.StdOut.Trim().ToLowerInvariant()
        if ($actualMoonlightTreeSha -ne $script:ApprovedMoonlightTreeSha) {
            [void]$moonlightIssues.Add("pinned upstream tree SHA mismatch: expected=$($script:ApprovedMoonlightTreeSha) actual=$actualMoonlightTreeSha")
        }
    }

    $diffRes = Invoke-GitCapture -Arguments @("diff", "--name-only", "HEAD", "--", "third_party/moonlight-common-c")
    if ($diffRes.ExitCode -ne 0) {
        [void]$moonlightIssues.Add("git diff HEAD failed: $($diffRes.StdErr)")
    } elseif (-not [string]::IsNullOrWhiteSpace($diffRes.StdOut)) {
        [void]$moonlightIssues.Add("uncommitted diff vs HEAD: $($diffRes.StdOut -replace '\r?\n', ', ')")
    }

    $statusRes = Invoke-GitCapture -Arguments @("status", "--porcelain", "--", "third_party/moonlight-common-c")
    if ($statusRes.ExitCode -ne 0) {
        [void]$moonlightIssues.Add("git status failed: $($statusRes.StdErr)")
    } elseif (-not [string]::IsNullOrWhiteSpace($statusRes.StdOut)) {
        [void]$moonlightIssues.Add("dirty working tree / untracked files: $($statusRes.StdOut -replace '\r?\n', ', ')")
    }

    $subGit = [System.IO.Path]::Combine($moonlightDir, ".git")
    if (Test-Path -LiteralPath $subGit) {
        $subDiff = Invoke-GitCapture -Arguments @("-C", $moonlightDir, "diff", "--name-only", "HEAD")
        if ($subDiff.ExitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($subDiff.StdOut)) {
            [void]$moonlightIssues.Add("submodule diff vs HEAD is non-empty")
        }
    }

    # Verify zero LinkPulse custom C patch markers inside third_party/moonlight-common-c/src
    $moonlightSrcDir = [System.IO.Path]::Combine($moonlightDir, "src")
    if (Test-Path -LiteralPath $moonlightSrcDir -PathType Container) {
        $cFiles = @(Get-ChildItem -LiteralPath $moonlightSrcDir -Recurse -File | Where-Object { @(".c", ".h") -contains $_.Extension.ToLowerInvariant() })
        foreach ($cf in $cFiles) {
            $cText = Read-Utf8Text $cf.FullName
            if ($cText -match "(?i)linkpulse") {
                [void]$moonlightIssues.Add("custom LinkPulse marker found in $(Get-RepoRelativePath $cf.FullName)")
            }
        }
    }
}

if ($moonlightIssues.Count -eq 0) {
    Add-CheckResult -Id "RL-07" -Name "third_party/moonlight-common-c upstream provenance & 0 C patches" -Passed $true -Detail ("Pinned tree SHA verified ($actualMoonlightTreeSha), git status/diff clean, 0 LinkPulse C patches")
} else {
    Add-CheckResult -Id "RL-07" -Name "third_party/moonlight-common-c upstream provenance & 0 C patches" -Passed $false -Detail ($moonlightIssues -join "; ")
}

# ----------------------------------------------------------------------------
# Check 8: .github/workflows/*.yml formal release security, C21 publish disable & I24 provenance gates
# ----------------------------------------------------------------------------
$workflowsDir = Resolve-RepoPath ".github/workflows"
$wfIssues = New-Object System.Collections.ArrayList
$checkedWorkflows = New-Object System.Collections.ArrayList

if (-not (Test-Path -LiteralPath $workflowsDir -PathType Container)) {
    [void]$wfIssues.Add(".github/workflows directory missing")
} else {
    $wfFiles = @(Get-ChildItem -LiteralPath $workflowsDir -Filter "*.yml" -File | Sort-Object Name)
    if ($wfFiles.Count -eq 0) {
        [void]$wfIssues.Add("No .github/workflows/*.yml files found")
    }

    foreach ($wf in $wfFiles) {
        $wfName = $wf.Name
        [void]$checkedWorkflows.Add($wfName)
        $wfText = Read-Utf8Text $wf.FullName

        # Basic YAML sanity: no raw tab characters, required top-level keys
        if ($wfText.Contains("`t")) {
            [void]$wfIssues.Add("${wfName}: contains raw TAB character (invalid YAML indentation)")
        }
        foreach ($topKey in @("(?m)^name:", "(?m)^on:", "(?m)^jobs:")) {
            if ($wfText -notmatch $topKey) {
                [void]$wfIssues.Add("${wfName}: missing required top-level YAML key ($topKey)")
            }
        }

        # Every release workflow must enforce LICENSE, THIRD_PARTY_NOTICES.md & corresponding_source_manifest.json
        foreach ($reqFile in @("LICENSE", "THIRD_PARTY_NOTICES.md", "corresponding_source_manifest.json")) {
            if ($wfText.IndexOf($reqFile, [System.StringComparison]::Ordinal) -lt 0) {
                [void]$wfIssues.Add("${wfName}: missing mandatory '$reqFile' check")
            }
        }

        # Workflows exposing allow_missing_engine / allow_unverified_engine_sha must hard-block on formal tags
        # AND hard-disable GitHub Release publishing (job-level if, step-level if, shell guard, stamp file)
        $hasBypassSwitch = ($wfText -match "allow_missing_engine") -or ($wfText -match "allow_unverified_engine_sha")
        if ($hasBypassSwitch) {
            if ($wfText -match "(?s)allow_missing_engine:\s*(?:[^\r\n]*\r?\n){1,6}\s*default:\s*true\b") {
                [void]$wfIssues.Add("${wfName}: allow_missing_engine defaults to true (must be false)")
            }
            if ($wfText -match "(?s)allow_unverified_engine_sha:\s*(?:[^\r\n]*\r?\n){1,6}\s*default:\s*true\b") {
                [void]$wfIssues.Add("${wfName}: allow_unverified_engine_sha defaults to true (must be false)")
            }

            $hasTagDetection = ($wfText -match "refs/tags/\*") -and ($wfText -match "github\.ref_type") -and ($wfText -match "workflow_dispatch")
            if (-not $hasTagDetection) {
                [void]$wfIssues.Add("${wfName}: missing formal tag/workflow_dispatch detection gate")
            }

            $blocksMissingOnFormal = ($wfText -match "RELEASE GATE BLOCKED.*allow_missing_engine") -and ($wfText -match "IS_FORMAL_RELEASE")
            $blocksShaOnFormal = ($wfText -match "RELEASE GATE BLOCKED.*allow_unverified_engine_sha") -and ($wfText -match "IS_FORMAL_RELEASE")
            if (-not $blocksMissingOnFormal) {
                [void]$wfIssues.Add("${wfName}: does not explicitly hard-block allow_missing_engine on formal tag/release builds")
            }
            if (-not $blocksShaOnFormal) {
                [void]$wfIssues.Add("${wfName}: does not explicitly hard-block allow_unverified_engine_sha on formal tag/release builds")
            }

            # C21: Dedicated publish-release job with explicit job-level + step-level if: + shell guard + stamp file
            if ($wfText -notmatch "(?m)^  publish-release:") {
                [void]$wfIssues.Add("${wfName}: missing dedicated gated 'publish-release' job")
            } else {
                $parts = $wfText -split "(?m)^  publish-release:"
                $buildPart = $parts[0]
                $publishPart = $parts[1]
                if ($buildPart -match "\bgh\s+release\s+(create|upload|edit)\b") {
                    [void]$wfIssues.Add("${wfName}: build job must not invoke 'gh release create/upload/edit' directly")
                }
                $missingCondCount = ([regex]::Matches($publishPart, "inputs\.allow_missing_engine\s*!=\s*true")).Count
                $shaCondCount = ([regex]::Matches($publishPart, "inputs\.allow_unverified_engine_sha\s*!=\s*true")).Count
                if ($missingCondCount -lt 2 -or $shaCondCount -lt 2) {
                    [void]$wfIssues.Add("${wfName}: publish-release must enforce both job-level and step-level if: guards for allow_missing_engine and allow_unverified_engine_sha")
                }
                if ($publishPart -notmatch "RELEASE PUBLISH BLOCKED") {
                    [void]$wfIssues.Add("${wfName}: publish-release missing defense-in-depth shell guard ('RELEASE PUBLISH BLOCKED')")
                }
                if ($publishPart -notmatch "engine-sha256-verified\.stamp\.json") {
                    [void]$wfIssues.Add("${wfName}: publish-release does not verify engine-sha256-verified.stamp.json before publishing")
                }
                if ($publishPart -notmatch "corresponding-source-provenance-") {
                    [void]$wfIssues.Add("${wfName}: publish-release does not verify/attach corresponding-source-provenance artifact")
                }
            }
        }

        # Windows workflows must run verify-release.ps1 -StagingDir on staged payloads
        if ($wfName -match "(?i)windows") {
            if ($wfText -notmatch "verify-release\.ps1\s+-StagingDir") {
                [void]$wfIssues.Add("${wfName}: missing 'verify-release.ps1 -StagingDir' staged payload compliance check")
            }
        }

        # I23 & I24: build-windows-allinone.yml post-build NSIS extraction/verification + exact pinned recipes + PS 5.1 AST
        if ($wfName -ieq "build-windows-allinone.yml") {
            $astResult = Test-YamlPowerShellBlocksAst -YamlText $wfText -WorkflowName $wfName
            if ($astResult.BlocksChecked -eq 0) {
                [void]$wfIssues.Add("${wfName}: no pwsh/powershell script blocks found for AST check")
            }
            foreach ($astErr in $astResult.Errors) {
                [void]$wfIssues.Add($astErr)
            }

            $partsWin = $wfText -split "(?m)^  publish-release:"
            $buildPartWin = $partsWin[0]
            $publishPartWin = if ($partsWin.Count -gt 1) { $partsWin[1] } else { "" }

            # I23: Post-build NSIS extraction with 7z x + verify-release.ps1 -StagingDir ... -StagingOnly + manifest BEFORE hashing/publishing
            $makensisIdx = $buildPartWin.IndexOf("makensis @nsisArgs", [System.StringComparison]::Ordinal)
            if ($makensisIdx -lt 0) {
                [void]$wfIssues.Add("${wfName}: missing 'makensis @nsisArgs' NSIS compilation step")
            } else {
                $postNsis = $buildPartWin.Substring($makensisIdx)
                $extractIdx = -1
                if ($postNsis -match '(?m)(& \$sevenZip|7z)\s+x\s+') {
                    $extractIdx = $postNsis.IndexOf($Matches[0], [System.StringComparison]::Ordinal)
                } else {
                    [void]$wfIssues.Add("${wfName}: missing post-build 7z x NSIS installer extraction right after makensis (I23)")
                }

                $verifyPostIdx = -1
                if ($postNsis -match 'verify-release\.ps1\s+-StagingDir\s+\S+\s+-StagingOnly') {
                    $verifyPostIdx = $postNsis.IndexOf($Matches[0], [System.StringComparison]::Ordinal)
                } else {
                    [void]$wfIssues.Add("${wfName}: missing post-build 'verify-release.ps1 -StagingDir <extracted_dir> -StagingOnly' check on extracted NSIS installer (I23)")
                }

                if ($extractIdx -ge 0 -and $verifyPostIdx -ge 0 -and $verifyPostIdx -lt $extractIdx) {
                    [void]$wfIssues.Add("${wfName}: post-build verify-release.ps1 -StagingOnly must execute AFTER 7z x extraction (I23)")
                }

                if ($postNsis.IndexOf("installer-payload-manifest.json", [System.StringComparison]::Ordinal) -lt 0) {
                    [void]$wfIssues.Add("${wfName}: missing post-build 'dist/installer-payload-manifest.json' emission (I23)")
                }

                $hashWriteMatch = [regex]::Match($postNsis, 'Out-File\s+-FilePath\s+(\$shaPath|"dist/LinkPulse-Setup-x64\.exe\.sha256")')
                if (-not $hashWriteMatch.Success) {
                    [void]$wfIssues.Add("${wfName}: missing post-verification LinkPulse-Setup-x64.exe.sha256 emission (I23)")
                } elseif ($verifyPostIdx -ge 0 -and $hashWriteMatch.Index -lt $verifyPostIdx) {
                    [void]$wfIssues.Add("${wfName}: LinkPulse-Setup-x64.exe.sha256 must be written AFTER post-build NSIS extraction & -StagingOnly verification (I23)")
                }
            }

            if ($publishPartWin -notmatch "payload_verified\s*==\s*'true'") {
                [void]$wfIssues.Add("${wfName}: publish-release must gate on payload_verified == 'true' (I23)")
            }
            if ($publishPartWin.IndexOf("installer-payload-manifest.json", [System.StringComparison]::Ordinal) -lt 0) {
                [void]$wfIssues.Add("${wfName}: publish-release must validate and attach installer-payload-manifest.json (I23)")
            }

            # I24: Reject generic directory recipes, wildcard .github/workflows discovery, and opaque third-party FFmpeg assumptions
            if ($wfText.IndexOf("build_recipe_repository", [System.StringComparison]::Ordinal) -ge 0) {
                [void]$wfIssues.Add("${wfName}: still references unpinned build_recipe_repository (I24)")
            }
            if ($wfText -match '/tree/\$engineCommitSha') {
                [void]$wfIssues.Add("${wfName}: still uses generic repository directory '/tree/`$engineCommitSha' as recipe/patch ref (I24)")
            }
            if ($wfText -match '@\("CMakeLists\.txt",\s*"\.github"') {
                [void]$wfIssues.Add("${wfName}: still accepts bare '.github'/'scripts' directories as build recipes (I24)")
            }
            if ($wfText -match 'contents/\.github/workflows\?ref=') {
                [void]$wfIssues.Add("${wfName}: still wildcard-enumerates arbitrary .github/workflows/*.yml files as engine recipe (I24)")
            }
            if ($wfText -match '(?i)GyanD|codexffmpeg') {
                [void]$wfIssues.Add("${wfName}: still references opaque third-party GyanD/codexffmpeg binary instead of self-built FFmpeg provenance (I24)")
            }
            if ($wfText -match 'foreach\s*\(\s*\$\w+\s+in\s+\$allowedEngineRecipes\s*\)') {
                [void]$wfIssues.Add("${wfName}: still contains forbidden content-heuristic engine recipe candidate fallback loop (I24)")
            }
            foreach ($i24Tok in @(
                "producer_recipe_candidates",
                "producer_attestation",
                "require_digest_bound_attestation",
                "heuristic_recipe_selection_forbidden",
                "attestation.binary_sha256",
                "attestation.commit_sha",
                "attestation.recipe_file_path",
                "attestation.recipe_sha256",
                "attestation.applied_patches",
                "producer_attestation_verified",
                "producer_attestation_sha256",
                "forbidden_generic_workflow_names",
                "Test-EngineProducerRecipeContent",
                "producer_recipe_verified",
                "source_archive_sha256",
                "recipe_file_sha256",
                "ffmpeg_producer_recipe_url",
                "ffmpeg_producer_recipe_sha256",
                "upstream_configure_sha256",
                "ffmpeg-applied-patches.json",
                "ffmpeg-bundled-dlls.json",
                "bundled_dll_sha256s",
                "patch_series_sha256",
                "patch-series-manifest-windows.json",
                "ffmpeg_configure_flags_file",
                "ffmpeg-configure-flags.txt",
                "--toolchain=msvc",
                "-buildconf",
                "/blob/main/",
                "/blob/master/"
            )) {
                if ($wfText.IndexOf($i24Tok, [System.StringComparison]::Ordinal) -lt 0) {
                    [void]$wfIssues.Add("${wfName}: missing I24 exact producer-recipe/attestation/FFmpeg provenance requirement '$i24Tok'")
                }
            }
        }

        # macOS workflow must enforce NSMicrophoneUsageDescription ban, FORMAL_RELEASE, and I24 exact producer-recipe/patch gates
        if ($wfName -match "(?i)macos") {
            if ($wfText.IndexOf("NSMicrophoneUsageDescription", [System.StringComparison]::Ordinal) -lt 0) {
                [void]$wfIssues.Add("${wfName}: missing NSMicrophoneUsageDescription rejection gate")
            }
            if ($wfText.IndexOf("FORMAL_RELEASE", [System.StringComparison]::Ordinal) -lt 0) {
                [void]$wfIssues.Add("${wfName}: does not propagate FORMAL_RELEASE to packaging script")
            }
            if ($wfText.IndexOf("build_recipe_repository", [System.StringComparison]::Ordinal) -ge 0) {
                [void]$wfIssues.Add("${wfName}: still references unpinned build_recipe_repository (I24)")
            }
            if ($wfText -match '/tree/\{engine_commit_sha\}') {
                [void]$wfIssues.Add("${wfName}: still uses generic repository directory '/tree/{engine_commit_sha}' as recipe/patch ref (I24)")
            }
            if ($wfText -match '\("CMakeLists\.txt",\s*"\.github"') {
                [void]$wfIssues.Add("${wfName}: still accepts bare '.github'/'scripts' directories as build recipes (I24)")
            }
            if ($wfText -match 'contents/\.github/workflows\?ref=') {
                [void]$wfIssues.Add("${wfName}: still wildcard-enumerates arbitrary .github/workflows/*.yml files as engine recipe (I24)")
            }
            if ($wfText -match 'for\s+\w+\s+in\s+producer_candidates\s*:') {
                [void]$wfIssues.Add("${wfName}: still contains forbidden content-heuristic engine recipe candidate fallback loop (I24)")
            }
            foreach ($i24MacTok in @(
                "producer_recipe_candidates",
                "producer_attestation",
                "require_digest_bound_attestation",
                "heuristic_recipe_selection_forbidden",
                "attestation.get(""binary_sha256""",
                "attestation.get(""commit_sha""",
                "attestation.get(""recipe_file_path""",
                "attestation.get(""recipe_sha256""",
                "attestation.get(""applied_patches""",
                "producer_attestation_verified",
                "producer_attestation_sha256",
                "forbidden_generic_workflow_names",
                "validate_producer_recipe_content",
                "producer_recipe_verified",
                "source_archive_sha256",
                "recipe_file_sha256",
                "patch_series_sha256",
                "patch-series-manifest-macos.json",
                "/blob/main/",
                "/blob/master/"
            )) {
                if ($wfText.IndexOf($i24MacTok, [System.StringComparison]::Ordinal) -lt 0) {
                    [void]$wfIssues.Add("${wfName}: missing I24 exact producer-recipe/attestation/patch requirement '$i24MacTok'")
                }
            }
        }
    }
}

if ($wfIssues.Count -eq 0) {
    Add-CheckResult -Id "RL-08" -Name "GitHub Actions release security & compliance gates" -Passed $true -Detail ("Verified workflows (" + ($checkedWorkflows -join ", ") + "): C21 publish hard-disable + I23 post-build NSIS extraction/verification + I24 exact producer recipes & self-built FFmpeg patch gates + PS 5.1 AST + macOS mic ban")
} else {
    Add-CheckResult -Id "RL-08" -Name "GitHub Actions release security & compliance gates" -Passed $false -Detail ($wfIssues -join "; ")
}

# ----------------------------------------------------------------------------
# Check 9: docs/compliance/corresponding_source_manifest.json validity & cross-file alignment (I23 / I24)
# ----------------------------------------------------------------------------
$manifestPath = Resolve-RepoPath "docs/compliance/corresponding_source_manifest.json"
$manifestIssues = New-Object System.Collections.ArrayList

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    [void]$manifestIssues.Add("docs/compliance/corresponding_source_manifest.json not found")
} else {
    $manifestObj = $null
    try {
        $manifestRaw = Read-Utf8Text $manifestPath
        $manifestObj = $manifestRaw | ConvertFrom-Json
    } catch {
        [void]$manifestIssues.Add("invalid JSON: $($_.Exception.Message)")
    }

    if ($null -ne $manifestObj) {
        $schemaVer = Get-JsonProp $manifestObj "schema_version"
        if ($null -eq $schemaVer -or [int]$schemaVer -lt 2) {
            [void]$manifestIssues.Add("schema_version must be >= 2 (I24 pinned producer recipe/patch contract)")
        }
        if ((Get-JsonProp $manifestObj "notice_document") -ne "THIRD_PARTY_NOTICES.md") {
            [void]$manifestIssues.Add("notice_document must equal 'THIRD_PARTY_NOTICES.md'")
        }
        if ((Get-JsonProp $manifestObj "combined_distribution_license") -ne "GPL-3.0") {
            [void]$manifestIssues.Add("combined_distribution_license must equal 'GPL-3.0'")
        }
        $offerYears = Get-JsonProp $manifestObj "written_offer_years"
        if ($null -eq $offerYears -or [int]$offerYears -lt 3) {
            [void]$manifestIssues.Add("written_offer_years must be >= 3")
        }

        $gateReqs = Get-JsonProp $manifestObj "release_gate_requirements"
        $forbiddenWfNames = @()
        if ($null -eq $gateReqs) {
            [void]$manifestIssues.Add("missing release_gate_requirements section")
        } else {
            foreach ($flag in @(
                "require_valid_manifest_in_ci",
                "require_verified_engine_sha256_stamp_before_publish",
                "forbid_publish_when_allow_missing_engine",
                "forbid_publish_when_allow_unverified_engine_sha",
                "require_release_provenance_artifact",
                "require_post_build_installer_payload_verification",
                "require_exact_pinned_recipe_file",
                "require_verified_producer_recipe_content",
                "require_digest_bound_producer_attestation",
                "forbid_heuristic_recipe_selection",
                "forbid_wildcard_workflow_recipe_discovery",
                "forbid_unverified_third_party_empty_patches",
                "forbid_directory_recipe_paths",
                "forbid_unpinned_branch_refs"
            )) {
                if ((Get-JsonProp $gateReqs $flag) -ne $true) {
                    [void]$manifestIssues.Add("release_gate_requirements.$flag must be true")
                }
            }
            $forbiddenWfNames = @(Get-JsonProp $gateReqs "forbidden_generic_workflow_names" | ForEach-Object { ("" + $_).Trim().ToLowerInvariant() })
            foreach ($reqBanWf in @("ci.yml", "lint.yml")) {
                if (-not ($forbiddenWfNames -contains $reqBanWf)) {
                    [void]$manifestIssues.Add("release_gate_requirements.forbidden_generic_workflow_names must reject '$reqBanWf'")
                }
            }
        }

        $components = @(Get-JsonProp $manifestObj "components")
        $compById = @{}
        foreach ($c in $components) {
            $cid = Get-JsonProp $c "id"
            if (-not [string]::IsNullOrWhiteSpace($cid)) {
                $compById[$cid] = $c
            }
        }

        foreach ($reqId in @("linkpulse", "moonlight-common-c", "linkpulse-engine-win", "linkpulse-engine-mac", "ffmpeg-windows-shared")) {
            if (-not $compById.ContainsKey($reqId)) {
                [void]$manifestIssues.Add("missing required component '$reqId'")
            }
        }

        # Verify in-repo vs CI-bundled vs CI-self-built provenance scope separation
        if ($compById.ContainsKey("linkpulse")) {
            if ((Get-JsonProp $compById["linkpulse"] "provenance_scope") -ne "in_repo_verified") {
                [void]$manifestIssues.Add("linkpulse provenance_scope must be 'in_repo_verified'")
            }
        }
        if ($compById.ContainsKey("moonlight-common-c")) {
            $ml = $compById["moonlight-common-c"]
            if ((Get-JsonProp $ml "provenance_scope") -ne "in_repo_verified") {
                [void]$manifestIssues.Add("moonlight-common-c provenance_scope must be 'in_repo_verified'")
            }
            $mlPin = ("" + (Get-JsonProp $ml "pinned_git_tree_sha")).ToLowerInvariant()
            if ($mlPin -ne $script:ApprovedMoonlightTreeSha) {
                [void]$manifestIssues.Add("moonlight-common-c pinned_git_tree_sha mismatch ($mlPin != $($script:ApprovedMoonlightTreeSha))")
            }
            if (-not [string]::IsNullOrWhiteSpace($actualMoonlightTreeSha) -and $mlPin -ne $actualMoonlightTreeSha) {
                [void]$manifestIssues.Add("moonlight-common-c manifest hash differs from git HEAD tree ($mlPin != $actualMoonlightTreeSha)")
            }
        }
        foreach ($extId in @("linkpulse-engine-win", "linkpulse-engine-mac")) {
            if ($compById.ContainsKey($extId)) {
                $ext = $compById[$extId]
                if ((Get-JsonProp $ext "provenance_scope") -ne "ci_bundled_external") {
                    [void]$manifestIssues.Add("$extId provenance_scope must be 'ci_bundled_external'")
                }
                $csReq = Get-JsonProp $ext "corresponding_source_requirements"
                if ($null -eq $csReq) {
                    [void]$manifestIssues.Add("$extId missing corresponding_source_requirements")
                } else {
                    foreach ($csBool in @(
                        "forbid_wildcard_workflow_discovery",
                        "require_producer_recipe_content_verification",
                        "forbid_directory_recipes",
                        "forbid_unpinned_branch_refs",
                        "require_accessible_source_ref_in_ci",
                        "require_source_archive_sha256_in_ci",
                        "require_accessible_recipe_file_in_ci",
                        "require_patch_series_manifest_in_ci",
                        "require_sha256_verification_stamp",
                        "require_provenance_artifact_attachment"
                    )) {
                        if ((Get-JsonProp $csReq $csBool) -ne $true) {
                            [void]$manifestIssues.Add("$extId corresponding_source_requirements.$csBool must be true")
                        }
                    }
                    $srcTpl = "" + (Get-JsonProp $csReq "source_archive_url_template")
                    if ($srcTpl.IndexOf("{commit_sha}", [System.StringComparison]::Ordinal) -lt 0 -or $srcTpl -match "(?i)(/refs/heads/|/main|/master)") {
                        [void]$manifestIssues.Add("$extId source_archive_url_template must pin to {commit_sha}: $srcTpl")
                    }
                    $recTpl = "" + (Get-JsonProp $csReq "recipe_file_url_template")
                    if ($recTpl.IndexOf("/blob/{commit_sha}/{recipe_file_path}", [System.StringComparison]::Ordinal) -lt 0 -or $recTpl -match "(?i)/tree/") {
                        [void]$manifestIssues.Add("$extId recipe_file_url_template must pin to /blob/{commit_sha}/{recipe_file_path}: $recTpl")
                    }
                    $candRecipes = @(Get-JsonProp $csReq "producer_recipe_candidates")
                    if ($candRecipes.Count -eq 0) {
                        [void]$manifestIssues.Add("$extId producer_recipe_candidates must be non-empty")
                    } else {
                        foreach ($cr in $candRecipes) {
                            $crStr = ("" + $cr).Trim()
                            if ($crStr.EndsWith("/") -or $crStr -match "(?i)^(\.github|scripts|cmake|patches)$" -or $crStr.Contains("*")) {
                                [void]$manifestIssues.Add("$extId producer_recipe_candidates contains forbidden directory or wildcard '$crStr'")
                            }
                            $crBase = [System.IO.Path]::GetFileName($crStr).ToLowerInvariant()
                            if ($forbiddenWfNames -contains $crBase) {
                                [void]$manifestIssues.Add("$extId producer_recipe_candidates contains forbidden generic workflow '$crStr'")
                            }
                        }
                    }
                    if (@(Get-JsonProp $csReq "required_workflow_artifact_tokens").Count -eq 0) {
                        [void]$manifestIssues.Add("$extId required_workflow_artifact_tokens must be non-empty")
                    }
                    if (@(Get-JsonProp $csReq "required_workflow_build_tokens").Count -eq 0) {
                        [void]$manifestIssues.Add("$extId required_workflow_build_tokens must be non-empty")
                    }
                    $prodAtt = Get-JsonProp $csReq "producer_attestation"
                    if ($null -eq $prodAtt) {
                        [void]$manifestIssues.Add("$extId corresponding_source_requirements missing producer_attestation object (I24)")
                    } else {
                        if ((Get-JsonProp $prodAtt "require_digest_bound_attestation") -ne $true) {
                            [void]$manifestIssues.Add("$extId producer_attestation.require_digest_bound_attestation must be true")
                        }
                        if ((Get-JsonProp $prodAtt "heuristic_recipe_selection_forbidden") -ne $true) {
                            [void]$manifestIssues.Add("$extId producer_attestation.heuristic_recipe_selection_forbidden must be true")
                        }
                        $attFiles = @(Get-JsonProp $prodAtt "attestation_filenames")
                        foreach ($reqAttFile in @("SOURCE_PROVENANCE.json", "corresponding-source.json")) {
                            if (-not ($attFiles -contains $reqAttFile)) {
                                [void]$manifestIssues.Add("$extId producer_attestation.attestation_filenames missing '$reqAttFile'")
                            }
                        }
                        $attFields = @(Get-JsonProp $prodAtt "required_attestation_fields")
                        foreach ($reqAttField in @("binary_sha256", "commit_sha", "recipe_file_path", "recipe_sha256", "applied_patches")) {
                            if (-not ($attFields -contains $reqAttField)) {
                                [void]$manifestIssues.Add("$extId producer_attestation.required_attestation_fields missing '$reqAttField'")
                            }
                        }
                    }
                    $reqMeta = @(Get-JsonProp $csReq "required_metadata_fields")
                    foreach ($mfName in @("source_archive_url", "source_archive_sha256", "recipe_file", "recipe_file_sha256", "producer_recipe_verified", "producer_attestation_verified", "producer_attestation_sha256", "patch_files", "patch_series_sha256", "patch_manifest_file")) {
                        if (-not ($reqMeta -contains $mfName)) {
                            [void]$manifestIssues.Add("$extId required_metadata_fields missing '$mfName'")
                        }
                    }
                }
            }
        }
        if ($compById.ContainsKey("ffmpeg-windows-shared")) {
            $ff = $compById["ffmpeg-windows-shared"]
            if ((Get-JsonProp $ff "provenance_scope") -ne "ci_self_built_from_verified_upstream") {
                [void]$manifestIssues.Add("ffmpeg-windows-shared provenance_scope must be 'ci_self_built_from_verified_upstream'")
            }
            $binDist = Get-JsonProp $ff "binary_distribution"
            if ((Get-JsonProp $binDist "producer_mode") -ne "self_built_in_ci") {
                [void]$manifestIssues.Add("ffmpeg-windows-shared binary_distribution.producer_mode must be 'self_built_in_ci'")
            }
            if ((Get-JsonProp $binDist "producer_recipe_path") -ne ".github/workflows/build-windows-allinone.yml") {
                [void]$manifestIssues.Add("ffmpeg-windows-shared binary_distribution.producer_recipe_path must equal '.github/workflows/build-windows-allinone.yml'")
            }
            $binProvider = "" + (Get-JsonProp $binDist "provider")
            if ($binProvider -match "(?i)GyanD|codexffmpeg") {
                [void]$manifestIssues.Add("ffmpeg-windows-shared must NOT rely on opaque third-party GyanD/codexffmpeg binary without producer recipe/patch verification")
            }
            $ffCs = Get-JsonProp $ff "corresponding_source_requirements"
            if ($null -eq $ffCs) {
                [void]$manifestIssues.Add("ffmpeg-windows-shared missing corresponding_source_requirements")
            } else {
                if ($null -ne (Get-JsonProp $ffCs "build_recipe_repository")) {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared must NOT contain unpinned build_recipe_repository pointer")
                }
                if ((Get-JsonProp $ffCs "forbid_unverified_third_party_binaries") -ne $true) {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared forbid_unverified_third_party_binaries must be true")
                }
                if (("" + (Get-JsonProp $ffCs "source_archive_url")) -ne "https://ffmpeg.org/releases/ffmpeg-7.1.1.tar.xz") {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared source_archive_url must equal exact FFmpeg 7.1.1 tarball URL")
                }
                if (("" + (Get-JsonProp $ffCs "source_archive_sha256")).ToLowerInvariant() -ne $script:PinnedFfmpegSourceTarballSha256) {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared source_archive_sha256 mismatch")
                }
                if (("" + (Get-JsonProp $ffCs "official_git_commit_sha")).ToLowerInvariant() -ne $script:PinnedFfmpegCommitSha) {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared official_git_commit_sha mismatch")
                }
                $expectedUpCfgUrl = "https://github.com/FFmpeg/FFmpeg/blob/$($script:PinnedFfmpegCommitSha)/configure"
                if (("" + (Get-JsonProp $ffCs "upstream_configure_url")) -ne $expectedUpCfgUrl) {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared upstream_configure_url must equal '$expectedUpCfgUrl'")
                }
                if (("" + (Get-JsonProp $ffCs "upstream_configure_sha256")).ToLowerInvariant() -ne $script:PinnedFfmpegUpstreamConfigureSha256) {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared upstream_configure_sha256 mismatch")
                }
                if (("" + (Get-JsonProp $ffCs "ffmpeg_producer_recipe_path")) -ne ".github/workflows/build-windows-allinone.yml") {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared ffmpeg_producer_recipe_path must equal '.github/workflows/build-windows-allinone.yml'")
                }
                $ffProdTpl = "" + (Get-JsonProp $ffCs "ffmpeg_producer_recipe_url_template")
                if ($ffProdTpl.IndexOf("/blob/{commit_sha}/.github/workflows/build-windows-allinone.yml", [System.StringComparison]::Ordinal) -lt 0) {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared ffmpeg_producer_recipe_url_template must pin to /blob/{commit_sha}/.github/workflows/build-windows-allinone.yml")
                }
                if (("" + (Get-JsonProp $ffCs "patch_source_directory")) -ne "patches/ffmpeg") {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared patch_source_directory must equal 'patches/ffmpeg'")
                }
                if (("" + (Get-JsonProp $ffCs "patch_verification_mode")) -ne "self_built_in_ci_from_verified_upstream_tarball") {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared patch_verification_mode must equal 'self_built_in_ci_from_verified_upstream_tarball'")
                }
                if (("" + (Get-JsonProp $ffCs "ffmpeg_configure_flags_file")) -ne "dist/ffmpeg-configure-flags.txt") {
                    [void]$manifestIssues.Add("ffmpeg-windows-shared ffmpeg_configure_flags_file must equal 'dist/ffmpeg-configure-flags.txt'")
                }
                $reqFlags = @(Get-JsonProp $ffCs "required_configure_flags")
                foreach ($rf in @("--enable-gpl", "--enable-version3", "--enable-shared", "--toolchain=msvc")) {
                    if (-not ($reqFlags -contains $rf)) {
                        [void]$manifestIssues.Add("ffmpeg-windows-shared required_configure_flags must include '$rf'")
                    }
                }
                $ffReqMeta = @(Get-JsonProp $ffCs "required_metadata_fields")
                foreach ($mfName in @("ffmpeg_producer_recipe_url", "ffmpeg_producer_recipe_sha256", "patch_source_directory", "patch_files", "patch_series_sha256", "bundled_dll_sha256s")) {
                    if (-not ($ffReqMeta -contains $mfName)) {
                        [void]$manifestIssues.Add("ffmpeg-windows-shared required_metadata_fields missing '$mfName'")
                    }
                }
            }
        }

        # Reject placeholder values anywhere inside components
        $placeholderPatterns = @(Get-JsonProp $gateReqs "reject_placeholder_patterns")
        if ($placeholderPatterns.Count -eq 0) {
            $placeholderPatterns = @("TBD", "TODO", "PLACEHOLDER", "CHANGEME", "UNKNOWN", "N/A", "example.com")
        }
        $phHits = New-Object System.Collections.ArrayList
        Test-ObjectContainsPlaceholder -Node $components -PathLabel "components" -Patterns $placeholderPatterns -OutHits $phHits
        foreach ($ph in $phHits) {
            [void]$manifestIssues.Add($ph)
        }

        # Cross-check THIRD_PARTY_NOTICES.md and CI workflows align on pinned I23/I24 artifacts
        if (Test-Path -LiteralPath $noticesPath -PathType Leaf) {
            $nt = Read-Utf8Text $noticesPath
            foreach ($ntTok in @(
                "docs/compliance/corresponding_source_manifest.json",
                $script:PinnedFfmpegSourceTarballSha256,
                ("https://github.com/FFmpeg/FFmpeg/blob/" + $script:PinnedFfmpegCommitSha + "/configure"),
                $script:PinnedFfmpegUpstreamConfigureSha256,
                "self_built_in_ci",
                "ffmpeg_producer_recipe_url",
                "ffmpeg_producer_recipe_sha256",
                "producer_recipe_candidates",
                "patches/ffmpeg",
                "patch_series_sha256",
                "ffmpeg-configure-flags.txt",
                "installer-payload-manifest.json"
            )) {
                if ($nt.IndexOf($ntTok, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
                    [void]$manifestIssues.Add("THIRD_PARTY_NOTICES.md missing aligned token '$ntTok'")
                }
            }
            if ($nt -match '(?i)GyanD|codexffmpeg') {
                [void]$manifestIssues.Add("THIRD_PARTY_NOTICES.md still cites third-party GyanD/codexffmpeg binary provenance instead of self-built FFmpeg CI recipe")
            }
        }
        foreach ($ciRel in @(".github/workflows/build-windows-allinone.yml", ".github/workflows/build-macos-allinone.yml")) {
            $ciFull = Resolve-RepoPath $ciRel
            if (-not (Test-Path -LiteralPath $ciFull -PathType Leaf)) {
                [void]$manifestIssues.Add("missing CI workflow $ciRel")
            } else {
                $ciText = Read-Utf8Text $ciFull
                foreach ($ciTok in @(
                    "docs/compliance/corresponding_source_manifest.json",
                    "corresponding-source-provenance-",
                    "patch-series-manifest-",
                    "producer_recipe_candidates",
                    "producer_attestation",
                    "require_digest_bound_attestation",
                    "heuristic_recipe_selection_forbidden",
                    "recipe_sha256",
                    "applied_patches",
                    "producer_attestation_verified",
                    "producer_attestation_sha256",
                    "producer_recipe_verified",
                    "source_archive_sha256",
                    "recipe_file",
                    "patch_series_sha256"
                )) {
                    if ($ciText.IndexOf($ciTok, [System.StringComparison]::Ordinal) -lt 0) {
                        [void]$manifestIssues.Add("$ciRel missing required I24 provenance contract token '$ciTok'")
                    }
                }
            }
        }
    }
}

if ($manifestIssues.Count -eq 0) {
    Add-CheckResult -Id "RL-09" -Name "Corresponding-source manifest contract & CI/notices alignment" -Passed $true -Detail "docs/compliance/corresponding_source_manifest.json schema v2 valid JSON, 0 placeholders, exact declared engine producer recipes & self-built FFmpeg producer/patch contract match THIRD_PARTY_NOTICES.md & CI workflows"
} else {
    Add-CheckResult -Id "RL-09" -Name "Corresponding-source manifest contract & CI/notices alignment" -Passed $false -Detail ($manifestIssues -join "; ")
}

# ----------------------------------------------------------------------------
# Summary & deterministic exit code
# ----------------------------------------------------------------------------
$totalCount = $script:CheckResults.Count
$passCount = @($script:CheckResults | Where-Object { $_.Passed }).Count
$failCount = @($script:CheckResults | Where-Object { -not $_.Passed }).Count

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host ("  Summary: Total={0} | Passed={1} | Failed={2}" -f $totalCount, $passCount, $failCount) -ForegroundColor $(if ($failCount -eq 0) { "Green" } else { "Red" })
Write-Host "========================================================================" -ForegroundColor Cyan

if ($failCount -gt 0 -or $totalCount -eq 0) {
    exit 1
}
exit 0
