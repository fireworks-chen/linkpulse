<#
.SYNOPSIS
    Automated LinkPulse Release Compliance & Security Red-Line Verification Script.

.DESCRIPTION
    Windows PowerShell 5.1 strictly compatible, repeatable release gate verifier.
    Checks all LinkPulse GPLv3 compliance, driver manifest hygiene, privacy red lines,
    mock-data removal, moonlight-common-c patch hygiene, and GitHub Actions release
    security gates. Outputs per-item PASS/FAIL results and exits 0 only if all pass.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-release.ps1
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = ""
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

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  LinkPulse Release Verification Suite (PowerShell $($PSVersionTable.PSVersion))" -ForegroundColor Cyan
Write-Host "  Repository Root: $RepoRoot" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host ""

# ----------------------------------------------------------------------------
# Check 1: Required compliance, security, and frozen C-ABI files exist & non-empty
# ----------------------------------------------------------------------------
$requiredFiles = @(
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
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
    Add-CheckResult -Id "RL-01" -Name "Required compliance, security & FFI contract files" -Passed $true -Detail ("All 5 files present & non-empty (" + ($fileSizes -join ", ") + ")")
} else {
    Add-CheckResult -Id "RL-01" -Name "Required compliance, security & FFI contract files" -Passed $false -Detail ("Missing or empty: " + ($missingOrEmpty -join "; "))
}

# ----------------------------------------------------------------------------
# Check 2: THIRD_PARTY_NOTICES.md Wave 0-2 dependencies, SudoVDA, prohibited drivers & review ref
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
        "docs/compliance/ios_gplv3_review.md"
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
        Add-CheckResult -Id "RL-02" -Name "THIRD_PARTY_NOTICES.md audit coverage" -Passed $true -Detail "Wave 0-2 deps, SudoVDA self-sign disclosure, prohibited driver policy, GPL source offers & ios_gplv3_review.md ref verified"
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
# Check 4: Zero ViGEmBus / VB-Cable / Steam proprietary audio driver packaging logic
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

if ($driverHits.Count -eq 0) {
    Add-CheckResult -Id "RL-04" -Name "Prohibited drivers absent (ViGEmBus / VB-Cable / Steam audio)" -Passed $true -Detail ("Scanned {0} packaging/code/workflow files; 0 references found" -f $driverScanFiles.Count)
} else {
    Add-CheckResult -Id "RL-04" -Name "Prohibited drivers absent (ViGEmBus / VB-Cable / Steam audio)" -Passed $false -Detail ("Prohibited driver references found: " + ($driverHits -join "; "))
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
# Check 7: third_party/moonlight-common-c has 0 network-layer C patches (git diff HEAD clean)
# ----------------------------------------------------------------------------
$moonlightDir = Resolve-RepoPath "third_party/moonlight-common-c"
$moonlightIssues = New-Object System.Collections.ArrayList

if (-not (Test-Path -LiteralPath $moonlightDir -PathType Container)) {
    [void]$moonlightIssues.Add("third_party/moonlight-common-c directory missing")
} else {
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
    Add-CheckResult -Id "RL-07" -Name "third_party/moonlight-common-c 0 C patches (git diff HEAD clean)" -Passed $true -Detail "git diff HEAD clean, working tree clean, 0 LinkPulse C patches in moonlight-common-c"
} else {
    Add-CheckResult -Id "RL-07" -Name "third_party/moonlight-common-c 0 C patches (git diff HEAD clean)" -Passed $false -Detail ($moonlightIssues -join "; ")
}

# ----------------------------------------------------------------------------
# Check 8: .github/workflows/*.yml formal tag release gates & compliance checks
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

        # Every release workflow must enforce LICENSE + THIRD_PARTY_NOTICES.md
        if ($wfText.IndexOf("LICENSE", [System.StringComparison]::Ordinal) -lt 0 -or
            $wfText.IndexOf("THIRD_PARTY_NOTICES.md", [System.StringComparison]::Ordinal) -lt 0) {
            [void]$wfIssues.Add("${wfName}: missing mandatory LICENSE and/or THIRD_PARTY_NOTICES.md check")
        }

        # Workflows exposing allow_missing_engine / allow_unverified_engine_sha must hard-block them on formal tags/releases
        $hasBypassSwitch = ($wfText -match "allow_missing_engine") -or ($wfText -match "allow_unverified_engine_sha")
        if ($hasBypassSwitch) {
            # Verify inputs default to false (never default: true)
            if ($wfText -match "(?s)allow_missing_engine:\s*(?:[^\r\n]*\r?\n){1,6}\s*default:\s*true\b") {
                [void]$wfIssues.Add("${wfName}: allow_missing_engine defaults to true (must be false)")
            }
            if ($wfText -match "(?s)allow_unverified_engine_sha:\s*(?:[^\r\n]*\r?\n){1,6}\s*default:\s*true\b") {
                [void]$wfIssues.Add("${wfName}: allow_unverified_engine_sha defaults to true (must be false)")
            }

            # Verify formal tag / release detection exists (refs/tags/* + github.ref_type + workflow_dispatch)
            $hasTagDetection = ($wfText -match "refs/tags/\*") -and ($wfText -match "github\.ref_type") -and ($wfText -match "workflow_dispatch")
            if (-not $hasTagDetection) {
                [void]$wfIssues.Add("${wfName}: missing formal tag/workflow_dispatch detection gate")
            }

            # Verify explicit hard-blocking logic for BOTH allow_missing_engine and allow_unverified_engine_sha
            $blocksMissingOnFormal = ($wfText -match "RELEASE GATE BLOCKED.*allow_missing_engine") -and ($wfText -match "IS_FORMAL_RELEASE")
            $blocksShaOnFormal = ($wfText -match "RELEASE GATE BLOCKED.*allow_unverified_engine_sha") -and ($wfText -match "IS_FORMAL_RELEASE")
            if (-not $blocksMissingOnFormal) {
                [void]$wfIssues.Add("${wfName}: does not explicitly hard-block allow_missing_engine on formal tag/release builds")
            }
            if (-not $blocksShaOnFormal) {
                [void]$wfIssues.Add("${wfName}: does not explicitly hard-block allow_unverified_engine_sha on formal tag/release builds")
            }
        }

        # macOS workflow must enforce NSMicrophoneUsageDescription ban
        if ($wfName -match "(?i)macos") {
            if ($wfText.IndexOf("NSMicrophoneUsageDescription", [System.StringComparison]::Ordinal) -lt 0) {
                [void]$wfIssues.Add("${wfName}: missing NSMicrophoneUsageDescription rejection gate")
            }
            if ($wfText.IndexOf("FORMAL_RELEASE", [System.StringComparison]::Ordinal) -lt 0) {
                [void]$wfIssues.Add("${wfName}: does not propagate FORMAL_RELEASE to packaging script")
            }
        }
    }
}

if ($wfIssues.Count -eq 0) {
    Add-CheckResult -Id "RL-08" -Name "GitHub Actions release security & compliance gates" -Passed $true -Detail ("Verified workflows (" + ($checkedWorkflows -join ", ") + "): formal tag hard-blocks bypass switches, enforces LICENSE/notices & macOS mic ban")
} else {
    Add-CheckResult -Id "RL-08" -Name "GitHub Actions release security & compliance gates" -Passed $false -Detail ($wfIssues -join "; ")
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
