param(
    [string]$CommitMessage = "Upgrade Steph HUB obfuscator pipeline to v8.0 (deep game-DOM F_P1xF_P2 key, multi-dispatcher CFF VM, lazy CFF _rproto, 9 _hmode clusters, Luau buffer, 24-LRU + sensitive no-cache, monolith-only main.lua)",
    [switch]$RestoreOnly,
    [switch]$AllFiles,
    [switch]$NoPush,
    [switch]$Push
)

$ErrorActionPreference = "Stop"
$RepoDir = "C:\Users\LaptopAT\.gemini\antigravity\scratch\pet99bynhmt"
$LocalPython = "C:\Users\LaptopAT\AppData\Local\Python\bin\python.exe"
$PythonExe = if (Test-Path $LocalPython) { $LocalPython } else { "python" }
$ToolScript = Join-Path $RepoDir "tools\prometheus_vm_obf.py"
$BundlerScript = Join-Path $RepoDir "tools\bundler.py"
$VerifySpongeScript = Join-Path $RepoDir "tools\verify_v5_sponge.py"
$VerifyGcScript = Join-Path $RepoDir "tools\verify_gc_and_upvalues.py"
$VerifyV6Script = Join-Path $RepoDir "tools\verify_v6_luau_obf.py"

Push-Location $RepoDir
try {
    if ($RestoreOnly) {
        Write-Host "[Steph HUB v8.0] Restoring clean unobfuscated sources..." -ForegroundColor Cyan
        & $PythonExe -u $ToolScript --restore
        if ($LASTEXITCODE -ne 0) { throw "Restore failed with exit code $LASTEXITCODE" }
        return
    }

    Write-Host "================================================================================" -ForegroundColor Magenta
    Write-Host "[Steph HUB v8.0] Prometheus Polymorphic Luau Dual-VM Monolith Pipeline (--target=luau)" -ForegroundColor Magenta
    Write-Host "  - Monolith-Only Public Distribution: ONLY main.lua + README.md + .gitignore" -ForegroundColor Gray
    Write-Host "  - Deep Target-Game DOM Key (PS99 + Steal an Egg ReplicatedStorage/workspace + F_P1 x F_P2)" -ForegroundColor Gray
    Write-Host "  - Frame-4 Stack-Depth Anti-Wrap + 1-Line Anti-Beautify + Executor UNC/Chunkname Safety" -ForegroundColor Gray
    Write-Host "  - Multi-Dispatcher CFF VM + Rolling _vst + Lazy CFF _rproto + 9 Unified _hmode Clusters" -ForegroundColor Gray
    Write-Host "  - Zero getfenv/setfenv + Native Luau buffer + 24-Slot LRU + Sensitive No-Cache + Zero _ks Table" -ForegroundColor Gray
    Write-Host "================================================================================" -ForegroundColor Magenta

    if (Test-Path $BundlerScript) {
        Write-Host "[Steph HUB v8.0] Running Pre-Obfuscator Module Bundler Self-Test (tools/bundler.py --self-test)..." -ForegroundColor Cyan
        & $PythonExe -u $BundlerScript --self-test
        if ($LASTEXITCODE -ne 0) { throw "Bundler self-test (tools/bundler.py --self-test) failed with exit code $LASTEXITCODE" }
    }

    $ObfArgs = @("--target=luau", "--bundle")
    if ($AllFiles) { $ObfArgs += "--all-files" }
    Write-Host "[Steph HUB v8.0] Running Backup + v8.0 Luau VM Obfuscator ($($ObfArgs -join ' ')) + Built-in Verifier..." -ForegroundColor Cyan
    & $PythonExe -u $ToolScript @ObfArgs
    if ($LASTEXITCODE -ne 0) { throw "Obfuscation/Verification failed with exit code $LASTEXITCODE" }

    if (Test-Path $VerifySpongeScript) {
        Write-Host "[Steph HUB v8.0] Running Red-Team Sponge, Deep Game-DOM & Anti-Hook Verifier (tools/verify_v5_sponge.py)..." -ForegroundColor Cyan
        & $PythonExe -u $VerifySpongeScript --skip-v6
        if ($LASTEXITCODE -ne 0) { throw "Red-Team Sponge Verification (verify_v5_sponge.py) failed with exit code $LASTEXITCODE" }
    } else {
        Write-Host "[Steph HUB v8.0] Notice: tools/verify_v5_sponge.py not found, skipping external sponge verifier." -ForegroundColor Yellow
    }

    if (Test-Path $VerifyGcScript) {
        Write-Host "[Steph HUB v8.0] Running getgc(true), Zero-_ks, Lazy Proto & 24-LRU Auditor (tools/verify_gc_and_upvalues.py)..." -ForegroundColor Cyan
        & $PythonExe -u $VerifyGcScript
        if ($LASTEXITCODE -ne 0) { throw "GC & Upvalue Verification (verify_gc_and_upvalues.py) failed with exit code $LASTEXITCODE" }
    } else {
        Write-Host "[Steph HUB v8.0] Notice: tools/verify_gc_and_upvalues.py not found, skipping external GC/upvalue auditor." -ForegroundColor Yellow
    }

    if (Test-Path $VerifyV6Script) {
        Write-Host "[Steph HUB v8.0] Running Comprehensive v8.0 Luau Specification Suite (tools/verify_v6_luau_obf.py)..." -ForegroundColor Cyan
        & $PythonExe -u $VerifyV6Script
        if ($LASTEXITCODE -ne 0) { throw "Comprehensive v8.0 Verification (verify_v6_luau_obf.py) failed with exit code $LASTEXITCODE" }
    } else {
        Write-Host "[Steph HUB v8.0] Notice: tools/verify_v6_luau_obf.py not found, skipping v8.0 verifier." -ForegroundColor Yellow
    }

    Write-Host "[Steph HUB v8.0] All v8.0 Luau build & security verification gates PASSED." -ForegroundColor Green

    if (-not $NoPush) {
        Write-Host "[Steph HUB v8.0] Staging ONLY main.lua, README.md, and .gitignore for GitHub upload (tools/, unobf/, split modules excluded)..." -ForegroundColor Cyan
        $stagePaths = @(
            ".gitignore",
            "README.md",
            "main.lua"
        )
        git add @stagePaths

        # Verify no unobf/, tools/, or split module .lua files are staged
        $staged = git diff --cached --name-only
        if ($staged -match "^unobf/" -or $staged -match "\.unobf\.lua$" -or $staged -match "^tools/" -or $staged -match "^(lib|modules|games)/" -or $staged -match "^(manifest|ps99_engine_v3|Stehp-Hub)\.lua$") {
            throw "SAFETY ABORT: Unobfuscated backup, tools/, or non-monolith split file was staged!"
        }

        $status = git status --porcelain
        if ($status) {
            git commit -m $CommitMessage
            if ($LASTEXITCODE -ne 0) { throw "git commit failed" }
            git push origin main
            if ($LASTEXITCODE -ne 0) { throw "git push origin main failed" }
            $hash = (git rev-parse --short HEAD).Trim()
            Write-Host "[Steph HUB v8.0] Successfully pushed obfuscated v8.0 monolith build to origin/main ($hash)" -ForegroundColor Green
        } else {
            Write-Host "[Steph HUB v8.0] Working tree already clean, nothing to commit." -ForegroundColor Yellow
        }
    }
} finally {
    Pop-Location
}
