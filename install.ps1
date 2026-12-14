# Install Vorda on Windows (x86_64; Windows on Arm runs it under x64 emulation):
#   irm https://github.com/Ken-Jee/vorda/releases/latest/download/install.ps1 | iex
# Downloads the Windows release, checks its SHA-256 checksum, and puts vorda.exe in
# %LOCALAPPDATA%\Programs\Vorda\bin (set VORDA_INSTALL_DIR to pick another folder, or
# VORDA_VERSION=0.3.1 to install a specific version). Adds that folder to your user PATH
# once unless VORDA_NO_MODIFY_PATH=1 is set.
# VORDA_INSTALL_FROM=DIR installs offline from a local folder with SHA256SUMS and release
# executables, checking the checksum without downloading anything.
# When minisign is on PATH, requires and verifies SHA256SUMS.minisig and the executable's
# .minisig with the Vorda release key, stopping without installing if either is missing or
# invalid; otherwise checks SHA-256 only. Saves vorda.exe.minisig beside the executable
# when present, so vorda verify-self can check the installed copy.
# Works in Windows PowerShell 5.1 and PowerShell 7. Everything runs inside Install-Vorda,
# so a cut-off download runs nothing.

function Install-Vorda {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $repo = 'Ken-Jee/vorda'
    $docs = "https://github.com/$repo/blob/main/docs/install.md"
    # Vorda release public key (rust/release/vorda-release.pub, key ID 57E5204A70E3811B).
    $releaseKey = 'RWQbgeNwSiDlVx1es199wQE3gUxSQV2A91DIV+24xn3O8WTVFxZUh0qG' # gitleaks:allow (public key)
    $target = 'x86_64-pc-windows-msvc'

    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($arch -ne 'AMD64' -and $arch -ne 'ARM64') {
        throw "no download is available for Windows $arch (only x86_64 Windows downloads exist today); you can build from source at $docs"
    }

    $dir = if ($env:VORDA_INSTALL_DIR) { $env:VORDA_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\Vorda\bin' }
    $dir = [IO.Path]::GetFullPath($dir)
    if ($env:VORDA_INSTALL_FROM) {
        $base = $env:VORDA_INSTALL_FROM
        $fetch = { param($name, $path) Copy-Item -LiteralPath (Join-Path $base $name) -Destination $path }
    } else {
        if ($env:VORDA_VERSION) {
            $base = "https://github.com/$repo/releases/download/v$($env:VORDA_VERSION -replace '^v', '')"
        } else {
            $base = "https://github.com/$repo/releases/latest/download"
        }
        # Windows PowerShell 5.1 may default to TLS 1.0; GitHub needs TLS 1.2.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $fetch = { param($name, $path) Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $path }
    }
    $get = {
        param($name, $path, $why)
        try { & $fetch $name $path } catch { throw "could not download $name from ${base}: $($_.Exception.Message)$why" }
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "could not download $name from $base$why" }
    }
    $minisign = Get-Command minisign -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $check = {
        param($file, $sig, $label)
        & $minisign.Source -V -q -P $releaseKey -m $file -x $sig *> $null
        if ($LASTEXITCODE -ne 0) { throw "$label failed signature verification; nothing was installed." }
    }

    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $dest = Join-Path $dir 'vorda.exe'
    $tmp = "$dest.update"
    $pending = Join-Path $tmp 'pending'
    $running = Join-Path $tmp 'running'
    # The self-updater can recover the same journal. Delete-on-close releases
    # the lock even if the process is killed between two renames.
    try {
        $lock = [IO.FileStream]::new("$tmp.lock", [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite,
            [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose)
    } catch [IO.IOException] {
        throw "cannot lock $tmp.lock. If another update is running, wait for it to finish and retry. $($_.Exception.Message)"
    }
    $recover = {
        if (!(Test-Path -LiteralPath $tmp)) { return }
        if (((Get-Item -LiteralPath $tmp -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            !(Test-Path -LiteralPath (Join-Path $tmp 'owner') -PathType Leaf)) {
            throw "cannot recover $tmp. Check that no update is running, then move $tmp aside and retry the installer."
        }
        if (Test-Path -LiteralPath $pending) {
            foreach ($ext in @('', '.minisig')) {
                $old = Join-Path $tmp "old$ext"
                $restore = Test-Path -LiteralPath $old -PathType Leaf
                if (!$restore -and !(Test-Path -LiteralPath (Join-Path $tmp "absent$ext"))) { continue }
                if (Test-Path -LiteralPath "$dest$ext") {
                    if ($ext -eq '') {
                        Move-Item -LiteralPath $dest -Destination (Join-Path $tmp 'displaced')
                    } else {
                        Remove-Item -LiteralPath "$dest$ext" -Force
                    }
                }
                if ($restore) { Move-Item -LiteralPath $old -Destination "$dest$ext" }
            }
            Remove-Item -LiteralPath $pending
        }
        foreach ($file in @($running, (Join-Path $tmp 'displaced'))) {
            if (Test-Path -LiteralPath $file) {
                try { Remove-Item -LiteralPath $file -Force }
                catch { Move-Item -LiteralPath $file -Destination "$dest.old.$([Guid]::NewGuid().ToString('N'))" }
            }
        }
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }
    try {
        & $recover
        New-Item -ItemType Directory -Path $tmp | Out-Null
        [IO.File]::WriteAllText((Join-Path $tmp 'owner'), "$PID")
        $sums = Join-Path $tmp 'SHA256SUMS'
        & $get 'SHA256SUMS' $sums ''
        # With minisign on PATH, SHA256SUMS must carry a valid release signature.
        if ($minisign) {
            & $get 'SHA256SUMS.minisig' "$sums.minisig" '; nothing was installed. Releases before v0.2.0 are unsigned.'
            & $check $sums "$sums.minisig" 'SHA256SUMS.minisig'
        }
        $pattern = '^([0-9a-f]{64})  (vorda-[0-9A-Za-z.+-]+-' + [regex]::Escape($target) + '\.exe)$'
        $line = Get-Content -LiteralPath $sums | Where-Object { $_ -cmatch $pattern } | Select-Object -First 1
        if (-not $line) { throw "this release has no download for $target in SHA256SUMS" }
        $null = $line -cmatch $pattern
        $expected = $Matches[1]
        $name = $Matches[2]

        $exe = Join-Path $tmp 'vorda.exe'
        & $get $name $exe ''
        $actual = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "checksum check failed for $name (expected $expected, got $actual); nothing was installed" }
        # The executable's own signature lets vorda verify-self check this copy later.
        $sig = "$exe.minisig"
        if ($minisign) {
            & $get "$name.minisig" $sig '; nothing was installed.'
            & $check $exe $sig "$name.minisig"
        } else {
            # Best effort; an empty file is not a signature.
            try { & $fetch "$name.minisig" $sig } catch {
                if (Test-Path -LiteralPath $sig) { Remove-Item -LiteralPath $sig }
            }
            if ((Test-Path -LiteralPath $sig) -and (Get-Item -LiteralPath $sig).Length -eq 0) { Remove-Item -LiteralPath $sig }
        }

        foreach ($ext in @('', '.minisig')) {
            if (Test-Path -LiteralPath "$dest$ext") {
                $item = Get-Item -LiteralPath "$dest$ext" -Force
                if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw "not a regular file: $dest$ext"
                }
                Copy-Item -LiteralPath "$dest$ext" -Destination (Join-Path $tmp "old$ext")
            } else {
                [IO.File]::WriteAllText((Join-Path $tmp "absent$ext"), '')
            }
        }
        [IO.File]::WriteAllText($pending, '')
        if (Test-Path -LiteralPath $dest) {
            # A running executable can be renamed but cannot be overwritten.
            Move-Item -LiteralPath $dest -Destination $running
        }
        Move-Item -LiteralPath $exe -Destination $dest
        if (Test-Path -LiteralPath $sig) {
            $sigHash = (Get-FileHash -LiteralPath $sig -Algorithm SHA256).Hash
            Move-Item -LiteralPath $sig -Destination "$dest.minisig" -Force
            if ((Get-FileHash -LiteralPath "$dest.minisig" -Algorithm SHA256).Hash -ne $sigHash) {
                throw 'installed signature changed'
            }
        } elseif (Test-Path -LiteralPath "$dest.minisig") {
            Remove-Item -LiteralPath "$dest.minisig" -Force
        }
        if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
            throw 'installed checksum changed'
        }
        Remove-Item -LiteralPath $pending
    } finally {
        try { & $recover } finally { $lock.Dispose() }
    }

    Write-Host "Installed vorda ($name) to $dest."
    if ($minisign) {
        Write-Host 'Verified SHA256SUMS and executable signatures (Vorda release key 57E5204A70E3811B) and SHA-256 checksum.'
    } else {
        Write-Host 'Verified SHA-256 checksum only (minisign not found on PATH; install minisign, for example with winget install jedisct1.minisign, to also check the release signature).'
    }
    # GetFullPath throws on entries such as quoted folders; those never match.
    $onPath = ($env:Path -split ';') | Where-Object {
        if (-not $_) { return $false }
        try { [IO.Path]::GetFullPath($_.TrimEnd('\')) -eq $dir.TrimEnd('\') } catch { $false }
    }
    if (-not $onPath) {
        if ($env:VORDA_NO_MODIFY_PATH) {
            Write-Host "Add $dir to your PATH to run vorda, for example: `$env:Path = `"$dir;`$env:Path`""
        } else {
            Add-VordaToPath $dir
        }
    }
    Write-Host 'Next: run vorda setup to choose offline or online advisories and scan this machine.'
}

# Add dir to the user PATH once, keeping the registry value's unexpanded %VARIABLES%.
function Add-VordaToPath($dir) {
    $key = Get-Item -LiteralPath 'HKCU:\Environment'
    $current = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $entries = $current -split ';' | Where-Object { $_ }
    if ($entries -notcontains $dir) {
        $value = (@($entries) + $dir) -join ';'
        New-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -PropertyType ExpandString -Value $value -Force | Out-Null
        # Setting a user variable through .NET tells open programs (such as Explorer) that the
        # environment changed, so new terminals see the new PATH without signing out.
        [Environment]::SetEnvironmentVariable('VORDA_INSTALL_PATH_REFRESH', '1', 'User')
        [Environment]::SetEnvironmentVariable('VORDA_INSTALL_PATH_REFRESH', $null, 'User')
    }
    $env:Path = "$dir;$env:Path"
    Write-Host "Added $dir to your user PATH. Open a new terminal window so you can run vorda."
}

try {
    Install-Vorda
} catch {
    [Console]::Error.WriteLine("vorda install: $($_.Exception.Message)")
    # Run as a file (powershell -File install.ps1): exit 1. Piped into iex: leave the window open.
    if ($PSCommandPath) { exit 1 }
}
