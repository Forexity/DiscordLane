@echo off
rem ===========================================================================
rem  DiscordLane v0.1.0 - kur.bat (install)
rem  Steps: discordlane --version -> discordlane probe (both without elevation) -> UAC ->
rem  discordlane install --http-redirect -> discordlane status. Every step runs a private copy
rem  of the verified discordlane.exe. The launcher loads its entire flow into memory
rem  once inside a pre-parsed cmd block; cmd.exe never reads this file again.
rem  Encoding: UTF-8 without BOM, CRLF line endings. Every command and label
rem  line is ASCII; Turkish text appears only in echo lines after chcp 65001.
rem ===========================================================================
setlocal EnableExtensions DisableDelayedExpansion
set "ERRORLEVEL="
set "__APPDIR__="
set "DLANE_FULL_FLOW="
set "DLANE_SELF=%~f0"
set "DLANE_DIR=%~dp0"
for %%I in ("%~dp0..\discordlane.exe") do set "DLANE_EXE=%%~fI"
set "NoDefaultCurrentDirectoryInExePath=1"
for %%I in ("%__APPDIR__%.") do set "DLANE_SYS32=%%~fI"
set "ComSpec=%DLANE_SYS32%\cmd.exe"
set "PATH=%DLANE_SYS32%;%DLANE_SYS32%\Wbem;%DLANE_SYS32%\WindowsPowerShell\v1.0"
set "PSModulePath=%DLANE_SYS32%\WindowsPowerShell\v1.0\Modules"
set "DLANE_PS=%DLANE_SYS32%\WindowsPowerShell\v1.0\powershell.exe"
set "DLANE_SHA256=@DLANE_SHA256@"
set "DLANE_OLDCP="
for /f "tokens=2 delims=:." %%A in ('"%DLANE_SYS32%\chcp.com" ^<nul') do for /f "tokens=1" %%B in ("%%A") do set "DLANE_OLDCP=%%B"
if defined DLANE_OLDCP for /f "delims=0123456789" %%Z in ("%DLANE_OLDCP%") do set "DLANE_OLDCP="
"%DLANE_SYS32%\chcp.com" 65001 <nul >nul 2>&1
title DiscordLane - Kurulum
setlocal EnableDelayedExpansion
(
"!DLANE_PS!" -NoLogo -NoProfile -NonInteractive -Command "$l=[IO.File]::ReadAllLines($env:DLANE_SELF); $e=[Array]::IndexOf($l,'# DLANE engine'); $f=[Array]::IndexOf($l,'# DLANE elevated flow'); $u=[Array]::IndexOf($l,'# DLANE elevation'); $m=[Array]::IndexOf($l,'# DLANE main flow'); if ($e -lt 0 -or $f -le $e -or $u -le $f -or $m -le $u) {exit 9}; $script:DlaneElevatedCode=(@($l[$e..($u-1)]) + @('Invoke-DlaneElevatedFlow; exit $script:DlaneFlowRc')) -join [char]10; . ([ScriptBlock]::Create($l[$e..($l.Length-1)] -join [char]10))"
set "DLANE_RC=!errorlevel!"
if defined DLANE_OLDCP "!DLANE_SYS32!\chcp.com" !DLANE_OLDCP! <nul >nul 2>&1
exit /b !DLANE_RC!
)

rem ===========================================================================
rem  Windows PowerShell 5.1 code. cmd.exe never runs the lines below; the
rem  pre-parsed block above loads everything once from the exact marker lines.
rem ===========================================================================
# DLANE engine
# Inputs: DLANE_SELF, DLANE_DIR, DLANE_EXE and the pinned DLANE_SHA256. Exit codes: 4 network path,
# 5 UAC declined, 6 other writers, 7 untrusted owner, 8 reparse point, 9 package failure, 10 elevation.
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules'
$sys = [Environment]::SystemDirectory
$sid = [Security.Principal.SecurityIdentifier]
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
# SYSTEM, Administrators, TrustedInstaller and this account may own or change package paths.
$trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', $me.User.Value)

function Stop-Dlane([int]$Code, [string]$Reason) {
    throw [Management.Automation.ErrorRecord]::new([Exception]::new($Reason), 'DlaneRejected', 'SecurityError', $Code)
}

function Get-DlaneExitCode($Failure) {
    [Console]::Error.WriteLine($Failure.Exception.Message)
    if ($Failure.TargetObject -is [int]) { return $Failure.TargetObject }
    return 9
}

function Normalize-DlaneRc([int]$Code) {
    if ($Code -ge 4 -and $Code -le 10) { return 1 }
    return $Code
}

function Wait-DlaneClose {
    echo ''
    echo ' Pencereyi kapatmak için bir tuşa basın...'
    & "$sys\cmd.exe" /d /c 'pause >nul'
}

# Rejects UNC paths, drive-relative paths and mapped network drives before opening files.
function Assert-DlaneLocalPath([string]$Path) {
    if (-not $Path -or $Path.StartsWith('\\') -or $Path.Length -lt 3 -or $Path[1] -ne ':' -or ($Path[2] -ne '\' -and $Path[2] -ne '/')) { Stop-Dlane 4 "Network path: $Path" }
    try {
        $drive = [IO.DriveInfo]::new($Path.Substring(0, 1))
        if ($drive.DriveType -eq 'Network') { Stop-Dlane 4 "Network drive: $Path" }
    } catch {
        Stop-Dlane 4 "Unverifiable drive: $Path"
    }
}

# Selects the staging base directory (elevated runs always use Windows\Temp, never user TEMP).
function Get-DlaneStageBase {
    if ($elevated) { return ([Environment]::GetFolderPath('Windows') + '\Temp') }
    foreach ($v in 'TMP', 'TEMP', 'USERPROFILE') {
        $raw = [Environment]::GetEnvironmentVariable($v)
        if ($raw) {
            Assert-DlaneLocalPath $raw
            break
        }
    }
    return [IO.Path]::GetTempPath()
}

# Rejects UNC/network staging roots, missing/inaccessible ancestors, and any reparse point in staging ancestry.
function Assert-DlaneStageBase([string]$Base) {
    Assert-DlaneLocalPath $Base
    $full = [IO.Path]::GetFullPath($Base).TrimEnd('\')
    $top = [IO.Path]::GetPathRoot($full)
    $topTrim = $top.TrimEnd('\')
    if (-not $full -or $full -eq $top -or $full -eq $topTrim) { Stop-Dlane 9 "Invalid staging base: $Base" }
    $ancestors = [Collections.Generic.List[string]]::new()
    for ($p = $full; $p -and $p -ne $top -and $p -ne $topTrim; $p = [IO.Path]::GetDirectoryName($p)) {
        $ancestors.Add($p)
    }
    $ancestors.Add($top)
    $ancestors.Reverse()
    foreach ($p in $ancestors) {
        try {
            $attr = [IO.File]::GetAttributes($p)
        } catch {
            Stop-Dlane 9 "Unverifiable staging directory: $p ($($_.Exception.Message))"
        }
        if ($attr -band [IO.FileAttributes]::ReparsePoint) {
            Stop-Dlane 8 "Reparse point: $p"
        }
        if (-not ($attr -band [IO.FileAttributes]::Directory)) {
            Stop-Dlane 9 "Staging path is not a directory: $p"
        }
    }
}

# Checks the package files and every directory below the drive root, which is skipped because
# Windows lets Authenticated Users append there. Another writer on any of these paths could swap
# discordlane.exe or redirect a path component through a junction.
function Assert-DlanePackage {
    Assert-DlaneLocalPath $env:DLANE_SELF
    Assert-DlaneLocalPath $env:DLANE_EXE
    $root = [IO.Path]::GetDirectoryName($env:DLANE_EXE)
    $paths = @($env:DLANE_EXE, $env:DLANE_SELF)
    $dirTop = [IO.Path]::GetPathRoot($env:DLANE_DIR)
    if ($env:DLANE_DIR -and $env:DLANE_DIR -ne $dirTop) { $paths += $env:DLANE_DIR.TrimEnd('\') }
    $top = [IO.Path]::GetPathRoot($root)
    for ($p = $root; $p -and $p -ne $top; $p = [IO.Path]::GetDirectoryName($p)) { $paths += $p }
    foreach ($p in $paths) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { Stop-Dlane 8 "Reparse point: $p" }
        $acl = Microsoft.PowerShell.Security\Get-Acl -LiteralPath $p
        if ($trusted -notcontains $acl.GetOwner($sid).Value) { Stop-Dlane 7 "Untrusted owner: $p" }
        $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
        if ($null -eq $raw.DiscretionaryAcl) { Stop-Dlane 6 "Missing DACL: $p" }
        foreach ($a in $acl.GetAccessRules($true, $true, $sid)) {
            if ($a.AccessControlType -eq 'Allow' -and -not ([int]$a.PropagationFlags -band 2) -and
                $trusted -notcontains $a.IdentityReference.Value -and ([int]$a.FileSystemRights -band 0x500D0156)) {
                Stop-Dlane 6 "Writable by $($a.IdentityReference.Value): $p"
            }
        }
    }
    return 'DLANE_VERIFIED'
}

# Opens discordlane.exe without write sharing, checks its location while it stays open and returns the
# stream rewound after its SHA-256 matched the pinned value.
function Open-DlaneVerified {
    Assert-DlaneLocalPath $env:DLANE_SELF
    Assert-DlaneLocalPath $env:DLANE_EXE
    if ($env:DLANE_SHA256 -notmatch '\A[0-9a-fA-F]{64}\z') { Stop-Dlane 9 'Use the packaged release ZIP or run the CLI directly.' }
    $stream = [IO.File]::Open($env:DLANE_EXE, 'Open', 'Read', 'Read')
    try {
        $verified = Assert-DlanePackage
        if ($verified -isnot [string] -or $verified -cne 'DLANE_VERIFIED') { Stop-Dlane 9 'Package check incomplete' }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') } finally { $sha.Dispose() }
        if ($hash -ne $env:DLANE_SHA256) { Stop-Dlane 9 'Package SHA256 mismatch' }
        $stream.Position = 0
        return $stream
    } catch {
        $stream.Dispose()
        throw
    }
}

# Deletes a staging directory. The image of a process that just exited can stay mapped briefly.
function Remove-DlaneStage([string]$Dir) {
    for ($i = 0; $i -lt 50 -and $Dir -and [IO.Directory]::Exists($Dir); $i++) {
        try { [IO.Directory]::Delete($Dir, $true) } catch { [Threading.Thread]::Sleep(100) }
    }
    if ($Dir -and [IO.Directory]::Exists($Dir)) {
        [Console]::Error.WriteLine("Warning: could not remove temporary directory: $Dir")
    }
}

# Copies the verified bytes into a new private directory and returns the copy. Elevated runs use
# the Windows temp folder with an Administrators-only DACL, so the original path is never run.
function New-DlaneStage {
    $source = Open-DlaneVerified
    try {
        $base = Get-DlaneStageBase
        if ($elevated) {
            $sddl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
        } else {
            $sddl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;' + $me.User.Value + ')'
        }
        Assert-DlaneStageBase $base
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm($sddl)
        $dir = [IO.Path]::Combine($base, 'discordlane-run-' + [Guid]::NewGuid().ToString('N'))
        try {
            [void][IO.Directory]::CreateDirectory($dir, $acl)
            $exe = [IO.Path]::Combine($dir, 'discordlane.exe')
            $copy = [IO.File]::Open($exe, 'CreateNew', 'Write', 'None')
            try { $source.CopyTo($copy) } finally { $copy.Dispose() }
        } catch {
            Remove-DlaneStage $dir
            throw
        }
        return $exe
    } finally {
        $source.Dispose()
    }
}

# Runs the staged copy in this console and returns its exit code, including negative values.
function Invoke-DlaneExe([string]$Exe, [string]$Arguments) {
    $info = [Diagnostics.ProcessStartInfo]::new($Exe, $Arguments)
    $info.UseShellExecute = $false
    $process = [Diagnostics.Process]::Start($info)
    try {
        $process.WaitForExit()
        return $process.ExitCode
    } finally {
        $process.Dispose()
    }
}

# Pre-UAC step: check, stage, run and delete a private copy. Codes 4,6-9 mean discordlane.exe did not start.
function Invoke-DlaneRun([string]$Arguments) {
    $exe = $null
    try { $exe = New-DlaneStage } catch { return Get-DlaneExitCode $_ }
    try {
        $code = Invoke-DlaneExe $exe $Arguments
        if ($code -ge 4 -and $code -le 10) { return 11 }
        return $code
    } catch {
        [Console]::Error.WriteLine($_.Exception.Message)
        return 9
    } finally {
        Remove-DlaneStage ([IO.Path]::GetDirectoryName($exe))
    }
}

# DLANE elevated flow
# Runs elevated from memory: confirm elevation, stage one private copy and run the steps.
# Return codes 4,6-10 mean that discordlane.exe was not started and the caller handles the error display.
function Invoke-DlaneElevatedFlow {
    $script:DlaneFlowRc = 1
    try { $Host.UI.RawUI.WindowTitle = 'DiscordLane - Kurulum' } catch { }
    & "$sys\fltmc.exe" *> $null
    if ($LASTEXITCODE -ne 0) { $script:DlaneFlowRc = 10; return }
    try { $exe = New-DlaneStage } catch { $script:DlaneFlowRc = Get-DlaneExitCode $_; return }
    $rc = 1
    $runInstall = $true
    try {
        if ($env:DLANE_FULL_FLOW -eq '1') {
            $rc = Invoke-DlaneExe $exe '--version'
            if ($rc -ne 0) {
                echo ' [HATA] Paket doğrulanamadı ya da discordlane.exe çalıştırılamadı. README.md dosyasına bakın.'
                $runInstall = $false
            } else {
                echo ' [1/3] Bağlantı testi'
                $rc = Invoke-DlaneExe $exe 'probe'
                if ($rc -eq 1) {
                    echo ' [UYARI] Kurulum testi başarısız oldu. Yine de devam edilsin mi?'
                    echo ' E = Evet, H = Hayır'
                    & "$sys\choice.exe" /c EH /n /m '  [E/H]: '
                    if ($LASTEXITCODE -ne 1) {
                        echo ' İşlem iptal edildi.'
                        $rc = 1
                        $runInstall = $false
                    }
                } elseif ($rc -ne 0) {
                    echo ' [HATA] Paket doğrulanamadı ya da discordlane.exe çalıştırılamadı. README.md dosyasına bakın.'
                    $runInstall = $false
                }
            }
        }
        if ($runInstall) {
            echo ' [2/3] Kurulum ve otomatik mod seçimi. Güncellemede portlar için birkaç dakika beklenebilir.'
            $rc = Invoke-DlaneExe $exe 'install --http-redirect'
            if ($rc -eq 3) {
                echo ' [HATA] 80 numaralı HTTP portu kullanımda veya başlatılamadı (kurulum geri alındı).'
                echo ' [UYARI] Yönlendirme olmadan http:// ile açılan (HTTPS olmayan) Discord bağlantıları,'
                echo ' 80 numaralı portu kullanan yerel programa gider. https:// bağlantıları etkilenmez.'
                echo ' HTTP yönlendirmesi olmadan tekrar denensin mi? E = Evet, H = Hayır'
                & "$sys\choice.exe" /c EH /n /m '  [E/H]: '
                if ($LASTEXITCODE -eq 1) {
                    $rc = Invoke-DlaneExe $exe 'install'
                } else {
                    $rc = 1
                }
                if ($rc -ne 0) {
                    echo ' [HATA] Kurulum tamamlanamadı. Geri yükleme hatası varsa bildirilen dosyaları inceleyin.'
                }
            } elseif ($rc -eq 1) {
                echo ' [HATA] Kurulum tamamlanamadı. Yukarıdaki hata mesajını ve varsa bildirilen dosyaları inceleyin.'
            } elseif ($rc -ne 0) {
                echo ' [HATA] Paket doğrulanamadı ya da discordlane.exe çalıştırılamadı. README.md dosyasına bakın.'
            }
            if ($rc -eq 0) {
                echo ' [3/3] Kurulum tamamlandı. Son durum sorgulanıyor.'
                $rc = Invoke-DlaneExe $exe 'status'
                if ($rc -ne 0) {
                    echo ' [UYARI] Kurulum yapıldı ancak durum sorgusu başarısız oldu.'
                }
                echo " Discord'u sistem tepsisinden tamamen kapatıp yeniden açın; tarayıcıyı yenileyin."
                echo ' Discord Masaüstü, Web, ses kanalı ve ekran paylaşımını ayrı ayrı deneyin.'
                echo ' Durum için durum.bat, kaldırmak için kaldir.bat kullanın.'
            }
        }
    } catch {
        [Console]::Error.WriteLine($_.Exception.Message)
        echo ' [HATA] discordlane.exe başlatılamadı. Uygulama denetimi veya güvenlik politikası engelliyor olabilir.'
        $rc = 1
    } finally {
        Remove-DlaneStage ([IO.Path]::GetDirectoryName($exe))
    }
    Wait-DlaneClose
    $script:DlaneFlowRc = Normalize-DlaneRc $rc
}

# DLANE elevation
function Show-DlaneRejection([int]$Code) {
    echo ''
    switch ($Code) {
        4 {
            echo ' [HATA] Dosyalar bir ağ sürücüsünde veya paylaşımında. Yönetici penceresi'
            echo ' ağ sürücülerini göremez. Dosyaları kişisel bir yerel klasöre (örneğin'
            echo ' %USERPROFILE%\DiscordLane) çıkarıp tekrar deneyin.'
        }
        5 {
            echo ' [HATA] Yönetici izni verilmedi (UAC penceresinde "Hayır" seçilmiş'
            echo ' olabilir). Sisteminizde hiçbir değişiklik yapılmadı. Tekrar denemek için'
            echo ' bu dosyaya yeniden çift tıklayın.'
        }
        6 {
            echo ' [HATA] Bu klasöre bilgisayardaki başka kullanıcılar da yazabiliyor. Bu durum'
            echo ' genellikle C:\ veya D:\ gibi bir sürücü kökünde açılan klasörlerde görülür'
            echo ' ("Authenticated Users: Modify" izni). Başka biri discordlane.exe dosyasını'
            echo ' değiştirebileceği için hiçbir şey çalıştırılmadı. ZIP dosyasını yalnızca sizin'
            echo ' yazabildiğiniz kişisel bir klasöre, örneğin %USERPROFILE%\DiscordLane'
            echo ' veya İndirilenler klasörüne çıkarıp tekrar deneyin.'
        }
        7 {
            echo ' [HATA] Paket dosyalarının sahibi bu işlemi çalıştıran hesap değil. Standart bir'
            echo ' hesapta başka bir yönetici hesabının parolasını girdiyseniz, yükseltilmiş hesap'
            echo ' bu klasörün sahibi olmadığı için paketi çalıştırmaz. Yönetici hesabıyla oturum'
            echo ' açıp paketi o hesabın kendi klasörüne (%USERPROFILE%\DiscordLane)'
            echo ' çıkarın ya da SHA-256 özetini doğruladıktan sonra discordlane.exe''yi Yönetici'
            echo ' PowerShell penceresinden doğrudan çalıştırın.'
        }
        8 {
            echo ' [HATA] Klasör yolunda bir bağlantı noktası (junction), sembolik bağlantı veya'
            echo ' OneDrive gibi bir bulut yer tutucusu var. Yol başka bir klasöre'
            echo ' yönlendirilebileceği için hiçbir şey çalıştırılmadı. Paketi bağlantı içermeyen'
            echo ' gerçek bir yerel klasöre, örneğin %USERPROFILE%\DiscordLane'
            echo ' klasörüne çıkarıp tekrar deneyin.'
        }
        10 {
            echo ' [HATA] Yönetici yetkisi alınamadı. Hesabınız standart kullanıcı olabilir'
            echo ' veya Kullanıcı Hesabı Denetimi (UAC) kapalı olabilir. Bir yönetici'
            echo ' hesabıyla tekrar deneyin.'
        }
        default {
            echo ' [HATA] Paket doğrulanamadı ya da discordlane.exe çalıştırılamadı. README.md dosyasına bakın.'
        }
    }
}

# Classifies native Win32 elevation errors directly from Process.Start (ProcessStartInfo).
function Get-DlaneElevationError($Failure) {
    $ex = $Failure.Exception
    while ($ex) {
        if ($ex -is [ComponentModel.Win32Exception]) {
            if ($ex.NativeErrorCode -eq 1223) { return 5 }
            break
        }
        $ex = $ex.InnerException
    }
    [Console]::Error.WriteLine($Failure.Exception.Message)
    return 10
}

# Before UAC: checks the local package as this user, then elevates only Windows PowerShell with
# the engine and elevated flow in memory.
function Start-DlaneElevated([string]$Code) {
    try { (Open-DlaneVerified).Dispose() } catch { return Get-DlaneExitCode $_ }
    $dirB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($env:DLANE_DIR))
    $leafB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([IO.Path]::GetFileName($env:DLANE_SELF)))
    $inputs = @(
        "`$env:DLANE_DIR=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$dirB64'))",
        "`$env:DLANE_SELF=[IO.Path]::Combine(`$env:DLANE_DIR,[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$leafB64')))",
        "`$env:DLANE_EXE=[IO.Path]::GetFullPath([IO.Path]::Combine(`$env:DLANE_DIR,'..\discordlane.exe'))",
        "`$env:DLANE_SHA256='$($env:DLANE_SHA256)'",
        "`$env:DLANE_FULL_FLOW=''"
    )
    # Comments and indentation are dropped to keep the command line short.
    $body = foreach ($line in $Code -split "`n") {
        $t = $line.Trim()
        if ($t -and -not $t.StartsWith('#')) { $t }
    }
    $script = (@($inputs) + @($body)) -join "`n"
    $psExe = "$sys\WindowsPowerShell\v1.0\powershell.exe"
    $arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    if (($psExe.Length + 3 + $arguments.Length) -gt 32766) {
        [Console]::Error.WriteLine('Elevation command line exceeds Windows limit; move package to a shorter folder.')
        return 10
    }
    $psi = [Diagnostics.ProcessStartInfo]::new($psExe, $arguments)
    $psi.UseShellExecute = $true
    $psi.Verb = 'runas'
    try {
        $child = [Diagnostics.Process]::Start($psi)
        if ($null -eq $child) { return 10 }
        try {
            $child.WaitForExit()
            return $child.ExitCode
        } finally {
            $child.Dispose()
        }
    } catch {
        return Get-DlaneElevationError $_
    }
}

# DLANE main flow
try { Assert-DlaneLocalPath $env:DLANE_SELF; Assert-DlaneLocalPath $env:DLANE_EXE } catch {
    Show-DlaneRejection (Get-DlaneExitCode $_)
    Wait-DlaneClose
    exit 1
}
if (-not [IO.File]::Exists($env:DLANE_EXE)) {
    echo ' [HATA] Paket kökünde discordlane.exe bulunamadı. Resmî ZIP dosyasını tümüyle ayıklayın.'
    Wait-DlaneClose
    exit 1
}
echo ' DiscordLane v0.1.0 - Kurulum'
echo ' Not: Önce GoodbyeDPI, zapret, VPN ve WARP araçlarını kapatın.'
& "$sys\fltmc.exe" >$null 2>&1
if ($LASTEXITCODE -eq 0) {
    $env:DLANE_FULL_FLOW = '1'
    Invoke-DlaneElevatedFlow
    $rc = $script:DlaneFlowRc
    if ($rc -in 4, 5, 6, 7, 8, 9, 10) {
        Show-DlaneRejection $rc
        Wait-DlaneClose
        exit 1
    }
    exit $rc
}
$rc = Invoke-DlaneRun '--version'
if ($rc -ne 0) {
    Show-DlaneRejection $rc
    Wait-DlaneClose
    if ($rc -in 4, 5, 6, 7, 8, 9, 10, 11) { exit 1 }
    exit $rc
}
echo ' [1/3] Bağlantı testi'
$rc = Invoke-DlaneRun 'probe'
if ($rc -eq 1) {
    echo ' [UYARI] Kurulum testi başarısız oldu. Yine de devam edilsin mi?'
    echo ' E = Evet, H = Hayır'
    & "$sys\choice.exe" /c EH /n /m '  [E/H]: '
    if ($LASTEXITCODE -ne 1) {
        echo ' İşlem iptal edildi.'
        Wait-DlaneClose
        exit 1
    }
} elseif ($rc -ne 0) {
    Show-DlaneRejection $rc
    Wait-DlaneClose
    if ($rc -in 4, 5, 6, 7, 8, 9, 10, 11) { exit 1 }
    exit $rc
}
echo ''
echo ' Yönetici izni gerekiyor. UAC penceresinde "Windows PowerShell" görünecektir;'
echo ' "Evet"i seçin; işlem yeni bir pencerede devam edecek.'
$rc = Start-DlaneElevated $script:DlaneElevatedCode
if ($rc -in 4, 5, 6, 7, 8, 9, 10) {
    Show-DlaneRejection $rc
    Wait-DlaneClose
    exit 1
}
exit $rc
