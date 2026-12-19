@echo off
rem ===========================================================================
rem  DiscordLane v0.1.0 - durum.bat (status, read-only)
rem  Steps: discordlane --version -> discordlane status -> discordlane probe, loaded once into memory
rem  inside a pre-parsed cmd block and executed from one private copy of the
rem  verified discordlane.exe. cmd.exe never reads this file again. No admin rights.
rem  Encoding: UTF-8 without BOM, CRLF line endings. Every command and label
rem  line is ASCII; Turkish text appears only in echo lines after chcp 65001.
rem ===========================================================================
setlocal EnableExtensions DisableDelayedExpansion
set "ERRORLEVEL="
set "__APPDIR__="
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
title DiscordLane - Durum
setlocal EnableDelayedExpansion
(
"!DLANE_PS!" -NoLogo -NoProfile -NonInteractive -Command "$l=[IO.File]::ReadAllLines($env:DLANE_SELF); $e=[Array]::IndexOf($l,'# DLANE engine'); $f=[Array]::IndexOf($l,'# DLANE status flow'); if ($e -lt 0 -or $f -le $e) {exit 9}; . ([ScriptBlock]::Create($l[$e..($l.Length-1)] -join [char]10))"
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
# 6 other writers, 7 untrusted owner, 8 reparse point, 9 any other package failure.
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

function Show-DlaneRejection([int]$Code) {
    echo ''
    switch ($Code) {
        4 {
            echo ' [HATA] Dosyalar bir ağ sürücüsünde veya paylaşımında. Dosyaları kişisel bir'
            echo ' yerel klasöre (örneğin %USERPROFILE%\DiscordLane) çıkarıp tekrar deneyin.'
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
            echo ' [HATA] Paket dosyalarının sahibi bu hesap değil. Paketi kendi hesabınızla'
            echo ' kişisel bir klasöre, örneğin %USERPROFILE%\DiscordLane klasörüne'
            echo ' yeniden çıkarın ya da SHA-256 özetini doğruladıktan sonra discordlane.exe''yi doğrudan'
            echo ' çalıştırın.'
        }
        8 {
            echo ' [HATA] Klasör yolunda bir bağlantı noktası (junction), sembolik bağlantı veya'
            echo ' OneDrive gibi bir bulut yer tutucusu var. Yol başka bir klasöre'
            echo ' yönlendirilebileceği için hiçbir şey çalıştırılmadı. Paketi bağlantı içermeyen'
            echo ' gerçek bir yerel klasöre, örneğin %USERPROFILE%\DiscordLane'
            echo ' klasörüne çıkarıp tekrar deneyin.'
        }
        default {
            echo ' [HATA] Paket doğrulanamadı ya da discordlane.exe çalıştırılamadı. README.md dosyasına bakın.'
        }
    }
}

# DLANE status flow
# Runs read-only from memory using one verified staged copy.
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
echo ' DiscordLane v0.1.0 - Durum ve canlı test'
try { $exe = New-DlaneStage } catch {
    Show-DlaneRejection (Get-DlaneExitCode $_)
    Wait-DlaneClose
    exit 1
}
$rc = 1
try {
    $rc = Invoke-DlaneExe $exe '--version'
    if ($rc -ne 0) {
        echo ' [HATA] Paket doğrulanamadı ya da discordlane.exe çalıştırılamadı. README.md dosyasına bakın.'
    } else {
        echo ' [1/2] Durum ve dinleyici sahipliği'
        echo ' Yönetici izni olmadan bazı sahiplik bilgileri sınırlı (restricted) görünebilir.'
        $rc = Invoke-DlaneExe $exe 'status'
        if ($rc -ne 0) {
            echo ' [UYARI] Bazı durum bilgileri doğrulanamadı.'
        }
        echo ' [2/2] Bağlantı testi ve kurulum uygunluğu'
        $probeRc = Invoke-DlaneExe $exe 'probe'
        if ($probeRc -ne 0) {
            echo ' [UYARI] Bağlantı veya kurulum uygunluğu testini inceleyin.'
        }
        if ($rc -eq 0) { $rc = $probeRc }
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    echo ' [HATA] discordlane.exe başlatılamadı. Uygulama denetimi veya güvenlik politikası engelliyor olabilir.'
    $rc = 1
} finally {
    Remove-DlaneStage ([IO.Path]::GetDirectoryName($exe))
}
Wait-DlaneClose
exit (Normalize-DlaneRc $rc)
