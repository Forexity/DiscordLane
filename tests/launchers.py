"""Windows-only offline regression tests. Only temporary launcher copies and a tiny stub run."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

SOURCES = Path(__file__).resolve().parents[1] / "scripts"
CMD = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
POWERSHELL = CMD.parent / "WindowsPowerShell/v1.0/powershell.exe"
STUB = r'''
use std::{env,fs,io::Write,path::PathBuf};
fn main(){
    let log=PathBuf::from(env::var_os("STUB_LOG").unwrap());
    let me=env::current_exe().unwrap();
    let stage=me.parent().unwrap();
    // Launchers run a private copy of the verified package discordlane.exe, never a file in the package.
    assert!(stage.file_name().unwrap().to_str().unwrap().starts_with("discordlane-run-"),"{me:?}");
    assert_eq!(fs::read(&me).unwrap(),fs::read(log.with_file_name("discordlane.exe")).unwrap());
    let args=env::args().skip(1).collect::<Vec<_>>().join(" ");
    let mut f=fs::OpenOptions::new().create(true).append(true).open(&log).unwrap();
    writeln!(f,"{args}").unwrap();
    let mut s=fs::OpenOptions::new().create(true).append(true).open(log.with_extension("stage")).unwrap();
    writeln!(s,"{}",stage.display()).unwrap();
    if env::var("STUB_TAMPER").unwrap_or_default()==args {
        // Overwrite the ENTIRE launcher (including CMD lines) to verify neither CMD nor
        // PowerShell rereads the mutable batch file after initial load.
        let path=env::var_os("STUB_TAMPER_FILE").unwrap();
        fs::write(&path, "@echo off\r\necho HIJACKED\r\nexit /b 99\r\n").unwrap();
    }
    if env::var("STUB_FAIL").unwrap_or_default()==args {
        std::process::exit(env::var("STUB_CODE").unwrap().parse().unwrap())
    }
}
'''
# Grants Authenticated Users Modify on one fixture directory, like a folder created under C:\.
GRANT = r"""
$ErrorActionPreference='Stop'
$acl=Get-Acl -LiteralPath $env:FIXTURE_PATH
$scope=if ($env:FIXTURE_INHERIT) {'ContainerInherit,ObjectInherit'} else {'None'}
$au=[Security.Principal.SecurityIdentifier]'S-1-5-11'
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($au,'Modify',$scope,'None','Allow'))
Set-Acl -LiteralPath $env:FIXTURE_PATH -AclObject $acl
"""


def powershell(script, **env):
    subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script], check=True,
                   env=dict(os.environ, PSModulePath=str(POWERSHELL.parent / "Modules"), **env))


def grant_authenticated_users(path, inherit):
    powershell(GRANT, FIXTURE_PATH=str(path), FIXTURE_INHERIT="1" if inherit else "")


class Launchers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Launchers reject other writers on every ancestor. TEMP may grant them, so the fixture
        # lives in the per-user local application data folder and gets a private DACL.
        cls.temp = tempfile.TemporaryDirectory(prefix="discordlane-launchers-", dir=os.environ["LOCALAPPDATA"])
        cls.addClassCleanup(cls.temp.cleanup)
        cls.base = Path(cls.temp.name)
        acl = r"""
        $ErrorActionPreference='Stop'
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $acl=New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$sid)",'Access')
        [IO.Directory]::SetAccessControl($env:FIXTURE_PATH,$acl)
        """
        powershell(acl, FIXTURE_PATH=str(cls.base))
        src = cls.base / "fixture.rs"
        src.write_text(STUB, encoding="ascii")
        subprocess.run(["rustc", "--edition=2024", src, "-o", cls.base / "fixture.exe"],
                       check=True, cwd=cls.base)
        cls.binary = (cls.base / "fixture.exe").read_bytes()
        cls.sha = hashlib.sha256(cls.binary).hexdigest()

    def launch(self, name, *, choice="E", fail="", code=1, elevate=False,
               path="Boşluk & (İstanbul) Çığ !", pin=None, marker=True, missing=False,
               tamper="", root=None, prepare=None, extra_env=None):
        # Each invocation owns a fresh EXE. Windows may still have the previous image mapped.
        # Normal mkdir inherits the private fixture DACL instead of adding an OWNER RIGHTS ACE.
        root = root or self.base / uuid.uuid4().hex / path
        scripts = root / "scripts"
        scripts.mkdir(parents=True, exist_ok=True)
        exe = root / "discordlane.exe"
        if missing:
            exe.unlink(missing_ok=True)
        else:
            exe.write_bytes(self.binary)
        # A distracting sibling must never be preferred or used as fallback.
        (scripts / "discordlane.exe").write_bytes(self.binary)
        log = root / "commands.txt"
        log.unlink(missing_ok=True)
        launcher = scripts / (name + ".bat")
        source = (SOURCES / launcher.name).read_text(encoding="utf-8")
        self.assertEqual(source.count("@DLANE_SHA256@"), 1)
        source = source.replace("@DLANE_SHA256@", self.sha if pin is None else pin)
        source = source.replace("pause >nul", "rem noninteractive fixture")
        if name != "durum":
            self.assertIn("$psi.UseShellExecute = $true", source)
            self.assertIn("$psi.Verb = 'runas'", source)
            self.assertNotIn("Start-Process", source)
            # Keep the real ProcessStartInfo wait, quoting and exit path. Never request elevation.
            source = source.replace("$psi.Verb = 'runas'", "$psi.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden")
            guard = r'& "$sys\fltmc.exe" >$null 2>&1'
            self.assertIn(guard, source)
            # elevate=True triggers the pre-UAC path -> Start-DlaneElevated -> new PowerShell process.
            # elevate=False simulates an already-elevated console -> single in-memory load.
            source = source.replace(guard, rf'& "$sys\cmd.exe" /d /c exit {int(elevate)} >$null 2>&1')
            # The elevated flow itself confirms elevation before it stages anything.
            check = r'& "$sys\fltmc.exe" *> $null'
            self.assertIn(check, source)
            source = source.replace(check, r'& "$sys\cmd.exe" /d /c exit 0 *> $null')
            source = source.replace("/c EH /n", f"/c EH /d {choice} /t 0 /n")
        if not marker:
            self.assertIn("return 'DLANE_VERIFIED'", source)
            source = source.replace("return 'DLANE_VERIFIED'", "return 'INVALID'")
        for forbidden in ("runas", "fltmc.exe", "schtasks", "sc.exe\" ", "programdata", "target\\"):
            self.assertFalse(any(forbidden in s.lower() for s in source.splitlines() if not s.startswith("rem ")), forbidden)
        launcher.write_bytes(source.replace("\n", "\r\n").encode("utf-8"))
        if prepare:
            prepare(root)
        env = dict(os.environ, STUB_LOG=str(log), STUB_FAIL=fail, STUB_CODE=str(code),
                   STUB_TAMPER=tamper, STUB_TAMPER_FILE=str(launcher), ERRORLEVEL="0")
        if extra_env:
            env.update(extra_env)
        env.pop("DLANE_UAC_CHILD", None)
        result = subprocess.run(f'"{CMD}" /d /v:off /s /c ""{launcher}""',
                                executable=CMD, env=env, cwd=self.base,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=65, creationflags=subprocess.CREATE_NO_WINDOW)
        self.last_output = result.stdout.decode("utf-8", errors="replace")
        calls = log.read_text(encoding="ascii").splitlines() if log.exists() else []
        # Every private copy is deleted before its launcher step returns.
        stages = log.with_suffix(".stage")
        for stage in stages.read_text(encoding="utf-8").splitlines() if stages.exists() else []:
            self.assertFalse(Path(stage).exists(), stage)
        return result.returncode, calls

    def test_status_and_special_path(self):
        self.assertEqual(self.launch("durum"), (0, ["--version", "status", "probe"]), self.last_output)

    def test_install_and_status_failure(self):
        self.assertEqual(self.launch("kur", fail="status"), (1, ["--version", "probe", "install --http-redirect", "status"]), self.last_output)

    def test_probe_rejection_and_http_retry(self):
        self.assertEqual(self.launch("kur", choice="H", fail="probe"), (1, ["--version", "probe"]), self.last_output)
        # CDX-R1-5: Retry without --http-redirect ONLY on confirmed HTTP port-80 conflict (exit 3).
        self.assertEqual(self.launch("kur", fail="install --http-redirect", code=3),
                         (0, ["--version", "probe", "install --http-redirect", "install", "status"]), self.last_output)
        # Generic install failure (exit 1: e.g. incomplete rollback or port 443) must NOT retry.
        self.assertEqual(self.launch("kur", fail="install --http-redirect", code=1),
                         (1, ["--version", "probe", "install --http-redirect"]), self.last_output)

    def test_cancel_before_version(self):
        for name in ("kaldir", "windivert-temizle"):
            self.assertEqual(self.launch(name, choice="H"), (1, []), self.last_output)

    def test_confirmed_actions(self):
        self.assertEqual(self.launch("kaldir"), (0, ["--version", "uninstall", "status"]), self.last_output)
        self.assertEqual(self.launch("windivert-temizle"), (0, ["--version", "cleanup-windivert"]), self.last_output)

    def test_wait_passes_exit_code(self):
        self.assertEqual(self.launch("kaldir", fail="uninstall", code=2, elevate=True),
                         (2, ["--version", "uninstall"]), self.last_output)

    def test_negative_result(self):
        rc, calls = self.launch("kur", fail="--version", code=-1)
        self.assertEqual((rc & 0xffffffff, calls), (0xffffffff, ["--version"]), self.last_output)

    def test_negative_result_through_wait(self):
        rc, calls = self.launch("windivert-temizle", fail="cleanup-windivert", code=-7, elevate=True)
        self.assertEqual((rc & 0xffffffff, calls), (0xfffffff9, ["--version", "cleanup-windivert"]), self.last_output)

    def test_marker_and_pin_required(self):
        for kw in (dict(marker=False), dict(pin="0"*64), dict(missing=True)):
            self.assertEqual(self.launch("durum", **kw), (1, []), self.last_output)

    def test_percent_path_survives_elevation(self):
        # The elevated process receives paths as encoded data, never through cmd.exe.
        self.assertEqual(self.launch("kur", elevate=True, path="Dosya%Adı"),
                         (0, ["--version", "probe", "install --http-redirect", "status"]), self.last_output)

    def test_elevated_flow_never_rereads_the_launcher(self):
        # CDX-R2-2: The stub completely replaces the launcher (including CMD continuation lines)
        # mid-run. Neither CMD nor PowerShell may reread the file in UAC, already-elevated, or durum.
        for elevate in (True, False):
            root = self.base / uuid.uuid4().hex / "paket"
            self.assertEqual(self.launch("kur", elevate=elevate, tamper="install --http-redirect", root=root),
                             (0, ["--version", "probe", "install --http-redirect", "status"]), self.last_output)
            self.assertNotIn("HIJACKED", self.last_output)
            self.assertIn("HIJACKED", (root / "scripts/kur.bat").read_text(encoding="utf-8"))
        # Already-elevated kur.bat loads once before --version; full overwrite during --version
        # cannot alter probe, install, status, or CMD exit handling.
        root = self.base / uuid.uuid4().hex / "paket"
        self.assertEqual(self.launch("kur", elevate=False, tamper="--version", root=root),
                         (0, ["--version", "probe", "install --http-redirect", "status"]), self.last_output)
        self.assertNotIn("HIJACKED", self.last_output)
        self.assertIn("HIJACKED", (root / "scripts/kur.bat").read_text(encoding="utf-8"))
        # Already-elevated kaldir.bat and windivert-temizle.bat also survive full overwrite.
        for name, expected in (("kaldir", ["--version", "uninstall", "status"]),
                               ("windivert-temizle", ["--version", "cleanup-windivert"])):
            root = self.base / uuid.uuid4().hex / "paket"
            self.assertEqual(self.launch(name, elevate=False, tamper="--version", root=root),
                             (0, expected), self.last_output)
            self.assertNotIn("HIJACKED", self.last_output)
        # durum.bat also loads once inside a pre-parsed CMD block and survives full overwrite.
        root = self.base / uuid.uuid4().hex / "paket"
        self.assertEqual(self.launch("durum", tamper="--version", root=root),
                         (0, ["--version", "status", "probe"]), self.last_output)
        self.assertNotIn("HIJACKED", self.last_output)
        self.assertIn("HIJACKED", (root / "scripts/durum.bat").read_text(encoding="utf-8"))

    def test_elevation_error_classification_network_path_and_exit_collision(self):
        # CDX-R2-7: Execute Get-DlaneElevationError with real native Win32Exception instances.
        # CDX-R2-3: Execute Assert-DlaneLocalPath with UNC paths across all 4 launchers.
        # CDX-R2-15: Verify exit-code 3 prompt wording covers both conflict and startup timeout.
        for name in ("kur.bat", "kaldir.bat", "windivert-temizle.bat", "durum.bat"):
            text = (SOURCES / name).read_text(encoding="utf-8")
            self.assertIn("Warning: could not remove temporary directory:", text, name)
            self.assertIn("$env:DLANE_DIR -ne $dirTop", text, name)
            # Load the launcher's PowerShell engine + elevation definitions and exercise them.
            script = r"""
$ErrorActionPreference = 'Stop'
$l = [IO.File]::ReadAllLines($env:TEST_LAUNCHER)
$e = [Array]::IndexOf($l, '# DLANE engine')
$m = [Array]::IndexOf($l, '# DLANE main flow')
if ($m -lt 0) { $m = [Array]::IndexOf($l, '# DLANE status flow') }
. ([ScriptBlock]::Create($l[$e..($m-1)] -join [char]10))
$netCode = 0
try { Assert-DlaneLocalPath '\\server\share\discordlane.exe' } catch { $netCode = Get-DlaneExitCode $_ }
if ($netCode -ne 4) { throw "Expected network rejection 4, got $netCode" }
if (Get-Command Get-DlaneElevationError -ErrorAction SilentlyContinue) {
    $c1223 = 0
    try { throw [ComponentModel.Win32Exception]::new(1223) } catch { $c1223 = Get-DlaneElevationError $_ }
    if ($c1223 -ne 5) { throw "Expected UAC cancel 5, got $c1223" }
    $c5 = 0
    try { throw [ComponentModel.Win32Exception]::new(5) } catch { $c5 = Get-DlaneElevationError $_ }
    if ($c5 -ne 10) { throw "Expected generic elevation failure 10, got $c5" }
}
"""
            powershell(script, TEST_LAUNCHER=str(SOURCES / name))
        kur = (SOURCES / "kur.bat").read_text(encoding="utf-8")
        self.assertIn("80 numaralı HTTP portu kullanımda veya başlatılamadı (kurulum geri alındı)", kur)
        # GEM-R2-2: A post-launch discordlane.exe exit code in 4..10 must NEVER be misreported as a
        # pre-launch package security error (e.g. code 6 = Authenticated Users: Modify) or
        # mistaken for a normal rc=1 probe warning.
        for name, kw in (("durum", dict(fail="status", code=6)),
                         ("kur", dict(elevate=False, fail="status", code=6)),
                         ("kur", dict(elevate=True, fail="status", code=6))):
            rc, _ = self.launch(name, **kw)
            self.assertEqual(rc, 1, self.last_output)
            self.assertNotIn("Authenticated Users", self.last_output)
        rc, calls = self.launch("kur", elevate=True, choice="E", fail="probe", code=6)
        self.assertEqual((rc, calls), (1, ["--version", "probe"]), self.last_output)
        self.assertNotIn("Authenticated Users", self.last_output)
        # R3-1, R4-1 & R4-3: A UNC or reparse-point staging TEMP directory must be rejected
        # before creating or executing a stage. Force `$elevated = $false` in the fixture so this
        # test also exercises the user-TEMP path when CI runs under an elevated Administrator token.
        unc_env = {"TEMP": r"\\server\share\tmp", "TMP": r"\\server\share\tmp"}
        elev_expr = "$elevated = ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
        def force_standard(name):
            def prep(root):
                bat = root / "scripts" / (name + ".bat")
                txt = bat.read_text(encoding="utf-8")
                self.assertIn(elev_expr, txt)
                txt = txt.replace(elev_expr, "$elevated = $false")
                bat.write_bytes(txt.replace("\n", "\r\n").encode("utf-8"))
            return prep
        for name, kw in (("durum", {}), ("kur", dict(elevate=True))):
            rc, calls = self.launch(name, extra_env=unc_env, prepare=force_standard(name), **kw)
            self.assertEqual((rc, calls), (1, []), self.last_output)
            self.assertIn("ağ sürücüsünde", self.last_output)
        # R4-3 & R5-1: Local TEMP pointing through a directory junction (direct or ancestor) must
        # be rejected with reparse code 8, and missing/file/inaccessible ancestors must fail closed.
        junc_target = self.base / uuid.uuid4().hex
        junc_sub = junc_target / "nested"
        junc_sub.mkdir(parents=True)
        junc_temp = self.base / uuid.uuid4().hex
        subprocess.run([CMD, "/d", "/c", "mklink", "/J", str(junc_temp), str(junc_target)], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            for candidate in (junc_temp, junc_temp / "nested"):
                junc_env = {"TEMP": str(candidate), "TMP": str(candidate)}
                rc, calls = self.launch("durum", extra_env=junc_env, prepare=force_standard("durum"))
                self.assertEqual((rc, calls), (1, []), self.last_output)
                self.assertIn("Reparse point:", self.last_output)
                self.assertIn("(junction)", self.last_output)
        finally:
            os.rmdir(junc_temp)
        # R4-1 & R5-1: Behaviorally execute Get-DlaneStageBase and Assert-DlaneStageBase across all 4
        # launchers for elevated staging (Windows\Temp despite UNC TEMP), missing/non-directory
        # bases, drive-relative paths, and an inaccessible ancestor (Bypass Traverse Checking).
        missing_base = self.base / uuid.uuid4().hex / "does-not-exist"
        file_base = self.base / (uuid.uuid4().hex + ".txt")
        file_base.write_text("not a dir", encoding="ascii")
        denied_grand = self.base / uuid.uuid4().hex
        denied_parent = denied_grand / "unreadable"
        denied_child = denied_parent / "writable"
        denied_child.mkdir(parents=True)
        for name in ("kur.bat", "kaldir.bat", "windivert-temizle.bat", "durum.bat"):
            stage_script = r"""
$ErrorActionPreference = 'Stop'
$l = [IO.File]::ReadAllLines($env:TEST_LAUNCHER)
$e = [Array]::IndexOf($l, '# DLANE engine')
$m = [Array]::IndexOf($l, '# DLANE main flow')
if ($m -lt 0) { $m = [Array]::IndexOf($l, '# DLANE status flow') }
. ([ScriptBlock]::Create($l[$e..($m-1)] -join [char]10))
$elevated = $true
$selected = Get-DlaneStageBase
$expectedWinTemp = [Environment]::GetFolderPath('Windows') + '\Temp'
if ($selected -ine $expectedWinTemp) { throw "Expected elevated stage $expectedWinTemp, got $selected" }
Assert-DlaneStageBase $selected
$elevated = $false
$cUnc = 0; try { $std = Get-DlaneStageBase; Assert-DlaneStageBase $std } catch { $cUnc = Get-DlaneExitCode $_ }
if ($cUnc -ne 4) { throw "Expected UNC stage rejection 4, got $cUnc" }
$env:TMP = $env:TEST_DRIVE_REL
$env:TEMP = $env:TEST_DRIVE_REL
$cRel = 0; try { $relBase = Get-DlaneStageBase; Assert-DlaneStageBase $relBase } catch { $cRel = Get-DlaneExitCode $_ }
if ($cRel -ne 4) { throw "Expected drive-relative Get-DlaneStageBase rejection 4, got $cRel" }
$cRoot = 0; try { Assert-DlaneStageBase ([IO.Path]::GetPathRoot($env:TEST_FILE_BASE)) } catch { $cRoot = Get-DlaneExitCode $_ }
if ($cRoot -ne 9) { throw "Expected drive-root rejection 9, got $cRoot" }
$cMiss = 0; try { Assert-DlaneStageBase $env:TEST_MISSING_BASE } catch { $cMiss = Get-DlaneExitCode $_ }
if ($cMiss -ne 9) { throw "Expected missing stage rejection 9, got $cMiss" }
$cFile = 0; try { Assert-DlaneStageBase $env:TEST_FILE_BASE } catch { $cFile = Get-DlaneExitCode $_ }
if ($cFile -ne 9) { throw "Expected file stage rejection 9, got $cFile" }
$u = [Array]::IndexOf($l, '# DLANE elevation')
if ($u -gt 0) {
    $leaf = [IO.Path]::GetFileName($env:TEST_LAUNCHER)
    $cjkRoot = 'C:\' + ([string][char]0x6587 * 236)
    $dirVal = "$cjkRoot\scripts\"
    $dirB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($dirVal))
    $leafB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($leaf))
    $sha = 'a' * 64
    $code = (@($l[$e..($u-1)]) + @('Invoke-DlaneElevatedFlow; exit $script:DlaneFlowRc')) -join [char]10
    $inputs = @(
        "`$env:DLANE_DIR=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$dirB64'))",
        "`$env:DLANE_SELF=[IO.Path]::Combine(`$env:DLANE_DIR,[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$leafB64')))",
        "`$env:DLANE_EXE=[IO.Path]::GetFullPath([IO.Path]::Combine(`$env:DLANE_DIR,'..\discordlane.exe'))",
        "`$env:DLANE_SHA256='$sha'",
        "`$env:DLANE_FULL_FLOW=''"
    )
    $body = foreach ($line in $code -split "`n") { $t = $line.Trim(); if ($t -and -not $t.StartsWith('#')) { $t } }
    $psExe = "$sys\WindowsPowerShell\v1.0\powershell.exe"
    $args = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(((@($inputs) + @($body)) -join "`n")))
    $totalLen = $psExe.Length + 3 + $args.Length
    if ($totalLen -gt 30000) { throw "Worst-case CJK elevation command too long: $totalLen" }
}
$grand = $env:TEST_DENIED_GRAND
$parent = $env:TEST_DENIED_PARENT
$child = $env:TEST_DENIED_CHILD
$denyGrandRule = [Security.AccessControl.FileSystemAccessRule]::new($me.User, 'ListDirectory', 'None', 'None', 'Deny')
$denyParentRule = [Security.AccessControl.FileSystemAccessRule]::new($me.User, 'ReadAttributes', 'None', 'None', 'Deny')
$grandAcl = [IO.Directory]::GetAccessControl($grand)
$grandAcl.AddAccessRule($denyGrandRule)
$parentAcl = [IO.Directory]::GetAccessControl($parent)
$parentAcl.AddAccessRule($denyParentRule)
[IO.Directory]::SetAccessControl($grand, $grandAcl)
try {
    [IO.Directory]::SetAccessControl($parent, $parentAcl)
    try {
        # Verify Windows Bypass Traverse Checking still exposes $child while Exists($parent) returns false.
        if ([IO.Directory]::Exists($parent)) { throw "Fixture expected Exists($parent) to return false" }
        if (-not [IO.Directory]::Exists($child)) { throw "Fixture expected Exists($child) to remain true via bypass traverse" }
        $cDenied = 0
        try { Assert-DlaneStageBase $child } catch { $cDenied = Get-DlaneExitCode $_ }
        if ($cDenied -ne 9) { throw "Expected inaccessible ancestor rejection 9, got $cDenied" }
    } finally {
        [void]$parentAcl.RemoveAccessRule($denyParentRule)
        [IO.Directory]::SetAccessControl($parent, $parentAcl)
    }
} finally {
    [void]$grandAcl.RemoveAccessRule($denyGrandRule)
    [IO.Directory]::SetAccessControl($grand, $grandAcl)
}
"""
            powershell(
                stage_script,
                TEST_LAUNCHER=str(SOURCES / name),
                TEMP=r"\\server\share\tmp",
                TMP=r"\\server\share\tmp",
                TEST_DRIVE_REL=f"{os.getcwd()[0]}:.",
                TEST_MISSING_BASE=str(missing_base),
                TEST_FILE_BASE=str(file_base),
                TEST_DENIED_GRAND=str(denied_grand),
                TEST_DENIED_PARENT=str(denied_parent),
                TEST_DENIED_CHILD=str(denied_child),
            )
        # CDX-R2-14: A launch exception from Invoke-DlaneExe (e.g. AppLocker) must clean up the
        # staging directory, report the error, and return 1 cleanly.
        for name in ("durum", "kur"):
            def inject_launch_error(root):
                bat = root / "scripts" / (name + ".bat")
                txt = bat.read_text(encoding="utf-8")
                marker = "$process = [Diagnostics.Process]::Start($info)"
                self.assertIn(marker, txt)
                txt = txt.replace(marker, "throw [ComponentModel.Win32Exception]::new(1260, 'Blocked by policy')")
                bat.write_bytes(txt.replace("\n", "\r\n").encode("utf-8"))
            rc, calls = self.launch(name, prepare=inject_launch_error)
            self.assertEqual((rc, calls), (1, []), self.last_output)
            self.assertIn("Blocked by policy", self.last_output)
            self.assertIn("discordlane.exe başlatılamadı", self.last_output)

    def test_shared_package_folder_rejected_before_uac(self):
        def shared(root):
            grant_authenticated_users(root, inherit=True)
        for name in ("kur", "kaldir", "durum"):
            self.assertEqual(self.launch(name, elevate=True, prepare=shared), (1, []), self.last_output)
            self.assertIn("Writable by S-1-5-11", self.last_output)
            self.assertIn('"Authenticated Users: Modify"', self.last_output)
            self.assertIn(r"%USERPROFILE%\DiscordLane", self.last_output)

    def test_ancestor_writer_rejected(self):
        # This-folder-only ACE: no package file inherits it, only the ancestor walk sees it.
        root = self.base / uuid.uuid4().hex / "paket"
        root.mkdir(parents=True)
        grant_authenticated_users(root.parent, inherit=False)
        self.assertEqual(self.launch("durum", root=root), (1, []), self.last_output)
        self.assertIn(f"Writable by S-1-5-11: {root.parent}", self.last_output)
        self.assertIn('"Authenticated Users: Modify"', self.last_output)

    def test_junction_in_ancestry_rejected(self):
        real = self.base / uuid.uuid4().hex
        real.mkdir()
        link = self.base / uuid.uuid4().hex
        subprocess.run([CMD, "/d", "/c", "mklink", "/J", str(link), str(real)], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            self.assertEqual(self.launch("kur", elevate=True, root=link / "paket"), (1, []), self.last_output)
            self.assertIn(f"Reparse point: {link}", self.last_output)
            self.assertIn("(junction)", self.last_output)
        finally:
            os.rmdir(link)

    def test_launchers_recommend_a_private_profile_folder(self):
        for path in SOURCES.glob("*.bat"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("c:\\discordlane", text.lower(), path.name)
            self.assertIn(r"%USERPROFILE%\DiscordLane", text, path.name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
