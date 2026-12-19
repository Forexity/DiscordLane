"""Run the release checks offline on copies in TEMP. Never execute discordlane, gh, or git."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
GNU = "x86_64-pc-windows-gnu"
TOOLCHAIN = "1.100.1-" + GNU


def step(file, name):
    source = (WORKFLOWS / file).read_text(encoding="utf-8")
    body = source.split("      - name: " + name + "\n", 1)[1].split("\n      - ", 1)[0]
    code = textwrap.dedent(body.split("        run: |\n", 1)[1])
    if not code.strip() or "$" + "{{" in code:
        raise AssertionError("Unexpected workflow interpolation")
    return code


def powershell():
    # Stock Windows 10/11 ships Windows PowerShell 5.1. PowerShell 7 is only needed elsewhere.
    if os.name == "nt":
        return [Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")]
    return ["pwsh"]


PE = step("ci.yml", "Verify System32 PE imports and loader settings")
VALIDATE = step("ci.yml", "Validate package version and launcher sources")
RELEASE_INPUTS = step("ci.yml", "Validate release tag")
BIND_TAG = step("ci.yml", "Bind the release tag to the pushed commit")
PACKAGE = step("release.yml", "Package release and generate SHA256SUMS.txt")
PUBLISH = step("release.yml", "Publish verified assets")


def built_targets():
    configured = os.environ.get("CARGO_BUILD_TARGET")
    if configured:
        return [configured]
    return [t for t in ("", GNU) if (ROOT / "target" / t / "release/discordlane.exe").exists()]


class OfflineRelease(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="discordlane-workflow-")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        (self.work / "scripts").mkdir()
        for name in ("Cargo.toml", "LICENSE", "SECURITY.md", "README.md"):
            shutil.copyfile(ROOT / name, self.work / name)
        for f in (ROOT / "scripts").glob("*.bat"):
            shutil.copyfile(f, self.work / "scripts" / f.name)

    def python_step(self, code, ok=True, **env):
        result = subprocess.run([sys.executable, "-B", "-c", code],
                                cwd=self.work, capture_output=True, timeout=30,
                                env=dict(os.environ, **env))
        self.assertEqual(result.returncode == 0, ok, result.stderr.decode(errors="replace"))
        if ok:
            print(result.stdout.decode(errors="replace").strip(), flush=True)

    def powershell_step(self, code, **env):
        modules = Path(os.environ.get("SystemRoot", ""), "System32/WindowsPowerShell/v1.0/Modules")
        return subprocess.run(powershell() + ["-NoProfile", "-NonInteractive", "-Command", code],
                              cwd=self.work, timeout=30, capture_output=True,
                              env=dict(os.environ, PSModulePath=str(modules), **env))

    def test_pe_built_binaries(self):
        # CI builds only CARGO_BUILD_TARGET. A local run checks every release build present.
        targets = built_targets()
        self.assertTrue(targets, "Build discordlane.exe with cargo build --release first")
        for target in targets:
            relative = Path("target", target, "release", "discordlane.exe")
            print(f"PE: {relative}", flush=True)
            (self.work / relative).parent.mkdir(parents=True)
            shutil.copyfile(ROOT / relative, self.work / relative)
            self.python_step(PE, CARGO_BUILD_TARGET=target)

    def test_documented_limits_and_flags(self):
        readme = (self.work / "README.md").read_text(encoding="utf-8")
        security = (self.work / "SECURITY.md").read_text(encoding="utf-8")
        for term in ("doh-test <alan-adı> [--include-beta]", r"--ipv6\|--no-ipv6", "WinDivert14",
                     "640", "512", "UDP", "first-byte", "10 saniye", "önbelleği temizlenemezse",
                     r"%USERPROFILE%\DiscordLane", "http://", TOOLCHAIN):
            self.assertIn(term, readme)
        for term in ("WinDivert14", "640", "10-second deadline covers ClientHello reading only",
                     "first-byte", "contents: write", "Voice UDP", "hosts.discordlane.recovery",
                     "<Hidden>true</Hidden>", "Show Hidden Tasks", r"%USERPROFILE%\DiscordLane",
                     TOOLCHAIN):
            self.assertIn(term, security)
        for text in (readme, security):
            self.assertNotIn("C:\\DiscordLane", text)

    def test_pinned_toolchain_and_commit_bound_release(self):
        ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        self.assertIn(f"RUSTUP_TOOLCHAIN: {TOOLCHAIN}", ci)
        self.assertNotIn("stable-", ci)
        self.assertIn("rustup toolchain install $env:RUSTUP_TOOLCHAIN", ci)
        self.assertIn("run: python tests/workflows.py", ci)
        self.assertIn("ref: $" + "{{ inputs.release_commit ||", ci)
        self.assertIn("path: target/$" + "{{ env.CARGO_BUILD_TARGET }}/release/discordlane.exe", ci)
        self.assertNotIn("fetch-tags:", ci)
        self.assertIn("release_commit: $" + "{{ github.event_name == 'push' && github.sha || '' }}", release)

    def test_bind_release_tag_step_lightweight_and_annotated(self):
        body = BIND_TAG.replace("git rev-parse HEAD", "Get-FixtureHead").replace("gh api ", "Get-FixtureObject ")
        self.assertNotIn("git ", body)
        self.assertNotIn("gh ", body)
        prefix = r"""
$global:LASTEXITCODE=0
function Get-FixtureHead { $env:TEST_HEAD }
function Get-FixtureObject([string]$path) {
    $obj=@{type='commit';sha=$env:TEST_TAG_SHA}
    if ($path.Contains('/git/ref/') -and $env:TEST_MODE -eq 'annotated') {
        $obj=@{type='tag';sha=('c'*40)}
    }
    @{ref='refs/tags/v0.1';object=$obj} | ConvertTo-Json -Compress
}
"""
        for mode in ("annotated", "lightweight"):
            for head_ok in (True, False):
                for tag_ok in (True, False):
                    res = self.powershell_step(
                        prefix + body,
                        RELEASE_TAG="v0.1",
                        RELEASE_COMMIT="a" * 40,
                        TEST_HEAD=("a" if head_ok else "d") * 40,
                        TEST_TAG_SHA=("a" if tag_ok else "b") * 40,
                        TEST_MODE=mode,
                        GITHUB_REPOSITORY="owner/repo",
                    )
                    self.assertEqual(res.returncode == 0, head_ok and tag_ok, (mode, head_ok, tag_ok, res.stderr))

    def test_release_commit_validation(self):
        good = "0123456789abcdef0123456789abcdef01234567"
        for tag, commit, valid in [("v0.1", "", True), ("v0.1", good, True), ("", good, False),
                                   ("v0.1", good.upper(), False), ("v0.1", good[:-1], False),
                                   ("v0.1", good + "\n", False), ("v0.1&x", "", False)]:
            result = self.powershell_step(RELEASE_INPUTS, RELEASE_TAG=tag, RELEASE_COMMIT=commit)
            self.assertEqual(result.returncode == 0, valid, (tag, commit, result.stderr))

    def test_ci_tag_and_inventory(self):
        # Derive expected tags from the workspace Cargo.toml version so future patch bumps
        # remain green, and also test an explicit synthetic patch release manifest (0.1.1).
        cargo = self.work / "Cargo.toml"
        original_cargo = cargo.read_text(encoding="utf-8")
        version = tomllib.loads(original_cargo)["package"]["version"]
        full_tag = f"v{version}"
        valid_tags = [full_tag]
        if version.endswith(".0") and version.count(".") == 2 and "-" not in version and "+" not in version:
            valid_tags.append("v" + version[:-2])
        for tag in valid_tags:
            self.python_step(VALIDATE, ok=True, RELEASE_TAG=tag)
        for bad_tag in ("v99.99.99", f"{full_tag}&bad"):
            self.python_step(VALIDATE, ok=False, RELEASE_TAG=bad_tag)
        # Verify patch release tag matching (e.g. 0.1.1 accepts v0.1.1 and rejects v0.1 / v0.1.0).
        cargo.write_text(original_cargo.replace(f'version = "{version}"', 'version = "0.1.1"', 1), encoding="utf-8")
        self.python_step(VALIDATE, ok=True, RELEASE_TAG="v0.1.1")
        for wrong in ("v0.1", "v0.1.0"):
            self.python_step(VALIDATE, ok=False, RELEASE_TAG=wrong)
        cargo.write_text(original_cargo, encoding="utf-8")
        # Verify prerelease tags (e.g. 0.1.0-beta.1 accepts v0.1.0-beta.1 and rejects v0.1.0).
        cargo.write_text(original_cargo.replace(f'version = "{version}"', 'version = "0.1.0-beta.1"', 1), encoding="utf-8")
        self.python_step(VALIDATE, ok=True, RELEASE_TAG="v0.1.0-beta.1")
        for wrong in ("v0.1", "v0.1.0"):
            self.python_step(VALIDATE, ok=False, RELEASE_TAG=wrong)
        cargo.write_text(original_cargo, encoding="utf-8")
        # CI must reject a release profile that omits or disables overflow-checks.
        for bad_cargo in [
            original_cargo.replace("overflow-checks = true", "overflow-checks = false"),
            original_cargo.replace("overflow-checks = true", ""),
        ]:
            cargo.write_text(bad_cargo, encoding="utf-8")
            self.python_step(VALIDATE, ok=False, RELEASE_TAG=full_tag)
        cargo.write_text(original_cargo, encoding="utf-8")
        launcher = self.work / "scripts/kur.bat"
        original = launcher.read_bytes()
        for bad in [b"\xef\xbb\xbf"+original, b"\xff"+original, original.replace(b"\r\n", b"\n"),
                    original + "set x=ç\r\n".encode(), original.replace(b"@DLANE_SHA256@", b"")]:
            launcher.write_bytes(bad)
            self.python_step(VALIDATE, ok=False, RELEASE_TAG=full_tag)
        launcher.unlink()
        self.python_step(VALIDATE, ok=False, RELEASE_TAG=full_tag)

    def test_release_zip_and_hashes(self):
        targets = built_targets()
        self.assertTrue(targets, "Build discordlane.exe with cargo build --release first")
        source = ROOT / "target" / targets[0] / "release/discordlane.exe"
        path = self.work / "discordlane-release-input" / "discordlane.exe"
        path.parent.mkdir()
        shutil.copyfile(source, path)
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        self.python_step(PACKAGE, RUNNER_TEMP=str(self.work), RELEASE_TAG="v0.1", VERIFIED_SHA256=sha.upper())
        assets = self.work / "discordlane-release-assets"
        sums = (assets / "SHA256SUMS.txt").read_bytes().decode("ascii").splitlines()
        self.assertEqual(len(sums), 2)
        for line in sums:
            digest, name = line.split("  ")
            self.assertEqual(digest, hashlib.sha256((assets / name).read_bytes()).hexdigest())
        with zipfile.ZipFile(assets / "DiscordLane-v0.1-win64.zip") as z:
            self.assertEqual(len(z.namelist()), 8)
            for name in ["kur", "kaldir", "durum", "windivert-temizle"]:
                data = z.read(f"scripts/{name}.bat")
                self.assertEqual(data.count(sha.encode("ascii")), 1)
                self.assertNotIn(b"@DLANE_SHA256@", data)
                self.assertNotIn(b"\n", data.replace(b"\r\n", b""))
                self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
                data.decode("utf-8")

    def test_tag_check_with_local_objects_only(self):
        self.assertIn("ref: $"+"{{ needs.verify.outputs.commit }}",
                      (WORKFLOWS / "release.yml").read_text(encoding="utf-8"))
        # Only the pre-publish condition runs. Replace the two API reads with literal fixtures.
        body = PUBLISH[PUBLISH.index("$ErrorActionPreference"):PUBLISH.index("gh release create")]
        self.assertEqual(body.count("gh api "), 2)
        body = body.replace("gh api ", "Get-FixtureObject ")
        self.assertNotIn("gh ", body)
        prefix = r"""
$global:LASTEXITCODE=0
function Get-FixtureObject([string]$path) {
    $obj=@{type='commit';sha=$env:TEST_SHA}
    if ($path.Contains('/git/ref/') -and $env:TEST_MODE -eq 'annotated') {
        $obj=@{type='tag';sha=('c'*40)}
    }
    @{ref='refs/tags/v0.1';object=$obj} | ConvertTo-Json -Compress
}
"""
        for mode in ("annotated", "lightweight"):
            for matches in [True, False]:
                result = self.powershell_step(prefix + body, VERIFIED_COMMIT="a"*40,
                                              TEST_SHA=("a" if matches else "b")*40,
                                              TEST_MODE=mode, RELEASE_TAG="v0.1")
                self.assertEqual(result.returncode == 0, matches, result.stderr)
                if not matches:
                    self.assertIn(b"Release tag moved", result.stderr)

    def test_prerelease_flag_selection(self):
        # Run the full Publish verified assets script with a stubbed `gh` command to verify both
        # pre-publish tag revalidation and exact `--prerelease` splatting in Windows PowerShell 5.1.
        body = PUBLISH
        prefix = r"""
$global:LASTEXITCODE=0
function gh {
    param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Rest)
    if ($Rest[0] -eq 'api') {
        @{ref="refs/tags/$env:RELEASE_TAG";object=@{type='commit';sha=$env:VERIFIED_COMMIT}} | ConvertTo-Json -Compress
        return
    }
    Write-Output ('GH_ARGS=' + ($Rest -join '|'))
}
"""
        for tag, expect_pre in [("v0.1.0", False), ("v0.1", False),
                                ("v0.1.0-rc.1", True), ("v0.1.0-beta.1", True)]:
            res = self.powershell_step(prefix + body, VERIFIED_COMMIT="a" * 40,
                                       RELEASE_TAG=tag, RUNNER_TEMP=str(self.work),
                                       GITHUB_REPOSITORY="owner/repo")
            self.assertEqual(res.returncode, 0, (tag, res.stderr))
            out = res.stdout.decode("utf-8").strip()
            self.assertTrue(out.startswith("GH_ARGS=release|create|" + tag + "|"), (tag, out))
            args = out.removeprefix("GH_ARGS=").split("|")
            self.assertEqual("--prerelease" in args, expect_pre, (tag, args))
            self.assertIn("--verify-tag", args)
            self.assertIn("--generate-notes", args)


if __name__ == "__main__":
    unittest.main(verbosity=2)
