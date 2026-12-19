# Security Policy — DiscordLane (`discordlane`)

> **Türkçe özet:** discordlane çekirdek sürücüsü yüklemez, TLS trafiğini çözmez (MITM yok), sertifika
> yüklemez, Windows Defender'a istisna eklemez ve sistem DNS/proxy ayarlarınızı değiştirmez.
> Yalnızca `hosts` dosyasına işaretli bir Discord bloğu ekler ve en düşük yetkili `LOCAL SERVICE`
> hesabıyla çalışan yerel bir aktarıcı kurar. İmzasız olduğu için Windows SmartScreen uyarı
> verebilir: indirdiğiniz dosyaları `SHA256SUMS.txt` ile doğrulayın veya kaynaktan kendiniz
> derleyin. Güvenlik açıklarını **herkese açık Issue olarak değil**, aşağıdaki özel bildirim
> yoluyla iletin.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes — security fixes are released as new 0.1.x versions |
| < 0.1   | No |

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

1. Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose
   **Report a vulnerability** ([direct link](https://github.com/Forexity/DiscordLane/security/advisories/new)).
2. If that option is not available, open a public issue titled *"Security contact request"*
   **without any technical details**, and a maintainer will arrange a private channel.

Please include the output of `discordlane --version`, your Windows version and build (`winver`), the
command or launcher you used, expected versus actual behaviour, the impact, and a minimal
reproduction if you have one.

This is a volunteer project. We aim to acknowledge reports within 7 days, agree on a fix and
disclosure timeline with you, and credit you in the release notes unless you prefer otherwise.

Out of scope (please use normal issues): ISP blocking methods discordlane cannot bypass, Discord outages,
the expected SmartScreen warning for unsigned builds, and feature requests.

## What discordlane does

discordlane is a single user-mode Windows program with one job: letting Discord reach its own servers on
networks that block it with **(1) DNS poisoning** and **(2) SNI-based deep packet inspection**.

* **Layer 1 – name resolution.** A marked block in `C:\Windows\System32\drivers\etc\hosts` maps
  16 Discord host names to the local forwarder (`127.77.0.1`, plus `::1` when the IPv6 listener
  is up). The forwarder resolves real addresses itself with DNS-over-HTTPS through WinHTTP
  (HTTPS with operating-system certificate validation, HTTP/2, no proxy) against the numeric
  endpoints `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4` and `9.9.9.9`. There is no fallback to
  plain DNS; a bounded last-known-good cache bridges short resolver outages.
* **Layer 2 – TLS record re-framing.** The forwarder reads the client's first TLS ClientHello,
  checks its SNI against the allowlist, and re-frames that ClientHello into several TLS records
  under RFC 8446 §5.1. `mid-sni` and `two-writes` split inside the SNI name. `multi-record`
  adds a boundary before the name. `first-byte` splits after the first handshake byte.
  The optional local SOCKS5 mode sends the handshake without a deliberate split. Payload bytes
  remain unchanged. A 302 redirect on the optional HTTP listeners applies to allowed Discord
  names, including invite links. If `--http-redirect` is omitted while another local program owns
  port 80, plaintext `http://` links to mapped Discord hosts will reach that local program
  (HTTPS on port 443 is unaffected).

## Security guarantees

These properties are enforced by the code, and where noted, re-checked in CI on every build.

| Property | How it is enforced |
| --- | --- |
| **No kernel drivers** | The forwarder uses ordinary user-mode TCP sockets. It does not install a driver. Voice UDP flows and voice/Go Live hosts (`*.discord.media`) are excluded from the allowlist and forwarder; Phoenix (the new Discord desktop client), Go Live behavior, and game or anti-cheat compatibility require separate tests with documented client versions. |
| **No MITM, no certificates** | No root CA is installed and TLS is never terminated: certificate validation stays end-to-end between Discord (or your browser) and Discord's servers. Only the record headers of the first ClientHello are re-framed. |
| **No security-product changes** | No Windows Defender exclusions, no firewall rules; SmartScreen and UAC are untouched. |
| **No system network changes** | Adapter DNS servers, proxy/PAC settings, routes and VPNs are untouched. The hosts editor manages its marked block, an original backup and a recovery snapshot. A DNS cache flush failure produces a warning. |
| **Strict Discord allowlist** | Exactly 16 Discord host names are written to hosts (`--include-beta` adds `ptb` and `canary`). The forwarder accepts only SNI values that are allowlisted names or label-boundary subdomains of `discord.com`, `discord.gg`, `discordapp.com`, `discordapp.net` and `discord.co`, and drops everything else — it is not an open proxy. |
| **Loopback only** | Listeners bind only loopback addresses (`127.77.0.1:443`, `[::1]:443`, and `:80` for the optional HTTP→HTTPS 302 redirector) with `SO_EXCLUSIVEADDRUSE` and non-inheritable handles. Non-loopback binds and non-loopback SOCKS5 upstreams are refused. Ownership checks use the actual local endpoints. IPv6 wildcard rows alone do not prove an IPv4 conflict. Exclusive bind enforces the final reservation. Optional IPv6 and HTTP listeners are supervised with bounded backoff retries if a transient bind conflict occurs after startup. |
| **Least-privilege runtime** | The background task runs as `LOCAL SERVICE` (S-1-5-19) at `LeastPrivilege` with only `SeChangeNotifyPrivilege` (no `SeImpersonatePrivilege`). |
| **Locked install folder** | CreateDirectoryW sets a protected DACL and Administrators ownership on the new `C:\ProgramData\discordlane` directory. SYSTEM and Administrators get full control. LOCAL SERVICE and Users get read and execute. LOCAL SERVICE gets Modify only in logs and state. Existing targets are checked by handle for identity, link count, reparse attributes, owner and write grants, and staging leftovers are cleaned safely using POSIX delete semantics where supported. Untrusted directories require manual review. |
| **System32-only DLL loading** | The PE load configuration sets `DependentLoadFlags = 0x0800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`), so even load-time imports are resolved from System32 (Windows 10 1607 and later), and `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` runs at start-up. Imports are limited to eight System32 DLLs. **CI-enforced.** |
| **PE exploit mitigations** | `DllCharacteristics` includes `0x0160` (`HIGH_ENTROPY_VA`, `DYNAMIC_BASE`, `NX_COMPAT`): 64-bit ASLR and DEP. Release builds keep integer-overflow checks enabled. **CI-enforced.** |
| **Trusted system tools** | Rust resolves Windows tools using GetSystemDirectoryW. The batch helpers use the CMD application directory. PowerShell runs with `-NoProfile` and a restricted module path (also reset internally inside Rust-spawned queries). |
| **Hosts editing** | Administrative lifecycle operations serialize on an Administrators-only Win32 private-namespace mutex (`DiscordLaneAdmin\Lifecycle-v1`). Reads, edits, sync and verification use one file handle with FILE_SHARE_READ. The editor enforces a 32 MiB input and output limit, refuses UTF-16 BOMs and unexpected DataBasePath values, and preserves the original file object. It attempts verified rollback on write, resize, sync or verification errors. A crash can still interrupt an in-place write. |
| **Resource limits** | Up to 512 TLS connections plus 64 per optional HTTP listener, or 640 with both. The 10-second deadline covers ClientHello reading only. Limits include 64 KiB of handshake bytes, 2,048 input records, 8 KiB per DoH body and a 2 MiB log rotation threshold. A direction with pending bytes and no write progress expires after 60 seconds. |
| **DNS cache** | Positive and negative caches each hold at most 256 names. Positive entries use the remaining TTL capped at one hour in the shared forwarder (including disk-loaded entries). Stale answers expire 24 hours after insertion. The resolver remembers the last working DoH endpoint to avoid repeatedly hitting blocked providers during short stale refreshes. A validated NXDOMAIN invalidates the name and tracks dirty state for durable disk persistence; contradictory NXDOMAIN+AAAA responses are rejected. Disk writes happen outside the in-memory lookup lock. Local worker saturation does not poison negative failure backoff. An explicit writer lock conflict stops startup. Some filesystem access errors allow a logged memory-only fallback. |
| **Supply chain** | Cargo builds use `--locked --offline` with zero third-party crates and a pinned toolchain (`1.100.1-x86_64-pc-windows-gnu`). Actions use full commit SHAs. Verification runs with read access and executes `tests/workflows.py`. Tag-push releases are bound to the originating `github.sha`. The entire publish job has `contents: write`. It checks out the verified commit, rechecks the EXE digest, validates four launchers and resolves the remote tag again immediately before publication. Restrict updates and deletes on release tags to close the remaining check-to-publish window. |
| **Launchers** | Release scripts accept only the EXE at the package root. Before UAC elevation and before execution, they reject UNC and mapped network paths across every launcher mode, check full non-root directory ancestry, package/file ACLs, reparse attributes and the embedded EXE SHA-256 while holding an open read handle, then copy verified bytes to a private staging directory and run from memory inside a pre-parsed CMD block without re-reading `.bat` files from disk (as with any batch file, initial launch relies on pre-launch package verification). They trust the current account, Administrators, SYSTEM and TrustedInstaller (for system ancestors). Verify the whole ZIP before extraction and extract to a private local directory such as `%USERPROFILE%\DiscordLane`. An attacker able to edit the script itself can replace its digest. UAC relaunch uses `ProcessStartInfo` with `UseShellExecute = true` and passes local paths as Base64-encoded data so `%` and special characters survive elevation. Uninstall and driver cleanup ask for E/H confirmation before running the EXE. |
| **Driver cleanup** | The opt-in administrative command checks tasklist results and requires both `WinDivert` and `WinDivert14` to pass preflight verification before any mutation (requiring `SERVICE_KERNEL_DRIVER` and a recognized canonical GoodbyeDPI path ending in `WinDivert32.sys` or `WinDivert64.sys`). Once preflight passes, stop and delete calls run directly through each open verified SCM handle independently and report both results. Check both services after reboot. |

## Threat model and known limitations

* **Not a VPN and not an anonymity tool.** Your ISP can still see that you connect to Discord's
  IP addresses and how much data you transfer. If an ISP blocks Discord by IP address, discordlane alone
  cannot help; see `--upstream-socks5` in the README.
* **Administrator rights are required to install** (hosts file and scheduled task). An attacker who
  already has administrator rights on the machine is out of scope.
* **Local processes** can connect to the loopback forwarder, but can only reach the allowlisted
  Discord hosts through it. Local users can run the installed binary (Read & Execute) but cannot
  modify the installation without administrator rights.
* **The hosts file is shared.** Other software (some "optimizers", antivirus "hosts protection")
  may rewrite or lock it; `discordlane status` reports whether the discordlane block is present.
* **A probe is not a full connection.** `discordlane probe` and automatic mode selection confirm that a TLS
  ServerHello with matching session ID, TLS 1.3 supported_versions and an X25519 key share
  comes back. HelloRetryRequest is reported separately and does not count as success.
  This check does not authenticate the server or verify the cryptographic exchange.
* **Resolver deadlines.** The caller waits at most 12 seconds across HTTPS attempts, or 3 seconds
  when a stale entry is available. An outstanding synchronous Windows call can finish later.
  At most 32 resolver workers can be active. Socket connection attempts have separate limits.
* **Listener identity.** `on` requires verified IPv4 ownership and, for `--ipv6`, the same process
  on IPv6. Use the same executable for a foreground run and activation. Non-admin `status` reports
  restricted task access (`restricted`) and `discordlane.exe detected; full ownership check requires Administrator`
  without false conflict errors, reports unavailable process information as `unknown`, and checks both
  `WinDivert` and `WinDivert14`.
* **Unsigned binaries.** Releases are not Authenticode-signed (see below).
* **No reproducible-build guarantee yet.** Verify releases by hash, or build them yourself.

## SmartScreen, Smart App Control and verifying downloads

**Why the warning appears:** Windows SmartScreen warns about programs that are not signed with a
paid code-signing certificate and have little download reputation yet. discordlane is a new, unsigned
open-source project, so *"Windows protected your PC"* is expected. Smart App Control (Windows 11,
when enabled) may block unsigned programs entirely.

**Verify before running.** Every GitHub Release contains `SHA256SUMS.txt`, produced by the
repository's `Windows release` workflow from the tagged commit (the workflow log prints the same
hashes). Download `DiscordLane-v0.1.0-win64.zip` (not GitHub's auto-generated
"Source code" archive) and verify the ZIP **before extracting** in PowerShell:

```powershell
# Release ZIP users (verify before extraction):
Get-FileHash .\DiscordLane-*-win64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS.txt

# Standalone CLI users (only if you downloaded discordlane.exe directly):
Get-FileHash .\discordlane.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

The hashes must match exactly (`SHA256SUMS.txt` uses lowercase, `Get-FileHash` prints uppercase —
the letters and digits must be identical). Matching checksums verify download integrity against
the published release; they do not independently guarantee software safety. Only download from
the official Releases page (`https://github.com/Forexity/DiscordLane/releases`). If SmartScreen appears after the hashes match, choose
**More info → Run anyway**.

**Or build it yourself** with the same pinned toolchain and command as CI (no reproducibility claim
is made, so your hash will differ from the release; any current `stable-x86_64-pc-windows-gnu` also works):

```powershell
rustup toolchain install 1.100.1-x86_64-pc-windows-gnu --profile minimal
cargo +1.100.1-x86_64-pc-windows-gnu build --locked --offline --release --target x86_64-pc-windows-gnu
# Result: target\x86_64-pc-windows-gnu\release\discordlane.exe
```

Use a source folder whose path contains only ASCII characters (for example `C:\src\discordlane`); the
MinGW linker tools may fail on paths with non-ASCII characters.

## Uninstalling and manual recovery

* `discordlane off` removes the managed hosts block. It leaves the background task running.
* `discordlane uninstall` or the packaged `scripts\kaldir.bat` verifies the installation and task,
  removes the hosts block, then ends and deletes the verified task before removing known files.
  A partial failure returns 1. Run uninstall from the release package to avoid locking the installed EXE.
* If `hosts.discordlane.recovery` exists next to hosts after an interruption, compare it with the live
  file before editing again. It records the contents just before the interrupted edit. Keep later
  changes from other tools. Remove the recovery file only after reconciling the two versions.
* Upgrades save the old executable and task XML when needed. A failed upgrade attempts to
  restore them. If rollback fails, keep the previous EXE and XML files for manual review.
  Confirm task actions, account, file identity and permissions before reusing any saved file.
* If the program is missing, check these items as an administrator.
  1. Open `C:\Windows\System32\drivers\etc\hosts` in an editor started as administrator and delete
     everything from `# BEGIN discordlane` through `# END discordlane`.
     (`hosts.discordlane.bak` holds the file as it was before discordlane first changed it; restoring it also
     discards later changes made by other programs.)
  2. In Task Scheduler, enable **View → Show Hidden Tasks** (*Görünüm → Gizli Görevleri Göster*)
     because the task is registered with `<Hidden>true</Hidden>`, then verify the DiscordLane action and
     LOCAL SERVICE principal. End the task and delete it only after verification.
  3. Remove only recognized DiscordLane files under `C:\ProgramData\discordlane`. Preserve unfamiliar entries.
  4. `ipconfig /flushdns`
