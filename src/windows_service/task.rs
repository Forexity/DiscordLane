use super::*;
use crate::status::read_windows;
use crate::win32::files::{self, Identity};
use std::io::Write;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Task {
    pub xml: String,
    pub args: String,
    pub running: bool,
}

const QUERY: &str = r#"
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
try {
    $svc=New-Object -ComObject 'Schedule.Service'
    $svc.Connect()
    $folder=$svc.GetFolder('\')
    try { $task=$folder.GetTask('DiscordLane') }
    catch {
        if ($_.Exception.GetBaseException().HResult -in -2147024894,-2147024893) { 'absent'; exit 0 }
        throw
    }
    $def=$task.Definition
    $a=$def.Actions.Item(1)
    $p=$def.Principal
    $sid=$p.UserId
    if ($sid -ne 'S-1-5-19') {
        $sid=([Security.Principal.NTAccount]$sid).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    if ($a.Arguments -match '[\r\n]' -or $def.Actions.Count -ne 1 -or $a.Type -ne 0 -or $sid -ne 'S-1-5-19' -or
        $a.Path -ine 'C:\ProgramData\discordlane\discordlane.exe' -or
        $a.WorkingDirectory -ine 'C:\ProgramData\discordlane' -or $p.RunLevel -ne 0) {
        throw 'Unrecognized scheduled task; no changes made'
    }
    $xml=$task.Xml
    [xml]$doc=$xml
    $privs=@($doc.Task.Principals.Principal.RequiredPrivileges.Privilege)
    if ($privs.Count -ne 1 -or $privs[0] -cne 'SeChangeNotifyPrivilege') { throw 'Unexpected task privileges' }
    $rawState=$task.GetType().InvokeMember('State',[Reflection.BindingFlags]::GetProperty,$null,$task,$null)
    if ($null -eq $rawState) { throw 'Missing task state' }
    $state=[int]$rawState
    if ($state -lt 1 -or $state -gt 4) { throw 'Unknown task state' }
    if ($task.GetInstances(0).Count -gt 0 -or $state -in 2,4) { 'active' } else { 'idle' }
    $a.Arguments
    $xml
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"#;
pub(super) fn valid_args(value: &str) -> bool {
    (0..8).any(|bits| {
        let opts = InstallOptions {
            policy: DomainPolicy {
                include_beta: bits & 1 != 0,
            },
            include_ipv6: bits & 2 != 0,
            http_redirect: bits & 4 != 0,
            split_mode: SplitModeSelection::Auto,
        };
        SplitMode::ALL
            .iter()
            .any(|&mode| task_arguments(Path::new(INSTALL_DIR), &opts, mode) == value)
    })
}
fn parse(text: &str) -> io::Result<Option<Task>> {
    if text == "absent" {
        return Ok(None);
    }
    let err = || io::Error::other("unexpected task configuration; refusing to modify");
    let mut parts = text.splitn(3, '\n');
    let running = match parts.next().ok_or_else(err)?.trim_end() {
        "active" => true,
        "idle" => false,
        _ => return Err(err()),
    };
    let args = parts.next().ok_or_else(err)?;
    let args = args.strip_suffix('\r').unwrap_or(args);
    let xml = parts.next().ok_or_else(err)?.trim_start_matches('\u{feff}');
    if !valid_args(args) || !xml.starts_with('<') || !xml.ends_with("</Task>") {
        return Err(err());
    }
    Ok(Some(Task {
        running,
        args: args.to_owned(),
        xml: xml.to_owned(),
    }))
}
pub(super) fn query() -> io::Result<Option<Task>> {
    parse(&read_windows(&system32_dir()?, QUERY)?)
}
pub(super) fn save(path: &Path, xml: &str) -> io::Result<Identity> {
    files::create_staged(path, |file| file.write_all(&encode_utf16le_bom(xml)))
}
fn command(args: &[&str]) -> io::Result<()> {
    let out = run_sys_cmd("schtasks.exe", args)?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "schtasks {} failed ({}): {}",
            args[0],
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}
fn registration_args<'a>(
    xml: &'a str,
    expected_existing: Option<&str>,
    inspect: impl FnOnce() -> io::Result<Option<Task>>,
) -> io::Result<Vec<&'a str>> {
    let mut args = vec!["/Create", "/TN", TASK_NAME, "/XML", xml];
    if let Some(expected) = expected_existing {
        let current =
            inspect()?.ok_or_else(|| io::Error::other("task disappeared before replacement"))?;
        if current.args != expected {
            return Err(io::Error::other("task changed before replacement"));
        }
        args.push("/F");
    }
    Ok(args)
}
pub(super) fn register(xml: &Path, expected_existing: Option<&str>) -> io::Result<()> {
    // With no existing task, leave /F off and stdin closed. Never confirm an overwrite.
    command(&registration_args(
        &xml.to_string_lossy(),
        expected_existing,
        query,
    )?)
}
pub(super) fn run() -> io::Result<()> {
    command(&["/Run", "/TN", TASK_NAME])
}

pub(super) fn stop(expected: &str) -> io::Result<()> {
    let current = query()?.ok_or_else(|| io::Error::other("task disappeared"))?;
    if current.args != expected {
        return Err(io::Error::other("task changed during maintenance"));
    }
    command(&["/Change", "/TN", TASK_NAME, "/DISABLE"])?;
    if query()?.is_some_and(|s| s.running)
        && let Err(e) = command(&["/End", "/TN", TASK_NAME])
        && query()?.is_some_and(|s| s.running)
    {
        return Err(e);
    }
    let limit = Instant::now() + Duration::from_secs(12);
    loop {
        let t = query()?.ok_or_else(|| io::Error::other("task disappeared"))?;
        if t.args != expected {
            return Err(io::Error::other("task identity changed"));
        }
        if !t.running {
            return Ok(());
        }
        if Instant::now() >= limit {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "previous task still running",
            ));
        }
        thread::sleep(Duration::from_millis(200));
    }
}
pub(super) fn delete(expected: &str) -> io::Result<()> {
    let current = query()?.ok_or_else(|| io::Error::other("task disappeared before delete"))?;
    if current.args != expected || current.running {
        return Err(io::Error::other("task changed before delete"));
    }
    command(&["/Delete", "/TN", TASK_NAME, "/F"])?;
    if query()?.is_some() {
        return Err(io::Error::other("task still registered"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_revalidated_replacements_use_force() {
        let create = registration_args("new.xml", None, || panic!("create only")).unwrap();
        assert_eq!(create, ["/Create", "/TN", TASK_NAME, "/XML", "new.xml"]);
        let current = || {
            Ok(Some(Task {
                args: "old".into(),
                running: false,
                xml: String::new(),
            }))
        };
        let replace = registration_args("new.xml", Some("old"), current).unwrap();
        assert_eq!(
            replace,
            ["/Create", "/TN", TASK_NAME, "/XML", "new.xml", "/F"]
        );
        assert!(registration_args("new.xml", Some("unexpected"), current).is_err());
        assert!(registration_args("new.xml", Some("old"), || Ok(None)).is_err());
        assert!(
            registration_args("new.xml", Some("old"), || Err(
                ErrorKind::PermissionDenied.into()
            ))
            .is_err()
        );
    }
    #[test]
    fn rejects_foreign_or_malformed_task_and_preserves_xml() {
        let opts = InstallOptions {
            policy: DomainPolicy::default(),
            include_ipv6: true,
            http_redirect: false,
            split_mode: SplitModeSelection::Auto,
        };
        let expected = task_arguments(Path::new(INSTALL_DIR), &opts, SplitMode::MidSni);
        let text = format!("active\r\n{expected}\r\n<Task>\r\n</Task>");
        let t = parse(&text).unwrap().unwrap();
        assert!(t.running);
        assert_eq!(t.xml, "<Task>\r\n</Task>");
        for invalid in [
            text.replace("run ", "off "),
            text.replace("run ", "run --no-prewarm "),
            text.replace("mid-sni", "auto"),
            text.replace("\r\n<Task>", " \t\r\n<Task>"),
            "garbage".into(),
        ] {
            assert!(parse(&invalid).is_err());
        }
        assert_eq!(parse("absent").unwrap(), None);
        let dir = crate::test_dir("task");
        let path = dir.join("task.xml");
        save(&path, &t.xml).unwrap();
        assert_eq!(fs::read(&path).unwrap(), encode_utf16le_bom(&t.xml));
        assert!(save(&path, "changed").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unreadable_or_null_task_state_fails_instead_of_reporting_idle() {
        let sys32 = system32_dir().unwrap();
        let (_, tail) = QUERY.split_once("$rawState=").unwrap();
        let denied_script = format!(
            "$ErrorActionPreference='Stop'\n\
            Add-Type -TypeDefinition 'public class DiscordLaneMaintDenied {{ public int State {{ get {{ throw new System.UnauthorizedAccessException(); }} }} }}'\n\
            $task=[DiscordLaneMaintDenied]::new()\n\
            try {{\n\
            $rawState={tail}"
        );
        assert!(read_windows(&sys32, &denied_script).is_err());
        let null_script = format!(
            "$ErrorActionPreference='Stop'\n\
            Add-Type -TypeDefinition 'public class DiscordLaneMaintNull {{ public object State {{ get {{ return null; }} }} }}'\n\
            $task=[DiscordLaneMaintNull]::new()\n\
            try {{\n\
            $rawState={tail}"
        );
        assert!(read_windows(&sys32, &null_script).is_err());
    }
}
