//! Full rollback: stop writers, undo independent components concurrently, then
//! remove owned data. Keep the disabled settings on any failure so a retry is
//! possible and a restart cannot silently enable auto-patching again.

use std::path::{Path, PathBuf};

pub fn run(manual: &[PathBuf]) -> Vec<String> {
    run_with_clients(manual, true)
}

fn run_with_clients(manual: &[PathBuf], stop: bool) -> Vec<String> {
    #[cfg(windows)]
    if let Err(error) = crate::paid_windows::check_paid_cleanup() {
        return vec![error];
    }
    if let Err(e) = stop_services() {
        return vec![e];
    }
    let mut targets = crate::find_all_installs();
    targets.extend_from_slice(manual);
    targets = targets
        .into_iter()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .collect();
    targets.sort_by_key(|p| p.to_string_lossy().to_lowercase());
    targets.dedup_by(|a, b| {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    });
    let mut errors = if stop { stop_clients() } else { Vec::new() };
    if !errors.is_empty() {
        return errors;
    }
    #[cfg(target_os = "linux")]
    {
        if crate::browser_web::root().is_dir() {
            if let Err(error) = crate::browser_web::set_mode(crate::browser_web::Mode::Off) {
                return vec![error];
            }
        }
        let errors = crate::paid_linux_entries::restore(&targets);
        if !errors.is_empty() {
            return errors;
        }
    }
    #[cfg(windows)]
    {
        if let Err(error) = crate::browser_web::set_mode(crate::browser_web::Mode::Off) {
            return vec![error];
        }
        let _ = crate::paid_windows::configure_gemini_desktop_free(false, 0);
        if crate::paid::enabled() || crate::paid_windows::has_paid_policy_state() {
            if let Err(error) = crate::paid_windows::clean() {
                return vec![error];
            }
        }
    }
    std::thread::scope(|scope| {
        let mut jobs = vec![scope.spawn(remove_network), scope.spawn(remove_environment)];
        for target in &targets {
            jobs.push(scope.spawn(move || revert_install(target)));
        }
        for job in jobs {
            match job.join() {
                Ok(found) => errors.extend(found),
                Err(_) => errors.push("Поток деактивации завершился аварийно".into()),
            }
        }
    });
    if errors.is_empty() {
        if let Err(e) = crate::telemetry::revert_claude() {
            errors.push(e);
        }
        if let Err(e) = crate::telemetry::revert_vscode() {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        for dir in [
            crate::background::install_dir(),
            crate::dns_forwarder::log_dir(),
        ] {
            if let Err(e) = remove_owned_dir(&dir) {
                errors.push(e);
            }
        }
    }
    errors
}

#[cfg(any(windows, test))]
fn uninstall_with(
    blockers: impl FnOnce() -> Result<usize, String>,
    prepare: impl FnOnce() -> Option<Vec<PathBuf>>,
    rollback: impl FnOnce(&[PathBuf]) -> Vec<String>,
) -> i32 {
    match blockers() {
        Ok(0) => {}
        Ok(_) => return 2,
        Err(_) => return 1,
    }
    let Some(manual) = prepare() else { return 1 };
    i32::from(!rollback(&manual).is_empty())
}

#[cfg(any(windows, test))]
fn uninstall_access(admin: bool, same_profile: bool, unused: bool) -> Option<i32> {
    match (admin, same_profile, unused) {
        (_, false, _) => Some(3),
        (_, true, true) => Some(0),
        (false, true, false) => Some(3),
        _ => None,
    }
}

#[cfg(windows)]
pub fn uninstall(expected: Option<PathBuf>) -> i32 {
    let actual = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let same_profile = expected.zip(actual).is_some_and(|(a, b)| {
        a.is_absolute() && b.is_absolute() && a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
    });

    // A fresh per-user installation has nothing to roll back and needs no UAC prompt.
    let absent = |p: PathBuf| matches!(p.try_exists(), Ok(false));
    let unused =
        absent(crate::dns_forwarder::log_dir()) && absent(crate::background::install_dir());
    if let Some(code) = uninstall_access(crate::utils::is_admin(), same_profile, unused) {
        return code;
    }
    let Some(mut settings) = crate::settings::Settings::load_for_uninstall() else {
        return 1;
    };
    let manual = settings.manual_paths.clone();
    uninstall_with(
        || blockers(&manual),
        || {
            settings
                .prepare_deactivation()
                .then_some(settings.manual_paths)
        },
        |manual| run_with_clients(manual, false),
    )
}

#[cfg(windows)]
fn blockers(manual: &[PathBuf]) -> Result<usize, String> {
    let self_pid = std::process::id();
    // Only the PID is interpolated; paths are compared in Rust so an unrelated
    // same-name server elsewhere is never blocked.
    let script = format!(
        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; \
         $names=@('Antigravity','Antigravity IDE','Antigravity CLI','agy', \
         'language_server','language_server_windows_x64','ag_unlocker'); \
         @(Get-CimInstance Win32_Process | Where-Object {{ \
            (($names -contains [IO.Path]::GetFileNameWithoutExtension($_.Name)) -or ($_.Name -like 'language_server*.exe')) -and \
            ($_.ProcessId -ne {self_pid}) \
         }} | ForEach-Object {{ if (!$_.ExecutablePath) {{ throw 'No executable path' }}; $_.ExecutablePath }})"
    );
    let out = crate::utils::powershell(&script).ok_or("PowerShell")?;
    if !out.status.success() {
        return Err("Get-CimInstance".into());
    }

    let canon = |p: &Path| {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .to_lowercase()
    };
    let owned: std::collections::HashSet<_> = owned_binary_paths(manual)
        .iter()
        .map(|p| canon(p))
        .collect();

    let mut hits = 0;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        if !line.is_empty() && owned.contains(&canon(Path::new(line))) {
            hits += 1;
        }
    }
    Ok(hits)
}

#[cfg(windows)]
fn owned_binary_paths(manual: &[PathBuf]) -> Vec<PathBuf> {
    let exe_names = [
        "Antigravity.exe",
        "Antigravity IDE.exe",
        "Antigravity CLI.exe",
    ];
    let mut out = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        out.push(exe);
    }
    let mut bases: Vec<PathBuf> = crate::find_all_installs();
    bases.extend(manual.iter().cloned());
    for base in &bases {
        for n in exe_names {
            out.push(base.join(n));
        }
        for t in crate::patch_binary::binary_targets(base) {
            out.push(t);
        }
    }
    out
}

#[cfg(windows)]
fn ps(script: &str) -> Result<(), String> {
    let out = crate::utils::powershell(&format!("$ErrorActionPreference='Stop'; {script}"))
        .ok_or("PowerShell: время ожидания истекло")?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(windows)]
fn stop_services() -> Result<(), String> {
    // Restore the shortcut and clear legacy IFEO filters before removing helpers.
    crate::launch_guard::restore_shortcut()?;
    crate::launch_guard::uninstall()?;
    crate::background::clear_run_keys();
    ps(r#"
foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\Antigravity.exe',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\Antigravity.exe')) {
  if (Test-Path -LiteralPath $root) {
    foreach ($key in @(Get-ChildItem -LiteralPath $root)) {
      $p=Get-ItemProperty -LiteralPath $key.PSPath
      if ($p.AGUnlockerOwner -eq 'AGUnlocker' -or $key.PSChildName -like 'AGUnlocker_*') {
        throw 'Фильтр запуска анлокера не удалён'
      }
    }
    if ((Get-ItemProperty -LiteralPath $root).Debugger -like '*ag_dns*') { throw 'Перенаправление запуска анлокера не удалено' }
  }
}
"#)?;
    let exe = crate::background::installed_exe()
        .to_string_lossy()
        .replace('\'', "''");
    ps(&format!(
        r#"
$tasks=@(Get-ScheduledTask | Where-Object {{
  $_.TaskPath -eq '\' -and $_.TaskName -in @('AG Unlocker DNS','AG Unlocker Watchdog','AG Unlocker Reopen')
}})
foreach ($t in $tasks) {{ $t | Stop-ScheduledTask; $t | Unregister-ScheduledTask -Confirm:$false }}
$workers=@(Get-CimInstance Win32_Process -Filter "Name='ag_dns.exe'" | Where-Object {{ $_.ExecutablePath -eq '{exe}' }})
foreach ($w in $workers) {{
  try {{ Stop-Process -Id $w.ProcessId -Force }} catch {{
    if (Get-Process -Id $w.ProcessId -ErrorAction SilentlyContinue) {{ throw }}
  }}
}}
$deadline=(Get-Date).AddSeconds(5)
do {{
  $alive=@(Get-CimInstance Win32_Process -Filter "Name='ag_dns.exe'" | Where-Object {{ $_.ExecutablePath -eq '{exe}' }})
  if (!$alive.Count) {{ break }}
  Start-Sleep -Milliseconds 100
}} while ((Get-Date) -lt $deadline)
if ($alive.Count) {{ throw 'Фоновый анлокер не остановлен' }}
"#
    ))
}

#[cfg(not(windows))]
fn stop_services() -> Result<(), String> {
    crate::background::disable_watchdog();
    crate::background::disable()
}

#[cfg(windows)]
fn stop_clients() -> Vec<String> {
    ps(r#"
$names=@('Antigravity','Antigravity IDE','Antigravity CLI','agy','language_server','language_server_windows_x64')
foreach ($p in @(Get-Process -Name $names -ErrorAction SilentlyContinue)) {
  try { Stop-Process -InputObject $p -Force; $p.WaitForExit(5000) | Out-Null }
  catch { if (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { throw } }
}
if (Get-Process -Name $names -ErrorAction SilentlyContinue) { throw 'Antigravity не закрыт' }
"#).err().into_iter().collect()
}

#[cfg(not(windows))]
fn stop_clients() -> Vec<String> {
    crate::patch_binary::kill_affected_processes();
    Vec::new()
}

fn remove_network() -> Vec<String> {
    crate::dns::remove_dns_nrpt_checked()
        .err()
        .into_iter()
        .collect()
}

fn remove_environment() -> Vec<String> {
    let mut errors = Vec::new();
    for result in [
        crate::endpoint::remove_proxy(&crate::proxy::proxy_url(), ""),
        crate::endpoint::remove_cli(),
        crate::endpoint::clear_node_ca(&crate::proxy::ca_cert_path().to_string_lossy()),
    ] {
        if let Err(e) = result {
            errors.push(e);
        }
    }
    #[cfg(windows)]
    if let Err(e) = ps(r#"
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -eq 'CN=AG Unlocker local CA' } | Remove-Item -Force
"#)
    {
        errors.push(e);
    }
    errors
}

fn revert_install(inst: &Path) -> Vec<String> {
    let mask = |e: String| {
        format!(
            "{}: {e}",
            crate::utils::mask_path(&inst.display().to_string())
        )
    };
    if let Err(e) = crate::endpoint::remove_ide(inst) {
        return vec![mask(e)];
    }
    #[cfg(not(windows))]
    if crate::elevate::deactivation_needs_root(inst) {
        return match crate::elevate::deactivate_as_root(inst) {
            Ok(out) => out
                .errors
                .into_iter()
                .chain(out.warnings)
                .map(mask)
                .collect(),
            Err(e) => vec![mask(e)],
        };
    }
    let out = revert_install_files(inst);
    out.errors
        .into_iter()
        .chain(out.warnings)
        .map(mask)
        .collect()
}

// Only installation files belong in the elevated helper. Keep the last
// archive until the restored files have been verified.
pub(crate) fn revert_install_files(inst: &Path) -> crate::elevate::Reverted {
    use crate::elevate::Reverted;
    let resources = crate::resources_dir(inst);
    let app_asar = resources.join("app.asar");
    let backup = resources.join("app.asar.bak");
    let mut out = Reverted::default();

    // Refuse unexpected links or directories before restoring anything.
    for p in [&resources, &app_asar, &backup] {
        match std::fs::symlink_metadata(p) {
            Ok(md) if (p == &resources && !md.is_dir()) || (p != &resources && !md.is_file()) => {
                out.errors
                    .push(format!("{}: неожиданный тип файла", p.display()));
                return out;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                out.errors.push(format!("{}: {e}", p.display()));
                return out;
            }
        }
    }

    let mut out = crate::elevate::revert_files(inst);
    for target in crate::patch_binary::binary_targets(inst) {
        match std::fs::read(&target) {
            Ok(bytes)
                if bytes
                    .windows(crate::endpoint::PROXY_ENV_VAR.len())
                    .any(|w| w == crate::endpoint::PROXY_ENV_VAR.as_bytes()) =>
            {
                out.errors.push(format!(
                    "{}: переименование прокси осталось в бинарном файле",
                    target.display()
                ));
            }
            Ok(_) => {}
            Err(e) => out.errors.push(format!("{}: {e}", target.display())),
        }
    }

    if out.errors.is_empty() && out.warnings.is_empty() {
        match std::fs::symlink_metadata(&backup) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => out.errors.push(format!("{}: {e}", backup.display())),
            Ok(meta)
                if meta.is_file()
                    && std::fs::symlink_metadata(&app_asar).is_ok_and(|m| m.is_file())
                    && crate::asar::has_app_archive(&app_asar) =>
            {
                if let Err(e) = std::fs::remove_file(&backup) {
                    out.errors.push(format!("{}: {e}", backup.display()));
                }
            }
            Ok(_) => out
                .errors
                .push(format!("{}: архив не восстановлен", app_asar.display())),
        }
    }
    out
}

fn remove_owned_dir(path: &Path) -> Result<(), String> {
    let owned = path.is_absolute()
        && path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("AGUnlocker"));
    if !owned {
        return Err(format!(
            "Отказ от удаления неожиданного пути: {}",
            path.display()
        ));
    }
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("Отказ от удаления ссылки: {}", path.display()))
        }
        #[cfg(windows)]
        Ok(meta) if std::os::windows::fs::MetadataExt::file_attributes(&meta) & 0x400 != 0 => {
            // Directory junctions must never be traversed during partial cleanup.
            Err(format!("Отказ от удаления ссылки: {}", path.display()))
        }
        #[cfg(windows)]
        Ok(_) if path == crate::dns_forwarder::log_dir() && crate::browser_web::root().is_dir() => {
            remove_except_extension(path).map_err(|e| format!("{}: {e}", path.display()))
        }
        Ok(_) => std::fs::remove_dir_all(path).map_err(|e| format!("{}: {e}", path.display())),
    }
}

/// Unpacked extensions are loaded from their original folder on every browser
/// start. Keep this one disabled installation and remove the other owned state.
#[cfg(windows)]
fn remove_except_extension(path: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_name().eq_ignore_ascii_case("web-extension") {
            continue;
        }
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uninstall_refuses_other_profiles_busy_clients_and_failed_preparation() {
        assert_eq!(uninstall_access(false, true, true), Some(0));
        assert_eq!(uninstall_access(false, true, false), Some(3));
        assert_eq!(uninstall_access(true, false, false), Some(3));
        assert_eq!(uninstall_access(true, true, false), None);
        for (clients, code) in [(Ok(1), 2), (Err("probe".into()), 1)] {
            assert_eq!(
                uninstall_with(
                    || clients,
                    || panic!("settings changed"),
                    |_| panic!("rollback started")
                ),
                code
            );
        }
        assert_eq!(
            uninstall_with(|| Ok(0), || None, |_| panic!("rollback started")),
            1
        );
    }

    #[test]
    fn uninstall_passes_manual_paths_and_propagates_rollback_errors() {
        for (errors, code) in [(vec![], 0), (vec!["rollback failed".into()], 1)] {
            let path = PathBuf::from("manual install");
            assert_eq!(
                uninstall_with(
                    || Ok(0),
                    || Some(vec![path.clone()]),
                    |manual| {
                        assert_eq!(manual, std::slice::from_ref(&path));
                        errors
                    }
                ),
                code
            );
        }
    }

    #[test]
    fn installer_calls_shared_deactivation_unconditionally() {
        let text = include_str!("../installer.iss");
        let (_, uninstall) = text
            .split_once("if Step <> usUninstall then Exit;")
            .unwrap();
        assert!(!text.contains("paid-proxy-enabled"));
        assert!(!text.contains("--clear-paid-mode"));
        let call = uninstall.find("--deactivate-for-uninstall").unwrap();
        let failure = uninstall.find("if ExitCode <> 0 then").unwrap();
        assert!(call < failure && failure < uninstall.find("ManagedStartupShortcut()").unwrap());
        let probe = uninstall.find("if not Exec(").unwrap();
        let elevated = uninstall.find("ShellExec('runas'").unwrap();
        assert!(call < probe && probe < elevated && elevated < failure);
        assert!(uninstall[probe..elevated].contains("if ExitCode = 3 then"));
        assert!(uninstall[call..failure].contains("ewWaitUntilTerminated"));
        assert!(uninstall[failure..].contains("RaiseException("));
    }

    fn fixture(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ag-archive-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(crate::resources_dir(&dir)).unwrap();
        dir
    }

    fn write_valid_asar(path: &Path) {
        let pkg = br#"{"name":"demo"}"#;
        let main_js = b"console.log('orig');";
        let meta = serde_json::json!({
            "files": {
                "package.json": { "size": pkg.len(), "offset": "0" },
                "src": { "files": { "main.js":
                    { "size": main_js.len(), "offset": pkg.len().to_string() } } }
            }
        });
        let jb = serde_json::to_vec(&meta).unwrap();
        let pad = (4 - (jb.len() % 4)) % 4;
        let padded = jb.len() + pad;
        let mut raw = Vec::new();
        raw.extend_from_slice(&4u32.to_le_bytes());
        raw.extend_from_slice(&((8 + padded) as u32).to_le_bytes());
        raw.extend_from_slice(&((padded + 4) as u32).to_le_bytes());
        raw.extend_from_slice(&(jb.len() as u32).to_le_bytes());
        raw.extend_from_slice(&jb);
        raw.resize(raw.len() + pad, 0);
        raw.extend_from_slice(pkg);
        raw.extend_from_slice(main_js);
        std::fs::write(path, raw).unwrap();
    }

    #[test]
    fn truncated_live_asar_preserves_backup() {
        let inst = fixture("truncated");
        let res = crate::resources_dir(&inst);
        let asar = res.join("app.asar");
        write_valid_asar(&asar);
        let len = std::fs::metadata(&asar).unwrap().len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&asar)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        assert!(crate::asar::read_asar_entry(&asar, "package.json").is_some());
        std::fs::write(res.join("app.asar.bak"), b"original").unwrap();
        assert!(!revert_install_files(&inst).errors.is_empty());
        assert_eq!(std::fs::read(res.join("app.asar.bak")).unwrap(), b"original");
        std::fs::remove_dir_all(&inst).unwrap();
    }

    #[test]
    fn damaged_live_asar_preserves_backup() {
        let inst = fixture("incomplete");
        let res = crate::resources_dir(&inst);
        std::fs::write(res.join("app.asar"), b"").unwrap();
        std::fs::write(res.join("app.asar.bak"), b"original").unwrap();
        assert!(!revert_install_files(&inst).errors.is_empty());
        assert_eq!(std::fs::read(res.join("app.asar.bak")).unwrap(), b"original");
        std::fs::remove_dir_all(&inst).unwrap();
    }

    #[test]
    fn only_full_deactivation_removes_leftover_backup() {
        let inst = fixture("plain-keeps");
        let res = crate::resources_dir(&inst);
        write_valid_asar(&res.join("app.asar"));
        std::fs::write(res.join("app.asar.bak"), b"old-patch").unwrap();
        let plain = crate::elevate::revert_files(&inst);
        assert!(
            plain.errors.is_empty() && plain.warnings.is_empty(),
            "{plain:?}"
        );
        assert!(res.join("app.asar.bak").is_file());
        #[cfg(unix)]
        if !crate::utils::is_admin() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&res, std::fs::Permissions::from_mode(0o555)).unwrap();
            let needs_root = crate::elevate::deactivation_needs_root(&inst);
            std::fs::set_permissions(&res, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(needs_root);
        }
        let done = revert_install_files(&inst);
        assert!(
            done.errors.is_empty() && done.warnings.is_empty(),
            "{done:?}"
        );
        assert!(res.join("app.asar").is_file());
        assert!(!res.join("app.asar.bak").exists());
        std::fs::remove_dir_all(&inst).unwrap();
    }

    #[test]
    fn backup_kept_when_restore_warns() {
        let inst = fixture("warn-keeps");
        let res = crate::resources_dir(&inst);
        write_valid_asar(&res.join("app.asar"));
        std::fs::write(res.join("app.asar.bak"), b"old-patch").unwrap();
        // `resources/app` as a plain file makes the restore fail -> warning.
        std::fs::write(res.join("app"), b"not-a-dir").unwrap();
        let done = revert_install_files(&inst);
        assert!(!done.warnings.is_empty(), "{done:?}");
        assert!(
            res.join("app.asar.bak").is_file(),
            "a warned restore must keep the backup"
        );
        std::fs::remove_dir_all(&inst).unwrap();
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn unexpected_link_refused_before_restore() {
        let inst = fixture("link-refused");
        let res = crate::resources_dir(&inst);
        std::fs::write(res.join("real-asar"), b"target").unwrap();
        std::os::unix::fs::symlink(res.join("real-asar"), res.join("app.asar")).unwrap();
        std::fs::write(res.join("app.asar.bak"), b"old-patch").unwrap();
        let done = revert_install_files(&inst);
        assert!(!done.errors.is_empty(), "{done:?}");
        assert!(
            res.join("app.asar.bak").is_file(),
            "a refusal must keep the backup"
        );
        assert_eq!(std::fs::read(res.join("real-asar")).unwrap(), b"target");
        std::fs::remove_dir_all(&inst).unwrap();
    }

    #[test]
    fn lone_backup_restored_into_app_asar() {
        let inst = fixture("lone-backup");
        let res = crate::resources_dir(&inst);
        std::fs::write(res.join("app.asar.bak"), b"pristine").unwrap();
        let done = revert_install_files(&inst);
        assert!(
            done.errors.is_empty() && done.warnings.is_empty(),
            "{done:?}"
        );
        let asar = res.join("app.asar");
        assert!(asar.is_file());
        assert_eq!(std::fs::read(&asar).unwrap(), b"pristine");
        assert!(!res.join("app.asar.bak").exists());
        std::fs::remove_dir_all(&inst).unwrap();
    }

    #[test]
    fn cleanup_refuses_unowned_paths() {
        assert!(remove_owned_dir(Path::new(".")).is_err());
        assert!(remove_owned_dir(&std::env::temp_dir()).is_err());
    }

    #[test]
    fn rollback_restores_both_binary_edits_and_js_and_removes_backups() {
        let root = std::env::temp_dir().join(format!("ag_full_rollback_{}", std::process::id()));
        let bin_dir = root.join("resources/bin");
        let js_dir = root.join("resources/app/out");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&js_dir).unwrap();
        #[cfg(windows)]
        let binary = bin_dir.join("language_server.exe");
        #[cfg(not(windows))]
        let binary = bin_dir.join("language_server");
        let (original, patched) = crate::patch_binary::field_signatures();
        let mut bytes = patched.to_vec();
        bytes.extend_from_slice(crate::endpoint::PROXY_ENV_VAR.as_bytes());
        std::fs::write(&binary, bytes).unwrap();
        let js = js_dir.join("main.js");
        std::fs::write(&js, "rewritten body\n// UNLOCKED").unwrap();
        std::fs::write(js_dir.join("main.js.ag_backup"), "original body").unwrap();
        assert!(revert_install(&root).is_empty());
        let mut expected = original.to_vec();
        expected.extend_from_slice(&crate::patch_binary::proxy_var_original());
        assert_eq!(std::fs::read(&binary).unwrap(), expected);
        assert_eq!(std::fs::read_to_string(&js).unwrap(), "original body");
        assert!(!js_dir.join("main.js.ag_backup").exists());
        assert!(
            revert_install(&root).is_empty(),
            "an already clean installation is a successful no-op"
        );
        std::fs::write(&js, "rewritten body\n// UNLOCKED").unwrap();
        assert!(
            !revert_install(&root).is_empty(),
            "a lost backup must prevent a clean success"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn disabled_extension_survives_full_deactivation() {
        let root = std::env::temp_dir().join(format!("aiu-web-deactivate-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&root).unwrap();
        let package = root.join("web-extension/chromium");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(package.join("manifest.json"), b"keep").unwrap();
        std::fs::write(root.join("settings.json"), b"remove").unwrap();
        remove_except_extension(&root).unwrap();
        assert_eq!(std::fs::read(package.join("manifest.json")).unwrap(), b"keep");
        assert!(!root.join("settings.json").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn cleanup_removes_only_the_dedicated_state_directory_and_is_idempotent() {
        let root = std::env::temp_dir().join(format!("ag_cleanup_{}", std::process::id()));
        let owned = root.join("AGUnlocker");
        std::fs::create_dir_all(owned.join("nested")).unwrap();
        std::fs::write(owned.join("nested/settings.json"), b"test").unwrap();
        std::fs::write(root.join("unrelated.txt"), b"keep").unwrap();
        remove_owned_dir(&owned).unwrap();
        remove_owned_dir(&owned).unwrap();
        assert_eq!(std::fs::read(root.join("unrelated.txt")).unwrap(), b"keep");
        std::fs::remove_dir_all(root).unwrap();
    }
}
