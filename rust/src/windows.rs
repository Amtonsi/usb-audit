use crate::{eventlog, model::notice, store::Store};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use std::{
    ffi::OsString,
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
    time::Duration,
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const NAME: &str = "UsbAuditRust";
const REPORT: &str = include_str!("../../src/Report.ps1");
const VIEWER: &str = include_str!("../../src/viewer.html");

pub(crate) fn powershell() -> Result<Command> {
    // Служба получает SystemRoot от SCM. Рабочая папка и исполняемый файл заданы явно.
    let windows = std::env::var_os("SystemRoot").context("SystemRoot отсутствует")?;
    let system = PathBuf::from(windows).join("System32");
    let mut command = Command::new(system.join("WindowsPowerShell/v1.0/powershell.exe"));
    command
        .current_dir(system)
        .creation_flags(0x08000000)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ]);
    Ok(command)
}

pub fn report(root: &Path, store: &Store, output: &Path, scope: Option<&str>) -> Result<()> {
    let stage = root
        .join("Runtime")
        .join(format!("report-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&stage)?;
    let result = (|| {
        let data = stage.join("Data");
        fs::create_dir_all(data.join("Active"))?;
        fs::create_dir(data.join("Archive"))?;
        store.stage_reports(&data)?;
        fs::write(stage.join("Report.ps1"), REPORT)?;
        fs::write(stage.join("viewer.html"), VIEWER)?;
        let mut cmd = powershell()?;
        cmd.arg(stage.join("Report.ps1"))
            .arg("-DataRoot")
            .arg(data)
            .arg("-OutputPath")
            .arg(output)
            .arg("-NoOpen");
        match scope {
            None => {
                cmd.arg("-RequireComplete");
            }
            Some("") => {
                cmd.arg("-ActiveOnly");
            }
            Some(name) => {
                cmd.arg("-ArchiveName").arg(name);
            }
        }
        let result = cmd.output()?;
        if !result.status.success() {
            bail!(
                "Формирование HTML: {}",
                String::from_utf8_lossy(&result.stderr).trim()
            );
        }
        Ok(())
    })();
    let cleanup = fs::remove_dir_all(stage);
    result.and_then(|()| Ok(cleanup?))
}

pub fn observe_for(root: &Path, seconds: u64) -> Result<()> {
    let (send, recv) = mpsc::channel();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds));
        let _ = send.send(());
    });
    collect(root, recv, || Ok(()))
}

fn collect(root: &Path, stop: mpsc::Receiver<()>, ready: impl FnOnce() -> Result<()>) -> Result<()> {
    let store = Store::open(&root.join("journal.redb"))?;
    fs::create_dir_all(root.join("Archive"))?;
    let archive_roots = crate::archive::aliases(&root.join("Archive"));
    let archive_recovery = store.recover_archives(&root.join("Archive"));
    let rules = crate::denial::load(&root.join("denial-sources.json"))?;
    let mut destinations = crate::destination::Destinations::load(root)?;
    let mut state = store.load()?;
    let mut rows = state.close_at_gap();
    if let Err(error) = archive_recovery {
        rows.push(notice(Utc::now(), "archiveRecovery", &format!("Архивы требуют обслуживания: {error:#}")));
    }
    if state.started || !rows.is_empty() {
        rows.push(notice(Utc::now(), "restart", "Между запусками службы наблюдение за подключениями, ETW и изменениями каталогов было прервано. Чтение Security продолжается с сохранённой позиции."));
    }
    rows.push(notice(
        Utc::now(),
        "serviceStarted",
        "Служба USB-Audit запущена.",
    ));
    store.commit(&state, &rows)?;
    ready()?;
    let local_roots = destinations.aliases();
    let mut dirty = true;
    let mut hints = Vec::new();
    let mut bridge: Option<crate::bridge::Bridge> = None;
    let mut watches = crate::watch::Watches::default();
    loop {
        if stop.try_recv().is_ok() {
            break;
        }
        let frame = (|| {
            if bridge.is_none() {
                bridge = Some(crate::bridge::Bridge::start(root)?);
            }
            bridge.as_mut().unwrap().frame(&hints)
        })();
        let now = Utc::now();
        let mut next = state.clone();
        let mut rows = match frame {
            Ok(mut frame) => {
                next.inventory_unavailable = false;
                let mut rows = next.observe(std::mem::take(&mut frame.devices), now);
                rows.extend(frame.transfers(&next));
                if !frame.warning.is_empty() {
                    rows.push(notice(now, "traceGap", &frame.warning));
                }
                rows
            }
            Err(error) if !next.inventory_unavailable => {
                bridge = None;
                next.inventory_unavailable = true;
                let mut rows = next.close_at_gap();
                rows.push(notice(now, "inventoryGap", &error.to_string()));
                rows
            }
            Err(_) => {
                bridge = None;
                Vec::new()
            }
        };
        rows.extend(watches.update(&next));
        match scan(&mut next, now, &archive_roots, &local_roots) {
            Ok(events) => {
                if next.log_unavailable {
                    rows.push(notice(
                        now,
                        "logRecovered",
                        "Чтение журнала «Безопасность» восстановлено.",
                    ));
                }
                next.log_unavailable = false;
                rows.extend(events);
            }
            Err(error) if !next.log_unavailable => {
                next.log_unavailable = true;
                rows.push(notice(
                    now,
                    "logGap",
                    &format!("Журнал «Безопасность» недоступен: {error:#}"),
                ));
            }
            Err(_) => {}
        }
        hints=rows.iter().filter(|r|(r["type"]=="file" || r["type"]=="_localHint") && r["windowsEvent"]["eventId"]==4663 && r["processId"].is_string())
            .map(|r|serde_json::json!({"path":r["path"],"accessMask":r["accessMask"],"time":r["time"],"recordId":r["recordId"],"processId":r["processId"]})).collect();
        rows.retain(|r| r["type"] != "_localHint");
        let transfers = destinations.update(&next, &rows, now);
        rows.extend(transfers);
        rows.extend(crate::denial::poll(&mut next, &rules));
        store.commit(&next, &rows)?;
        state = next;
        dirty |= !rows.is_empty();
        if dirty {
            match report(root, &store, &root.join("Reports/USB-Audit.html"), None) {
                Ok(()) => dirty = false,
                Err(error) => {
                    fs::write(root.join("Runtime/report-error.txt"), format!("{error:#}"))?;
                }
            }
        }
        if stop.recv_timeout(Duration::from_secs(4)).is_ok() {
            break;
        }
    }
    Ok(())
}

fn local_hint(
    event: &crate::model::Event,
    folders: &[(String, String)],
) -> Option<serde_json::Value> {
    let f = |key| event.fields.get(key).map(String::as_str).unwrap_or("");
    if event.id != 4663
        || event.failure
        || f("ObjectType") != "File"
        || !matches!(event.task, 12800 | 12812)
    {
        return None;
    }
    let path = f("ObjectName");
    let lower = path.to_ascii_lowercase();
    let (prefix, mount) = folders
        .iter()
        .filter(|(base, _)| {
            lower
                .strip_prefix(&base.to_ascii_lowercase())
                .is_some_and(|rest| rest.starts_with('\\'))
        })
        .max_by_key(|(base, _)| base.len())?;
    let mask = u32::from_str_radix(f("AccessMask").trim_start_matches("0x"), 16).ok()?;
    if mask & 7 == 0 {
        return None;
    }
    Some(
        serde_json::json!({"type":"_localHint","path":format!("{}{}",mount,&path[prefix.len()..]),"time":event.anchor.time,
        "recordId":event.anchor.number,"processId":f("ProcessId"),"accessMask":f("AccessMask"),"windowsEvent":{"eventId":event.id}}),
    )
}

fn scan(
    state: &mut crate::model::State,
    now: chrono::DateTime<Utc>,
    archive_roots: &[String],
    local_roots: &[(String, String)],
) -> Result<Vec<serde_json::Value>> {
    scan_with(
        state,
        now,
        archive_roots,
        local_roots,
        eventlog::anchor,
        eventlog::page,
    )
}
fn scan_with(
    state: &mut crate::model::State,
    now: chrono::DateTime<Utc>,
    archive_roots: &[String],
    local_roots: &[(String, String)],
    anchor: impl Fn(Option<u64>, bool) -> Result<Option<crate::model::Anchor>>,
    page: impl Fn(u64, u64, usize) -> Result<Vec<crate::model::Event>>,
) -> Result<Vec<serde_json::Value>> {
    // Исключаем продвижение курсора при сбое чтения или разбора всего пакета.
    let mut next = state.clone();
    let mut rows = Vec::new();
    let tail = anchor(None, true)?;
    let mut after = 0;
    if let Some(cursor) = &next.cursor {
        if tail
            .as_ref()
            .is_some_and(|head| head.number >= cursor.number)
            && anchor(Some(cursor.number), false)?.as_ref() == Some(cursor)
        {
            after = cursor.number;
        } else {
            for event in std::mem::take(&mut next.deferred) {
                if let Some(row) = crate::archive::map(&next, &event, archive_roots)
                    .or_else(|| next.map(&event))
                    .or_else(|| local_hint(&event, local_roots))
                {
                    rows.push(row);
                }
            }
            rows.push(notice(
                now,
                "logGap",
                "Позиция Security утрачена после очистки или перезаписи журнала.",
            ));
            next.cursor = None;
            next.epoch = uuid::Uuid::new_v4().to_string();
        }
    } else if let Some(head) = tail.as_ref() {
        // На первой установке старые обращения не относятся к наблюдавшимся сеансам.
        if !next.started {
            next.cursor = Some(head.clone());
            next.started = true;
            *state = next;
            return Ok(rows);
        }
    }
    next.started = true;
    let mut waiting = Vec::new();
    for event in std::mem::take(&mut next.deferred) {
        if event.anchor.time > now {
            waiting.push(event);
        } else if let Some(row) = crate::archive::map(&next, &event, archive_roots)
            .or_else(|| next.map(&event))
            .or_else(|| local_hint(&event, local_roots))
        {
            rows.push(row);
        }
    }
    next.deferred = waiting;
    if let Some(head) = tail {
        let page = page(after, head.number, 256)?;
        let drained = page.len() < 256;
        let mut full = false;
        for event in page {
            if event.anchor.time > now && next.deferred.len() >= 1024 {
                full = true;
                break;
            }
            next.cursor = Some(event.anchor.clone());
            if event.anchor.time > now {
                next.deferred.push(event);
            } else if let Some(row) = crate::archive::map(&next, &event, archive_roots)
                .or_else(|| next.map(&event))
                .or_else(|| local_hint(&event, local_roots))
            {
                rows.push(row);
            }
        }
        if drained && !full {
            next.prune_closed_sessions(head.time, now);
            next.cursor = Some(head);
        }
    }
    *state = next;
    Ok(rows)
}

define_windows_service!(ffi_main, service_main);
pub fn dispatch() -> Result<()> {
    Ok(service_dispatcher::start(NAME, ffi_main)?)
}

fn service_main(_: Vec<OsString>) {
    let (send, recv) = mpsc::channel();
    if let Ok(handle) = service_control_handler::register(NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = send.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) {
        let status = |current_state, code| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted: if current_state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        };
        let mut starting = status(ServiceState::StartPending, 0);
        starting.wait_hint = Duration::from_secs(30);
        starting.checkpoint = 1;
        let _ = handle.set_service_status(starting);
        let result = std::env::args_os()
            .nth(2)
            .context("Не указан каталог службы")
            .map(PathBuf::from)
            .and_then(|root| {
                let result = collect(&root, recv, || {
                    handle.set_service_status(status(ServiceState::Running, 0))?;
                    Ok(())
                });
                if let Err(error) = &result {
                    let _ = fs::write(root.join("Runtime/service-error.txt"), format!("{error:#}"));
                }
                result
            });
        let _ = handle.set_service_status(status(
            ServiceState::Stopped,
            if result.is_ok() { 0 } else { 1064 },
        ));
    }
}
#[cfg(test)]
mod cursor_tests {
    use super::*;
    use crate::model::{Anchor, Event, State};
    #[test]
    fn gap_failure_and_replay() {
        let now = Utc::now();
        let a = |number| Anchor { number, time: now };
        let mut s = State {
            started: true,
            cursor: Some(a(5)),
            ..State::default()
        };
        let query = |id: Option<u64>, _: bool| Ok(Some(a(id.unwrap_or(7))));
        let event = Event {
            anchor: a(7),
            id: 6423,
            task: 0,
            channel: "Security".into(),
            provider: "Microsoft-Windows-Security-Auditing".into(),
            fields: [("DeviceId".into(), "USBSTOR\\DISK_TEST".into())].into(),
            failure: true,
        };
        let page = |after, _, _| {
            Ok(if after < 7 {
                vec![event.clone()]
            } else {
                vec![]
            })
        };
        assert!(scan_with(&mut s, now, &[], &[], query, |_, _, _| bail!(
            "test failure"
        ))
        .is_err());
        assert_eq!(s.cursor, Some(a(5)));
        assert_eq!(
            scan_with(&mut s, now, &[], &[], query, page).unwrap().len(),
            1
        );
        let mut reopened = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert!(scan_with(&mut reopened, now, &[], &[], query, page)
            .unwrap()
            .is_empty());
        let gap = scan_with(
            &mut reopened,
            now,
            &[],
            &[],
            |n, _| Ok(if n.is_none() { Some(a(1)) } else { None }),
            |_, _, _| Ok(vec![]),
        )
        .unwrap();
        assert_eq!(gap[0]["kind"], "logGap");
        assert_ne!(s.epoch, reopened.epoch);
        assert_eq!(reopened.cursor, Some(a(1)));
    }
}
