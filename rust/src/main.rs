#[cfg(windows)]
mod eventlog;
mod model;
#[cfg(windows)]
mod report;
mod store;
#[cfg(windows)]
mod windows;

use anyhow::{bail, Context, Result};
use std::{env, fs, path::PathBuf};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let command = args.next().unwrap_or_default();
    #[cfg(windows)]
    if command.is_empty() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::{
            Shell::ShellExecuteW,
            WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, SW_SHOWNORMAL},
        };
        let path = env::current_exe()?
            .parent()
            .context("Папка программы")?
            .join("Data/Reports/USB-Audit.html");
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain([0]).collect::<Vec<_>>();
        let title = wide("USB-Audit".as_ref());
        if !path.is_file() {
            let msg=wide("Журнал ещё не сформирован. Откройте установленную версию после запуска службы UsbAuditRust.".as_ref());
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    msg.as_ptr(),
                    title.as_ptr(),
                    MB_ICONINFORMATION,
                );
            }
            return Ok(());
        }
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                wide("open".as_ref()).as_ptr(),
                wide(path.as_os_str()).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if result as isize <= 32 {
            bail!("Не удалось открыть HTML")
        }
        return Ok(());
    }
    if command == "--service" {
        #[cfg(windows)]
        return windows::dispatch();
        #[cfg(not(windows))]
        bail!("Требуется Windows");
    }
    let root = match args.next() {
        Some(root) => PathBuf::from(root),
        None => bail!("usb-audit import КАТАЛОГ КОПИЯ.jsonl | export КАТАЛОГ ПУТЬ.jsonl | report КАТАЛОГ ПУТЬ.html"),
    };
    #[cfg(windows)]
    if command == "observe" {
        let seconds: u64 = args
            .next()
            .and_then(|v| v.to_str().and_then(|s| s.parse().ok()))
            .unwrap_or(0);
        if !(1..=3600).contains(&seconds) || args.next().is_some() {
            bail!("observe DIRECTORY SECONDS (1..3600)");
        }
        let root = std::path::absolute(root)?;
        fs::create_dir_all(root.join("Runtime"))?;
        fs::create_dir_all(root.join("Reports"))?;
        return windows::observe_for(&root, seconds);
    }
    if command == "archive" {
        if args.next().is_some() {
            bail!("archive DIRECTORY")
        }
        if !root.join("journal.redb").is_file(){bail!("База журнала не найдена")}
        let store = store::Store::open(&root.join("journal.redb"))?;
        let archives = root.join("Archive");
        store.recover_archives(&archives)?;
        let (name, count) = store.archive(&archives)?;
        println!("{name} rows={count}");
        return Ok(());
    }
    if command == "delete-archive" {
        let name = args.next().and_then(|value| value.into_string().ok()).context("Укажите имя архива")?;
        let actor = args.next().and_then(|value| value.into_string().ok()).context("Укажите учётную запись операции")?;
        if args.next().is_some() || actor.trim().is_empty() || !root.join("journal.redb").is_file() {
            bail!("Требуются каталог базы, имя архива и учётная запись");
        }
        let store = store::Store::open(&root.join("journal.redb"))?;
        let removed = store.delete_archive(&root.join("Archive"), &name, &actor)?;
        println!("deleted rows={removed}");
        return Ok(());
    }
    let path = match args.next() {
        Some(path) => PathBuf::from(path),
        None => bail!("Не указан путь файла"),
    };
    let archive = if command == "report-archive" {
        Some(
            args.next()
                .and_then(|s| s.into_string().ok())
                .context("Укажите имя архива JSONL")?,
        )
    } else {
        None
    };
    if args.next().is_some()
        || !matches!(
            command.to_str(),
            Some("import" | "export" | "report" | "report-active" | "report-archive")
        )
    {
        bail!("Неверная команда");
    }
    if command!="import" && !root.join("journal.redb").is_file(){bail!("База журнала не найдена")}
    if command=="import" && !path.is_file(){bail!("Исходный файл отсутствует")}
    if archive.as_deref().is_some_and(|name|name.trim().is_empty()){bail!("Пустое имя архива")}
    fs::create_dir_all(root.join("Runtime"))?;
    let store = store::Store::open(&root.join("journal.redb"))?;
    match command.to_str() {
        Some("import") => {
            let (source, inserted, total) = store.import(&path)?;
            println!("source={source} inserted={inserted} total={total}");
        }
        Some("export") => println!("exported={}", store.export(&path)?),
        Some("report" | "report-active" | "report-archive") => {
            #[cfg(windows)]
            report::write(
                &store,
                &path,
                match archive.as_deref() {
                    Some(name) => store::ReportScope::Archive(name),
                    None if command == "report-active" => store::ReportScope::Active,
                    None => store::ReportScope::All,
                },
            )?;
            #[cfg(not(windows))]
            bail!("Формирование HTML требует Windows");
        }
        _ => unreachable!(),
    }
    Ok(())
}

#[cfg(test)]
mod qa;

#[cfg(windows)]
mod watch;

#[cfg(windows)]
mod bridge;

#[cfg(windows)]
mod archive;

#[cfg(windows)]
mod denial;

#[cfg(windows)]
mod destination;
