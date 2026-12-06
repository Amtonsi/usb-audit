use crate::store::{ReportScope, Store};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, write::EncoderWriter, Engine};
use chrono::{SecondsFormat, Utc};
use serde_json::json;
use std::{
    fs::{self, File},
    io::{self, BufWriter, Write},
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr,
};
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, ReplaceFileW};

const VIEWER: &str = include_str!("../../src/viewer.html");
const MARKER: &str = "<!-- USB-AUDIT-DATA -->";

pub fn write(store: &Store, output: &Path, scope: ReportScope<'_>) -> Result<()> {
    if !output
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm"))
    {
        bail!("Выберите файл отчёта с расширением HTML или HTM");
    }
    let output = std::path::absolute(output)?;
    let parent = output.parent().context("Папка отчёта")?;
    fs::create_dir_all(parent)?;
    let parent = fs::canonicalize(parent)?;
    let output = parent.join(output.file_name().context("Имя отчёта")?);
    let temporary = parent.join(format!(".usb-report-{}.tmp", uuid::Uuid::new_v4().simple()));
    let file = File::create_new(&temporary)?;
    let result = render(store, BufWriter::with_capacity(64 * 1024, file), scope)
        .and_then(|()| publish(&temporary, &output));
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result.with_context(|| format!("Формирование HTML: {}", output.display()))
}

fn render(store: &Store, mut out: impl Write, scope: ReportScope<'_>) -> Result<()> {
    let (head, tail) = VIEWER.split_once(MARKER).context("Шаблон отчёта неполон")?;
    let snapshot = store.report_snapshot(scope)?;
    out.write_all(head.as_bytes())?;
    for section in &snapshot.sections {
        write!(
            out,
            r#"<script type="application/octet-stream" class="log-source" data-name="{}">"#,
            STANDARD.encode(section.name.as_bytes())
        )?;
        let mut data = EncoderWriter::new(&mut out, &STANDARD);
        snapshot.write_rows(section, &mut data)?;
        data.finish()?;
        drop(data);
        writeln!(out, "</script>")?;
    }
    let (name, archive) = match scope {
        ReportScope::All => ("all", ""),
        ReportScope::Active => ("active", ""),
        ReportScope::Archive(name) => ("archive", name),
    };
    let meta = json!({
        "time": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        "host": std::env::var("COMPUTERNAME").ok(),
        "demo": false,
        "scope": name,
        "archive": archive,
        "problems": [],
    });
    writeln!(
        out,
        r#"<script type="application/octet-stream" id="report-meta">{}</script>"#,
        STANDARD.encode(serde_json::to_vec(&meta)?)
    )?;
    out.write_all(tail.as_bytes())?;
    out.flush()?;
    Ok(())
}

fn publish(temporary: &Path, output: &Path) -> Result<()> {
    let wide = |path: &Path| path.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let destination = wide(output);
    let replacement = wide(temporary);
    // ReplaceFileW сохраняет права ранее опубликованного HTML на NTFS.
    let success = if output.try_exists()? {
        unsafe {
            ReplaceFileW(
                destination.as_ptr(),
                replacement.as_ptr(),
                ptr::null(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        }
    } else {
        unsafe { MoveFileExW(replacement.as_ptr(), destination.as_ptr(), 0) }
    };
    if success == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::State;
    use std::collections::BTreeMap;

    fn sources(html: &str) -> BTreeMap<String, String> {
        html.split(r#"class="log-source" data-name=""#)
            .skip(1)
            .map(|entry| {
                let (name, after_name) = entry.split_once(r#"">"#).unwrap();
                let (data, _) = after_name.split_once("</script>").unwrap();
                let decode = |text: &str| String::from_utf8(STANDARD.decode(text).unwrap()).unwrap();
                (decode(name), decode(data))
            })
            .collect()
    }

    #[test]
    fn publishes_scoped_snapshots_and_keeps_previous_report_on_error() {
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().simple().to_string());
        let first = root.join("first/Archive");
        let second = root.join("second/Archive");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        let path = root.join("отчёт.html");
        {
            let store = Store::open(&root.join("journal.redb")).unwrap();
            let archive_name = "история.jsonl";
            let archived_a = "{\"type\":\"status\",\"uid\":\"русский текст </script>\"}\n";
            let archived_b = "{\"type\":\"status\",\"uid\":\"second\"}\n";
            for (folder, data) in [(&first, archived_a), (&second, archived_b)] {
                let source = folder.join(archive_name);
                fs::write(&source, data).unwrap();
                assert_eq!(store.import(&source).unwrap().1, 1);
                store
                    .commit(&State::default(), &[json!({"type":"status","uid":"active"})])
                    .unwrap();
            }

            write(&store, &path, ReportScope::All).unwrap();
            let html = fs::read_to_string(&path).unwrap();
            let blocks = sources(&html);
            assert_eq!(blocks.len(), 2);
            let label = format!("Archive/{archive_name}");
            assert_eq!(blocks[&label], format!("{archived_a}{archived_b}"));
            assert_eq!(blocks["Active/events.jsonl"].lines().count(), 2);
            assert!(write(&store, &path, ReportScope::Archive("missing.jsonl")).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), html);

            write(&store, &path, ReportScope::Archive(archive_name)).unwrap();
            assert_eq!(
                sources(&fs::read_to_string(&path).unwrap()),
                BTreeMap::from([(label, format!("{archived_a}{archived_b}"))]),
            );
            write(&store, &path, ReportScope::Active).unwrap();
            let active = sources(&fs::read_to_string(&path).unwrap());
            assert_eq!(active.len(), 1);
            assert_eq!(active["Active/events.jsonl"].lines().count(), 2);
            assert!(fs::read_dir(&root).unwrap().all(|entry| {
                !entry.unwrap().file_name().to_string_lossy().starts_with(".usb-report-")
            }));
        }
        fs::remove_dir_all(root).unwrap();
    }
}
