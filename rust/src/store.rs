use anyhow::{bail, Context, Result};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    ops::Range,
    path::Path,
};

use crate::model::State;

const STATE: TableDefinition<u8, &str> = TableDefinition::new("state");
const JOURNAL: TableDefinition<u64, &str> = TableDefinition::new("journal");
const GROUPS: TableDefinition<u64, &str> = TableDefinition::new("archive_groups");
const IMPORTS: TableDefinition<&str, u64> = TableDefinition::new("imports");
const PENDING_DELETIONS: TableDefinition<&str, u8> = TableDefinition::new("pending_archive_deletions");

pub struct Store(Database);

#[derive(Clone, Copy)]
pub enum ReportScope<'a> {
    All,
    Active,
    Archive(&'a str),
}

pub struct ReportSection {
    pub name: String,
    ranges: Vec<Range<u64>>,
}

pub struct ReportSnapshot {
    read: redb::ReadTransaction,
    pub sections: Vec<ReportSection>,
}

impl ReportSnapshot {
    pub fn write_rows(&self, section: &ReportSection, out: &mut impl Write) -> Result<()> {
        let journal = self.read.open_table(JOURNAL)?;
        for keys in &section.ranges {
            for row in journal.range(keys.clone())? {
                let (_, value) = row?;
                writeln!(out, "{}", value.value())?;
            }
        }
        Ok(())
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let store = Self(Database::create(path)?);
        let tx = store.0.begin_write()?;
        tx.open_table(STATE)?;
        tx.open_table(JOURNAL)?;
        tx.open_table(GROUPS)?;
        tx.open_table(IMPORTS)?;
        tx.open_table(PENDING_DELETIONS)?;
        tx.commit()?;
        Ok(store)
    }

    pub fn load(&self) -> Result<State> {
        let tx = self.0.begin_read()?;
        let table = tx.open_table(STATE)?;
        match table.get(0)? {
            Some(row) => Ok(serde_json::from_str(row.value())?),
            None => Ok(State::default()),
        }
    }

    pub fn commit(&self, state: &State, rows: &[Value]) -> Result<()> {
        let tx = self.0.begin_write()?;
        {
            let mut journal = tx.open_table(JOURNAL)?;
            let mut next = journal.last()?.map_or(0, |(key, _)| key.value() + 1);
            for row in rows {
                journal.insert(next, serde_json::to_string(row)?.as_str())?;
                next += 1;
            }
            tx.open_table(STATE)?
                .insert(0, serde_json::to_string(state)?.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    // Хеш всего исходного файла делает повторный импорт той же копии идемпотентным.
    pub fn import(&self, path: &Path) -> Result<(usize, usize, u64)> {
        let mut reader = BufReader::new(File::open(path)?);
        let mut digest = Sha256::new();
        let tx = self.0.begin_write()?;
        let mut count = 0usize;
        let mut number = 0;
        let mut line = Vec::new();
        let (duplicate, total_before) = {
            let mut journal = tx.open_table(JOURNAL)?;
            let first = journal.last()?.map_or(0, |(key, _)| key.value() + 1);
            let before = journal.len()?;
            let mut groups = tx.open_table(GROUPS)?;
            let archive = path
                .parent()
                .and_then(Path::file_name)
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("Archive"));
            let group = if archive {
                Some(
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .context("Archive filename")?,
                )
            } else {
                None
            };
            while reader.read_until(b'\n', &mut line)? != 0 {
                digest.update(&line);
                number += 1;
                let text = std::str::from_utf8(&line)?
                    .trim_start_matches('\u{feff}')
                    .trim();
                if !text.is_empty() {
                    let row: Value = serde_json::from_str(text)
                        .with_context(|| format!("{}: строка {number}", path.display()))?;
                    if row.get("type").and_then(Value::as_str).is_none() {
                        bail!(
                            "{}: строка {number} не является записью USB-Audit",
                            path.display()
                        );
                    }
                    journal.insert(first + count as u64, text)?;
                    if let Some(group) = group {
                        groups.insert(first + count as u64, group)?;
                    }
                    count += 1;
                }
                line.clear();
            }
            let fingerprint = format!("{:x}", digest.finalize());
            let mut imports = tx.open_table(IMPORTS)?;
            let duplicate = imports.get(fingerprint.as_str())?.is_some();
            if !duplicate {
                imports.insert(fingerprint.as_str(), count as u64)?;
            }
            (duplicate, before)
        };
        if duplicate {
            tx.abort()?;
            Ok((count, 0, total_before))
        } else {
            tx.commit()?;
            Ok((count, count, total_before + count as u64))
        }
    }

    pub fn archive(&self, dir: &Path) -> Result<(String, u64)> {
        std::fs::create_dir_all(dir)?;
        let name = format!(
            "usb-{}-{}.jsonl",
            chrono::Utc::now().format("%Y%m%dT%H%M%SZ"),
            uuid::Uuid::new_v4().simple()
        );
        let final_path = dir.join(&name);
        let tmp = dir.join(format!("{name}.pending"));
        let tx = self.0.begin_write()?;
        let file=File::create_new(&tmp)?;
        let result = (|| -> Result<u64> {
            let journal = tx.open_table(JOURNAL)?;
            let mut groups = tx.open_table(GROUPS)?;
            let mut writer = BufWriter::new(file);
            let mut count = 0;
            for row in journal.iter()? {
                let (key, value) = row?;
                if groups.get(key.value())?.is_some() {
                    continue;
                }
                writeln!(writer, "{}", value.value())?;
                groups.insert(key.value(), name.as_str())?;
                count += 1;
            }
            if count == 0 {
                bail!("Активный журнал пуст")
            }
            writer.flush()?;
            writer.get_ref().sync_all()?;
            Ok(count)
        })();
        let count = match result {
            Ok(n) => n,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        };
        // The database is authoritative. A pending file can be published after a crash only if the group committed.
        tx.commit()?;
        std::fs::rename(&tmp, &final_path)?;
        Ok((name, count))
    }
    fn check_archive_name(name: &str) -> Result<()> {
        let stem = name.split('.').next().unwrap_or_default().to_ascii_uppercase();
        let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem[3..].chars().all(|c| c.is_ascii_digit() || matches!(c, '¹' | '²' | '³'));
        if device || !name.ends_with(".jsonl") || name.len() <= ".jsonl".len()
            || name.encode_utf16().count() > 255
            || name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '"' | '<' | '>' | '|' | '?' | '*'))
        {
            bail!("Недопустимое имя архива JSONL");
        }
        Ok(())
    }

    pub fn delete_archive(&self, dir: &Path, name: &str, actor: &str) -> Result<u64> {
        Self::check_archive_name(name)?;
        self.recover_archives(dir)?;
        let tx = self.0.begin_write()?;
        let removed;
        {
            let mut groups = tx.open_table(GROUPS)?;
            for entry in groups.iter()? {
                let (_, candidate) = entry?;
                if candidate.value() != name && candidate.value().eq_ignore_ascii_case(name) {
                    bail!("В базе есть другое имя архива, отличающееся только регистром");
                }
            }
            let mut journal = tx.open_table(JOURNAL)?;
            let next = journal.last()?.map_or(0, |(key, _)| key.value() + 1);
            let mut count = 0;
            for entry in groups.extract_if(|_, group| group == name)? {
                let (key, _) = entry?;
                journal.remove(key.value())?;
                count += 1;
            }
            if count == 0 {
                bail!("Архив отсутствует в базе");
            }
            let audit = serde_json::json!({
                "type":"archiveAudit","time":chrono::Utc::now(),"uid":uuid::Uuid::new_v4().to_string(),
                "archive":name,"account":actor,"action":"Удаление архива через USB-Audit",
                "result":format!("Удалено записей из базы: {count}"),"removedRows":count
            });
            journal.insert(next, serde_json::to_string(&audit)?.as_str())?;
            tx.open_table(PENDING_DELETIONS)?.insert(name, 1)?;
            removed = count;
        }
        // The committed marker makes file disposal recoverable across a process or power failure.
        tx.commit()?;
        self.finish_deletions(dir)
            .context("Архив исключён из базы. Удаление файла ожидает повторного запуска обслуживания")?;
        Ok(removed)
    }

    fn finish_deletions(&self, dir: &Path) -> Result<()> {
        let read = self.0.begin_read()?;
        let pending = read.open_table(PENDING_DELETIONS)?;
        for entry in pending.iter()? {
            let (name, _) = entry?;
            Self::check_archive_name(name.value())?;
            let path = dir.join(name.value());
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).with_context(|| path.display().to_string()),
            }
            let write = self.0.begin_write()?;
            write.open_table(PENDING_DELETIONS)?.remove(name.value())?;
            write.commit()?;
        }
        Ok(())
    }

    pub fn recover_archives(&self, dir: &Path) -> Result<()> {
        self.finish_deletions(dir)?;
        if !dir.exists() {
            return Ok(());
        }
        let read = self.0.begin_read()?;
        let groups = read.open_table(GROUPS)?;
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let file = entry.file_name();
            let Some(name) = file.to_str().and_then(|f| f.strip_suffix(".jsonl.pending")) else {
                continue;
            };
            if !name.starts_with("usb-") || name.len() != 53 || !name.is_ascii() {
                continue;
            }
            if chrono::NaiveDateTime::parse_from_str(&name[4..20],"%Y%m%dT%H%M%SZ").is_err() || &name[20..21]!="-" || !name[21..].bytes().all(|c|c.is_ascii_hexdigit()){continue}
            let group = format!("{name}.jsonl");
            let mut found = false;
            for row in groups.iter()? {
                if row?.1.value() == group {
                    found = true;
                    break;
                }
            }
            if found {
                std::fs::rename(entry.path(), dir.join(group))?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    pub fn report_snapshot(&self, scope: ReportScope<'_>) -> Result<ReportSnapshot> {
        let read = self.0.begin_read()?;
        let sections = {
            let journal = read.open_table(JOURNAL)?;
            let groups = read.open_table(GROUPS)?;
            let include_active = !matches!(scope, ReportScope::Archive(_));
            let mut active = ReportSection {
                name: "Active/events.jsonl".into(),
                ranges: Vec::new(),
            };
            let mut archives = BTreeMap::<String, ReportSection>::new();
            let mut runs: Vec<(String, Range<u64>)> = Vec::new();
            let mut next = 0;
            for entry in groups.iter()? {
                let (key, group) = entry?;
                let key = key.value();
                if include_active && next < key {
                    active.ranges.push(next..key);
                }
                next = key.checked_add(1).context("Номер записи журнала")?;
                let name = group.value();
                if matches!(scope, ReportScope::Active) {
                    continue;
                }
                if let Some((previous, range)) = runs.last_mut() {
                    if previous == name && range.end == key {
                        range.end = next;
                        continue;
                    }
                }
                runs.push((name.to_owned(), key..next));
            }
            if include_active {
                if let Some((key, _)) = journal.last()? {
                    let end = key.value().checked_add(1).context("Номер записи журнала")?;
                    if next < end {
                        active.ranges.push(next..end);
                    }
                }
            }
            let requested = match scope {
                ReportScope::Archive(name) => Some(name.to_lowercase()),
                _ => None,
            };
            for (name, range) in runs {
                if !Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
                {
                    continue;
                }
                let normalized = name.to_lowercase();
                if requested.as_ref().is_some_and(|name| name != &normalized) {
                    continue;
                }
                let section = archives.entry(normalized).or_insert_with(|| ReportSection {
                    name: format!("Archive/{name}"),
                    ranges: Vec::new(),
                });
                section.ranges.push(range);
            }
            if matches!(scope, ReportScope::Archive(_)) && archives.is_empty() {
                bail!("Архив отсутствует в журнале");
            }
            include_active
                .then_some(active)
                .into_iter()
                .chain(archives.into_values())
                .collect()
        };
        Ok(ReportSnapshot { read, sections })
    }

    pub fn export(&self, path: &Path) -> Result<u64> {
        let table = self.0.begin_read()?.open_table(JOURNAL)?;
        let mut writer = BufWriter::new(File::options().write(true).create_new(true).open(path)?);
        for entry in table.iter()? {
            let (_, row) = entry?;
            writeln!(writer, "{}", row.value())?;
        }
        writer.flush()?;
        Ok(table.len()?)
    }
}
