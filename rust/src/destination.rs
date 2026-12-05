use crate::{
    model::{notice, State},
    watch::Directory,
};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
#[derive(Deserialize)]
struct Config {
    format: String,
    folders: Vec<Folder>,
}
#[derive(Deserialize)]
struct Folder {
    path: PathBuf,
}
struct Edge {
    at: DateTime<Utc>,
    path: String,
}
struct Read {
    at: DateTime<Utc>,
    row: Value,
    path: String,
}
#[derive(Default)]
pub struct Destinations {
    folders: Vec<PathBuf>,
    watches: BTreeMap<PathBuf, Directory>,
    down: BTreeSet<PathBuf>,
    created: Vec<Edge>,
    known: Vec<Edge>,
    reads: Vec<Read>,
    quiet: Option<DateTime<Utc>>,
}
fn key(path: &str) -> String {
    path.trim_end_matches('\\').to_lowercase()
}
fn leaf(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}
impl Destinations {
    pub fn aliases(&self) -> Vec<(String, String)> {
        self.folders
            .iter()
            .flat_map(|p| {
                crate::archive::aliases(p)
                    .into_iter()
                    .map(|base| (base, p.to_string_lossy().into_owned()))
            })
            .collect()
    }
    pub fn load(root: &Path) -> Result<Self> {
        let mut out = Self::default();
        let config = root.join("destinations.json");
        if !config.try_exists()? {
            return Ok(out);
        }
        let data = std::fs::read_to_string(config)?;
        let c: Config = serde_json::from_str(data.trim_start_matches('\u{feff}'))?;
        if c.format != "usb-destinations-v1" || c.folders.len() > 64 {
            bail!("Некорректная конфигурация локальных папок")
        }
        for f in c.folders {
            if !f.path.is_absolute()
                || !matches!(f.path.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
                || f.path.components().count() < 3
            {
                bail!("Укажите локальную папку ниже корня диска")
            }
            let name = std::fs::canonicalize(&f.path).context("Папка наблюдения недоступна")?;
            let text = name.to_string_lossy();
            let dos = text.strip_prefix("\\\\?\\").unwrap_or(&text);
            let drive = dos.get(..3).context("Требуется локальная папка")?;
            let wide: Vec<u16> = drive.encode_utf16().chain([0]).collect();
            if unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(wide.as_ptr()) } != 3
            {
                bail!("Папка назначения должна быть на фиксированном диске")
            }
            out.folders.push(PathBuf::from(dos));
        }
        out.folders.sort();
        out.folders.dedup();
        Ok(out)
    }
    pub fn update(&mut self, s: &State, rows: &[Value], now: DateTime<Utc>) -> Vec<Value> {
        let mut output = Vec::new();
        if self.folders.is_empty() {
            return output;
        }
        for folder in &self.folders {
            // Some USB-attached disks also advertise DRIVE_FIXED. Reject active USB mounts by session identity.
            if s.owner(&folder.to_string_lossy(), now).is_some() {
                self.watches.remove(folder);
                continue;
            }
            let result = (|| {
                if !self.watches.contains_key(folder) {
                    self.watches
                        .insert(folder.clone(), Directory::open(&folder.to_string_lossy())?);
                }
                self.watches.get_mut(folder).unwrap().poll()
            })();
            match result {
                Ok(items) => {
                    self.down.remove(folder);
                    for (action, relative) in items {
                        if action == 1 || action == 5 {
                            self.created.push(Edge {
                                at: now,
                                path: folder.join(relative).to_string_lossy().into_owned(),
                            });
                        }
                    }
                }
                Err(e) => {
                    self.watches.remove(folder);
                    self.created.clear();
                    self.reads.clear();
                    self.quiet = Some(now + Duration::seconds(12));
                    if self.down.insert(folder.clone()) {
                        output.push(notice(
                            now,
                            "destinationGap",
                            &format!("{}: {e}", folder.display()),
                        ))
                    }
                }
            }
        }
        for row in rows {
            if row["type"] == "transfer" {
                if let Some(path) = row["destination"].as_str() {
                    self.known.push(Edge {
                        at: now,
                        path: path.into(),
                    })
                }
            }
            if row["type"] != "file" || row["windowsEvent"]["eventId"] != 4663 {
                continue;
            }
            let mask = row["accessMask"]
                .as_str()
                .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            if mask & 1 == 0 {
                continue;
            }
            let Some(at) = row["time"]
                .as_str()
                .and_then(|t| t.parse::<DateTime<Utc>>().ok())
            else {
                continue;
            };
            let Some(path) = row["path"].as_str() else {
                continue;
            };
            self.reads.push(Read {
                at,
                row: row.clone(),
                path: path.into(),
            });
        }
        if self.created.len() + self.known.len() + self.reads.len() > 4096 {
            self.created.clear();
            self.known.clear();
            self.reads.clear();
            self.quiet = Some(now + Duration::seconds(12));
            output.push(notice(
                now,
                "destinationGap",
                "Превышен лимит наблюдений для сопоставления путей.",
            ));
            return output;
        }
        let mut pending = Vec::new();
        for edge in self.created.drain(..) {
            if edge.at > now - Duration::seconds(12) {
                pending.push(edge);
                continue;
            }
            if self.quiet.is_some_and(|q| edge.at <= q)
                || self.known.iter().any(|k| {
                    key(&k.path) == key(&edge.path) && (k.at - edge.at).num_seconds().abs() <= 25
                })
            {
                continue;
            }
            let mut candidates = BTreeMap::new();
            for r in &self.reads {
                if r.at <= edge.at
                    && edge.at - r.at <= Duration::seconds(12)
                    && key(leaf(&r.path)) == key(leaf(&edge.path))
                {
                    candidates.insert((r.row["session"].as_str(), key(&r.path)), r);
                }
            }
            if candidates.len() != 1 {
                continue;
            }
            let r = candidates.values().next().unwrap();
            output.push(json!({"type":"transfer","uid":uuid::Uuid::new_v4().to_string(),"time":edge.at,"direction":"fromUsb",
                "session":r.row["session"],"deviceId":r.row["deviceId"],"serial":r.row["serial"],"model":r.row["model"],
                "path":r.path,"sourcePath":r.path,"localPath":edge.path,"destination":edge.path,"evidence":"observedCreation",
                "source":"securityReadDestinationCreated","sourceRecordId":r.row["recordId"],"logEpoch":r.row["logEpoch"],
                "windowsEvent":r.row["windowsEvent"]}));
        }
        self.created = pending;
        self.reads.retain(|r| r.at >= now - Duration::seconds(40));
        self.known.retain(|r| r.at >= now - Duration::seconds(40));
        output
    }
}
