use crate::model::{Device, State};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Stdio},
    sync::mpsc,
    time::Duration,
};

#[derive(Deserialize, Default)]
pub struct Frame {
    #[serde(default)]
    pub devices: Vec<Device>,
    #[serde(default)]
    trace: Vec<Trace>,
    #[serde(default, rename = "fileWrites")]
    file_writes: Vec<FileWrite>,
    #[serde(default)]
    fixed: BTreeMap<String, String>,
    #[serde(default)]
    pub warning: String,
    error: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileWrite {
    path: String,
    time: DateTime<Utc>,
    pid: i64,
    actor_sid: String,
    account: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Trace {
    kind: String,
    operation: String,
    from: String,
    to: String,
    time: DateTime<Utc>,
    read_time: Option<DateTime<Utc>>,
    pid: i64,
    #[serde(default)]
    security_write_id: i64,
    #[serde(default)]
    security_read_id: i64,
    #[serde(default)]
    kernel_write: bool,
    account: Option<String>,
    actor_sid: Option<String>,
    account_records: Option<Vec<i64>>,
    account_access: Option<String>,
    account_source: Option<String>,
    file_size: Option<i64>,
}
fn mounted(path: &str, aliases: impl Iterator<Item = (String, String)>) -> Option<String> {
    let input = path.to_ascii_lowercase();
    aliases
        .filter_map(|(base, mount)| {
            let key = base.trim_end_matches('\\').to_ascii_lowercase();
            let suffix = input.strip_prefix(&key)?;
            if !suffix.starts_with('\\') {
                return None;
            }
            Some((
                key.len(),
                format!("{}{}", mount.trim_end_matches('\\'), &path[key.len()..]),
            ))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, name)| name)
}
impl Frame {
    pub fn file_writes(&self, state: &State) -> Vec<Value> {
        self.file_writes.iter().filter_map(|event| {
            let owner = state.owner(&event.path, event.time)?;
            Some(json!({"type":"file","uid":uuid::Uuid::new_v4().to_string(),
                "session":owner.id,"deviceId":owner.device.device_id,"time":event.time,
                "path":event.path,"processId":event.pid,"account":event.account,"actorSid":event.actor_sid,
                "source":"kernelFileEtw","accountSource":"processToken","accessMask":"0x2",
                "action":"Запись данных (ETW)"}))
        }).collect()
    }
    pub fn transfers(&self, s: &State) -> Vec<Value> {
        self.trace.iter().filter_map(|e|{
            let src=s.owner(&e.from,e.read_time.unwrap_or(e.time));
            let dst=s.owner(&e.to,e.time);
            let (owner,direction,local,usb)=match(src,dst){
                (None,Some(d))=>(d,"toUsb",&e.from,&e.to),
                (Some(d),None)=>(d,"fromUsb",&e.to,&e.from),
                _=>return None,
            };
            if let Some(read)=e.read_time{
                if s.owner(usb,read).map(|x|&x.id)!=Some(&owner.id) || s.owner(usb,e.time).map(|x|&x.id)!=Some(&owner.id){return None}
            }
            let local=mounted(local,self.fixed.iter().map(|(a,m)|(a.clone(),m.clone())))?;
            let usb=mounted(usb,owner.device.volumes.iter().flat_map(|v|v.paths.iter().filter_map(|p|Some((p.clone(),v.letter.clone()?)))) )?;
            let (source,target)=if direction=="toUsb"{(&local,&usb)}else{(&usb,&local)};
            let shell=e.kind=="shell";
            if shell && !matches!(e.operation.as_str(),"copy"|"move"){return None}
            Some(json!({"type":if shell{"shellCommand"}else{"transfer"},"uid":uuid::Uuid::new_v4().to_string(),
                "session":owner.id,"deviceId":owner.device.device_id,"time":e.time,"direction":direction,"localPath":local,
                "sourcePath":source,"destination":target,"path":usb,"processId":e.pid,"operation":e.operation,
                "account":e.account,"actorSid":e.actor_sid,"accountRecordIds":e.account_records,"accountAccess":e.account_access,"accountSource":e.account_source,"sourceBytes":e.file_size,
                "source":if shell{"Shell-Core ETW 18905"}else if e.security_read_id>0 {"auditedReadPairedWrite"}else if e.security_write_id>0 && !e.kernel_write {"kernelReadSecurityWrite"}else{"kernelFileEtw"},
                "evidence":if shell{"shellOutcomeUnknown"}else if e.security_read_id>0 {"pairedAccess"}else{"pairedKernelAccess"},"sourceRecordId":(e.security_read_id>0).then_some(e.security_read_id),"logEpoch":s.epoch,"destinationRecordId":(e.security_write_id>0).then_some(e.security_write_id),"windowsEvent":if e.security_read_id>0 || e.security_write_id>0 {Some(json!({"channel":"Security","provider":"Microsoft-Windows-Security-Auditing","eventId":4663,"recordId":e.security_read_id.max(e.security_write_id),"epoch":s.epoch}))}else{None}}))
        }).collect()
    }
}
// Shell logs the paths of empty-file copies, but there is no data I/O to pair.
#[derive(Default)]
pub struct EmptyShellCopies {
    commands: Vec<EmptyCopy>,
    created: Vec<CreatedPath>,
}
struct EmptyCopy {
    row: Value,
    time: DateTime<Utc>,
    key: (String, String),
    checked: bool,
}
struct CreatedPath {
    time: DateTime<Utc>,
    key: (String, String),
    uid: Value,
}
impl EmptyShellCopies {
    pub fn observe(&mut self, rows: &[Value], now: DateTime<Utc>) -> Vec<Value> {
        let window = chrono::Duration::seconds(6);
        self.commands.retain(|row| now - row.time <= window * 3);
        self.created.retain(|row| now - row.time <= window * 3);
        for row in rows {
            let path = match row["type"].as_str() {
                Some("shellCommand") if row["direction"] == "toUsb" =>
                    row["destination"].as_str(),
                Some("file") if row["source"] == "volumeWatcher" && row["change"] == "created" =>
                    row["path"].as_str(),
                _ => continue,
            };
            let (Some(path), Some(session), Some(time)) = (
                path, row["session"].as_str(),
                row["time"].as_str().and_then(|time| time.parse::<DateTime<Utc>>().ok()),
            ) else { continue };
            let key = (session.to_owned(), path.to_lowercase());
            if row["type"] == "shellCommand" {
                self.commands.push(EmptyCopy {row: row.clone(), time, key, checked: false});
            } else {
                self.created.push(CreatedPath {time, key, uid: row["uid"].clone()});
            }
        }
        if self.commands.len() + self.created.len() > 1024 {
            self.commands.clear();
            self.created.clear();
            return Vec::new();
        }
        let mut transfers = Vec::new();
        for i in 0..self.commands.len() {
            let command = &self.commands[i];
            if command.checked || now - command.time < window * 2
                || command.row["operation"] != "copy" || command.row["sourceBytes"].as_i64() != Some(0)
            {
                continue;
            }
            let mut matches = self.created.iter().filter(|edge|
                edge.key == command.key && edge.time >= command.time && edge.time - command.time <= window);
            let Some(edge) = matches.next() else { self.commands[i].checked = true; continue };
            let ambiguous = matches.next().is_some() || self.commands.iter().enumerate().any(|(j, other)|
                j != i && other.key == edge.key && edge.time >= other.time && edge.time - other.time <= window);
            if !ambiguous {
                let mut transfer = command.row.clone();
                transfer["type"] = json!("transfer");
                transfer["uid"] = json!(uuid::Uuid::new_v4().to_string());
                transfer["commandUid"] = command.row["uid"].clone();
                transfer["source"] = json!("shellFileOperation");
                transfer["evidence"] = json!("shellDestinationObserved");
                transfer["shellEventId"] = json!(18905);
                transfer["destinationEventUid"] = edge.uid.clone();
                transfer["destinationChange"] = json!("Created");
                transfers.push(transfer);
            }
            self.commands[i].checked = true;
        }
        transfers
    }
}

pub struct Bridge {
    child: Child,
    receiver: mpsc::Receiver<std::io::Result<String>>,
}
impl Bridge {
    pub fn start(root: &Path) -> Result<Self> {
        let runtime = root.join("Runtime");
        let source = include_str!("../../src/Collector.ps1");
        let native = source
            .split_once("Add-Type -TypeDefinition")
            .context("Add-Type")?
            .1
            .split_once("function Get-UtcText")
            .context("Get-UtcText")?
            .0;
        let snapshot = source
            .split_once("function Get-DiskVolumes")
            .context("Get-DiskVolumes")?
            .1
            .split_once("function Get-Paths")
            .context("Get-Paths")?
            .0;
        let local = include_str!("../../src/TransferAudit.ps1")
            .split_once("function Get-LocalTransferRoots")
            .context("fixed disks")?
            .1
            .split_once("function Get-TransferFolders")
            .context("fixed disk boundary")?
            .0;
        let script = runtime.join("Inventory.ps1");
        fs::write(&script,format!("\u{feff}$ErrorActionPreference='Stop'\n[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\nAdd-Type -TypeDefinition{native}function Get-DiskVolumes{snapshot}function Get-LocalTransferRoots{local}\n{}\n{}",include_str!("../Inventory.ps1"),include_str!("../TraceBridge.ps1")))?;
        // Use a separate ETW session identity so a parallel 1.3.8 installation keeps its trace.
        fs::write(
            runtime.join("KernelFileTrace.cs"),
            include_str!("../../src/KernelFileTrace.cs").replace(
                "5ecda003-832f-4ea6-8bac-93747995ed7a",
                "66459204-544b-4eee-afad-ef594daf7394",
            ),
        )?;
        fs::write(
            runtime.join("KernelTransferMatcher.cs"),
            include_str!("../../src/KernelTransferMatcher.cs"),
        )?;
        fs::write(
            runtime.join("TraceObserver.cs"),
            include_str!("../TraceObserver.cs"),
        )?;
        let mut child = super::windows::powershell()?
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stream = child.stdout.take().context("stdout")?;
        let (send, receiver) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines() {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self { child, receiver })
    }
    pub fn frame(&mut self, hints: &[Value]) -> Result<Frame> {
        let mut request = serde_json::to_vec(hints)?;
        request.push(10);
        self.child
            .stdin
            .as_mut()
            .context("stdin")?
            .write_all(&request)?;
        let row = self
            .receiver
            .recv_timeout(Duration::from_secs(25))
            .context("Инвентаризация Windows не ответила")??;
        let frame: Frame = serde_json::from_str(&row)?;
        if let Some(error) = &frame.error {
            bail!("{error}")
        }
        Ok(frame)
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        for _ in 0..10 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod empty_copy_tests {
    use super::*;

    #[test]
    fn joins_empty_copy_to_one_creation_without_guessing_among_commands() {
        let time: DateTime<Utc> = "2026-12-07T04:24:54Z".parse().unwrap();
        let command = json!({"uid":"command","type":"shellCommand","direction":"toUsb","operation":"copy",
            "session":"usb","time":time,"destination":"F:\\empty.txt","sourceBytes":0,
            "account":"LAB\\viewer","accountSource":"processToken"});
        let edge = json!({"uid":"created","type":"file","source":"volumeWatcher","change":"created",
            "session":"usb","time":time + chrono::Duration::seconds(4),"path":"f:\\empty.txt"});
        let now = time + chrono::Duration::seconds(12);
        let mut matcher = EmptyShellCopies::default();
        assert!(matcher.observe(&[command.clone()], time).is_empty());
        let rows = matcher.observe(&[edge.clone()], now);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["destinationEventUid"], "created");
        assert_eq!(rows[0]["commandUid"], "command");
        assert_eq!(rows[0]["accountSource"], "processToken");
        assert!(matcher.observe(&[], now).is_empty());

        let mut second = command.clone();
        second["uid"] = json!("another-command");
        second["sourceBytes"] = json!(256);
        assert!(EmptyShellCopies::default().observe(&[command, second, edge], now).is_empty());
    }
}
