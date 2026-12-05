use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Volume {
    pub letter: Option<String>,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub device_id: String,
    pub model: String,
    pub serial: Option<String>,
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub volumes: Vec<Volume>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub device: Device,
    pub start: DateTime<Utc>,
    pub verified: DateTime<Utc>,
    pub closed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub number: u64,
    pub time: DateTime<Utc>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Event {
    pub anchor: Anchor,
    pub id: u32,
    pub task: u32,
    pub channel: String,
    pub provider: String,
    pub failure: bool,
    pub fields: BTreeMap<String, String>,
}

pub fn notice(time: DateTime<Utc>, kind: &str, message: &str) -> Value {
    json!({"type":"status","time":time,"uid":Uuid::new_v4().to_string(),"kind":kind,"message":message})
}

#[derive(Clone, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub started: bool,
    pub cursor: Option<Anchor>,
    pub epoch: String,
    pub sessions: Vec<Session>,
    pub deferred: Vec<Event>,
    pub log_unavailable: bool,
    pub inventory_unavailable: bool,
    #[cfg(windows)]
    #[serde(default)]
    pub denial_positions: BTreeMap<String, crate::denial::Position>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            started: false,
            cursor: None,
            epoch: Uuid::new_v4().to_string(),
            sessions: Vec::new(),
            deferred: Vec::new(),
            log_unavailable: false,
            inventory_unavailable: false,
            #[cfg(windows)]
            denial_positions: BTreeMap::new(),
        }
    }
}

impl Session {
    fn row(&self, kind: &str, time: DateTime<Utc>) -> Value {
        json!({"type":kind,"time":time,"uid":Uuid::new_v4().to_string(),"session":self.id,
            "deviceId":self.device.device_id,"serial":self.device.serial,"vid":self.device.vid,
            "pid":self.device.pid,"model":self.device.model,"volumes":self.device.volumes})
    }
}

impl State {
    pub fn close_at_gap(&mut self) -> Vec<Value> {
        let mut rows = Vec::new();
        for session in self.sessions.iter_mut().filter(|s| !s.closed) {
            session.closed = true;
            let mut row = session.row("end_unknown", session.verified);
            row["endSource"] = json!("observationGap");
            rows.push(row);
        }
        rows
    }

    pub fn observe(&mut self, mut devices: Vec<Device>, now: DateTime<Utc>) -> Vec<Value> {
        fn canonical(d:&mut Device){
            for v in &mut d.volumes{v.paths.sort();v.paths.dedup();}
            d.volumes.sort_by(|a,b|(&a.letter,&a.paths).cmp(&(&b.letter,&b.paths)));
        }
        for d in &mut devices{canonical(d)}
        for s in self.sessions.iter_mut().filter(|s|!s.closed){canonical(&mut s.device)}
        let mut rows = Vec::new();
        for session in self.sessions.iter_mut().filter(|s| !s.closed) {
            if devices.contains(&session.device) {
                session.verified = now;
            } else {
                session.closed = true;
                let present = devices
                    .iter()
                    .any(|d| d.device_id == session.device.device_id);
                let kind = if present { "end_unknown" } else { "disconnect" };
                let mut row = session.row(kind, if present { session.verified } else { now });
                row["lastSeen"] = json!(session.verified);
                row["endSource"] = json!(if present {
                    "observationGap"
                } else {
                    "inventory"
                });
                rows.push(row);
            }
        }
        for device in devices {
            if !self
                .sessions
                .iter()
                .any(|s| !s.closed && s.device == device)
            {
                let session = Session {
                    id: Uuid::new_v4().to_string(),
                    device,
                    start: now,
                    verified: now,
                    closed: false,
                };
                let mut row = session.row("connect", now);
                row["observedOnly"] = json!(true);
                rows.push(row);
                self.sessions.push(session);
            }
        }
        rows
    }

    pub fn prune_closed_sessions(&mut self, checkpoint: DateTime<Utc>, now: DateTime<Utc>) {
        // Keep a margin for out-of-order Windows timestamps and the ETW correlation window.
        let Some(mut cutoff) = checkpoint.min(now).checked_sub_signed(chrono::Duration::days(1)) else {
            return;
        };
        if let Some(oldest_deferred) = self.deferred.iter().map(|event| event.anchor.time).min() {
            cutoff = cutoff.min(oldest_deferred);
        }
        self.sessions.retain(|session| !session.closed || session.verified >= cutoff);
    }

    pub fn owner(&self, path: &str, time: DateTime<Utc>) -> Option<&Session> {
        let name = normalize(path);
        let mut candidates = self
            .sessions
            .iter()
            .filter(|s| s.start <= time && time <= s.verified)
            .filter_map(|s| {
                s.device
                    .volumes
                    .iter()
                    .flat_map(|v| &v.paths)
                    .map(|base| normalize(base))
                    .filter(|base| {
                        !base.is_empty()
                            && (name == *base
                                || name
                                    .strip_prefix(base.as_str())
                                    .is_some_and(|rest| rest.starts_with('\\')))
                    })
                    .map(|base| base.len())
                    .max()
                    .map(|len| (s, len))
            })
            .collect::<Vec<_>>();
        candidates.sort_by_key(|&(_, len)| std::cmp::Reverse(len));
        match candidates.as_slice() {
            [] => None,
            [(_, first), (_, second), ..] if first == second => None,
            [(session, _), ..] => Some(session),
        }
    }

    pub fn map(&self, event: &Event) -> Option<Value> {
        let field = |name: &str| event.fields.get(name).map(String::as_str).unwrap_or("");
        let source = json!({"channel":event.channel,"provider":event.provider,"eventId":event.id,
            "recordId":event.anchor.number,"time":event.anchor.time,"epoch":self.epoch});
        let uid = format!("{}/{}/{}", event.channel, self.epoch, event.anchor.number);
        let pnp = field("DeviceId");
        let known = self
            .sessions
            .iter()
            .filter(|s| {
                s.device.device_id.eq_ignore_ascii_case(pnp)
                    && s.start <= event.anchor.time
                    && event.anchor.time <= s.verified
            })
            .collect::<Vec<_>>();
        let unique = match known.as_slice() {
            [s] => Some(*s),
            _ => None,
        };
        if matches!(event.id, 6416 | 6423)
            && (unique.is_some() || pnp.to_ascii_uppercase().starts_with("USBSTOR\\DISK"))
        {
            if event.id == 6416 {
                return Some(
                    json!({"type":"status","kind":"pnpArrival","time":event.anchor.time,"uid":uid,
                    "deviceId":pnp,"session":unique.map(|s|&s.id),"windowsEvent":source,
                    "message":format!("Windows обнаружила устройство {pnp}.")}),
                );
            }
            return Some(
                json!({"type":"deviceDenied","time":event.anchor.time,"uid":uid,
                "session":unique.map(|s|s.id.as_str()).unwrap_or(&uid),"deviceId":pnp,"basis":"Windows Security 6423",
                "evidenceKey":uid,"standalone":unique.is_none(),"serial":unique.and_then(|s|s.device.serial.as_deref()),
                "vid":unique.and_then(|s|s.device.vid.as_deref()),"pid":unique.and_then(|s|s.device.pid.as_deref()),
                "windowsEvent":source}),
            );
        }

        let path = field("ObjectName");
        if field("ObjectType") != "File" || !matches!(event.task, 12800 | 12812) {
            return None;
        }
        let mask = u32::from_str_radix(field("AccessMask").trim_start_matches("0x"), 16).ok()?;
        let Some(session) = self.owner(path, event.anchor.time) else {
            return (event.task == 12812 && mask & 0x10067 != 0).then(|| json!({
                "type":"status","kind":"unboundFile","time":event.anchor.time,"uid":uid,
                "message":"Обращение к съёмному носителю без достоверной привязки к сеансу.",
                "windowsEvent":source,"path":path,"process":field("ProcessName"),"account":field("SubjectUserName"),"actorSid":field("SubjectUserSid"),"accessMask":field("AccessMask")
            }));
        };
        let normalized = normalize(path);
        let root = session
            .device
            .volumes
            .iter()
            .flat_map(|v| &v.paths)
            .any(|base| normalize(base) == normalized);
        let account = [field("SubjectDomainName"), field("SubjectUserName")]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\\");
        if event.id == 4656
            && event.failure
            && root
            && mask & 1 != 0
            && (mask == 1
                || field("AccessReason")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|p| p == ["%%4416:", "%%1802"]))
        {
            return Some(
                json!({"type":"deviceDenied","time":event.anchor.time,"uid":uid,
                "session":session.id,"deviceId":session.device.device_id,"serial":session.device.serial,
                "basis":"Windows Security 4656 · отказ в чтении корня тома","evidenceKey":uid,
                "account":account,"path":path,"windowsEvent":source}),
            );
        }
        if event.id == 4656 && mask & 0x10040 != 0 {
            let outcome = if event.failure {
                "отказано"
            } else {
                "разрешено"
            };
            return Some(
                json!({"type":"status","kind":"deleteRequest","time":event.anchor.time,"uid":uid,"session":session.id,
                "message":format!("Запрошено право удаления ({outcome}): {path}"),"deviceId":session.device.device_id,
                "account":account,"process":field("ProcessName"),"path":path,"accessMask":field("AccessMask"),"windowsEvent":source}),
            );
        }
        if event.id != 4663 || event.failure || mask & 0x10067 == 0 || (root && mask == 1) {
            return None;
        }
        let mut access = Vec::new();
        if mask & 1 != 0 {
            access.push("Чтение данных / списка каталога");
        }
        if mask & 4 != 0 {access.push("Добавление данных / создание каталога");}
        if mask & 2 != 0 {
            access.push("Запись данных / создание файла");
        }
        if mask & 32 != 0 {
            access.push("Выполнение / проход по каталогу");
        }
        if mask & 0x40 != 0 {access.push("Использование права удаления дочернего объекта");}
        if mask & 0x10000 != 0 {
            access.push("Использование права удаления");
        }
        Some(
            json!({"type":"file","uid":uid,"time":event.anchor.time,"session":session.id,
            "deviceId":session.device.device_id,"serial":session.device.serial,"model":session.device.model,
            "account":account,"actorSid":field("SubjectUserSid"),"process":field("ProcessName"),
            "processId":field("ProcessId"),"path":path,"accessMask":field("AccessMask"),
            "action":access.join(", "),"recordId":event.anchor.number,"logEpoch":self.epoch,"windowsEvent":source}),
        )
    }
}

fn normalize(path: &str) -> String {
    let path = path.trim_end_matches('\\').to_lowercase();
    if let Some(stripped) = path
        .strip_prefix("\\\\?\\")
        .or_else(|| path.strip_prefix("\\??\\"))
    {
        return stripped.to_owned();
    }
    path
}
