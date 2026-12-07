use crate::{
    eventlog,
    model::{notice, Anchor, State},
};
use anyhow::{bail, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::{BTreeMap, BTreeSet}, path::Path};

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Position {
    cursor: Option<Anchor>,
    seen: bool,
    unavailable: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    channel: String,
    provider: String,
    event_id: u16,
    device_field: Value,
    model_field: Option<Value>,
    serial_field: Option<Value>,
    class_field: Option<Value>,
    compatible_field: Option<Value>,
    payload_field: Option<Value>,
    #[serde(default)]
    required_labels: BTreeMap<String, String>,
    root_path_label: Option<String>,
    #[serde(default)]
    lookback_minutes: u16,
}
fn event_field<'a>(event: &'a crate::model::Event, key: &Value) -> Option<&'a str> {
    match key {
        Value::String(name) => event.fields.get(name),
        Value::Number(index) => event.fields.get(&index.to_string()),
        _ => None,
    }.map(String::as_str)
}
fn payload_labels(payload: &str) -> Option<BTreeMap<&str, &str>> {
    if payload.len() > 64 * 1024 { return None; }
    let mut labels = BTreeMap::new();
    for line in payload.lines() {
        if let Some((label, value)) = line.split_once(':') {
            if labels.insert(label.trim(), value.trim()).is_some() {
                return None;
            }
        }
    }
    Some(labels)
}
fn drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    matches!(bytes.len(), 2 | 3) && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\')
}
pub fn load(path: &Path) -> Result<Vec<Rule>> {
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    let raw = std::fs::read_to_string(path)?;
    let value: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}'))?;
    let rules: Vec<Rule> = serde_json::from_value(if value.is_object() {
        json!([value])
    } else {
        value
    })?;
    let mut keys = BTreeSet::new();
    for r in &rules {
        if r.channel.is_empty()
            || r.provider.is_empty()
            || r.provider.contains(['\'', '"'])
            || r.event_id == 0
            || r.lookback_minutes > 1440
            || (r.payload_field.is_none() && (!r.required_labels.is_empty() || r.root_path_label.is_some()))
            || (r.payload_field.is_some() && !r.device_field.is_string())
            || !(r.device_field.as_str().is_some_and(|s| !s.is_empty()) || r.device_field.is_u64())
            || !keys.insert((&r.channel, &r.provider, r.event_id))
        {
            bail!("Некорректное или повторное правило источника запретов")
        }
    }
    Ok(rules)
}
pub fn poll(state: &mut State, rules: &[Rule]) -> Vec<Value> {
    let mut rows = Vec::new();
    for r in rules {
        let key = format!("{}|{}|{}", r.channel, r.provider, r.event_id);
        let mut pos = state
            .denial_positions
            .get(&key)
            .cloned()
            .unwrap_or_default();
        let run = (|| -> Result<Vec<Value>> {
            let mut batch = Vec::new();
            let head = eventlog::channel_anchor(&r.channel, None, true)?;
            let mut after = 0;
            if let Some(c) = &pos.cursor {
                if eventlog::channel_anchor(&r.channel, Some(c.number), false)?.as_ref() == Some(c)
                {
                    after = c.number;
                } else {
                    batch.push(notice(
                        Utc::now(),
                        "logGap",
                        &format!("Утрачена позиция канала {}", r.channel),
                    ));
                    pos.cursor = None;
                }
            }
            if let Some(head) = head {
                if pos.seen || r.lookback_minutes > 0 {
                    let mut filter = format!(
                        "EventID={} and Provider[@Name='{}']",
                        r.event_id, r.provider
                    );
                    if !pos.seen {
                        filter.push_str(&format!(" and TimeCreated[timediff(@SystemTime) <= {}]",
                            u32::from(r.lookback_minutes) * 60_000));
                    }
                    let events =
                        eventlog::channel_page(&r.channel, after, head.number, 256, &filter)?;
                    let drained = events.len() < 256;
                    for e in events {
                        pos.cursor = Some(e.anchor.clone());
                        let labels = match r.payload_field.as_ref() {
                            Some(key) => {
                                let Some(labels) = event_field(&e, key).and_then(payload_labels) else { continue };
                                if !r.required_labels.iter().all(|(key, value)|
                                    labels.get(key.as_str()).is_some_and(|actual| *actual == value.as_str()))
                                    || r.root_path_label.as_ref().is_some_and(|key|
                                        !labels.get(key.as_str()).is_some_and(|actual| drive_root(actual)))
                                { continue; }
                                Some(labels)
                            }
                            None => None,
                        };
                        let field = |k: Option<&Value>| {
                            k.and_then(|key| match &labels {
                                Some(labels) => key.as_str().and_then(|name| labels.get(name).copied()),
                                None => event_field(&e, key),
                            })
                        };
                        let id = field(Some(&r.device_field)).unwrap_or("").trim();
                        let upper = id.to_uppercase();
                        let known = state
                            .sessions
                            .iter()
                            .filter(|s| {
                                s.device.device_id.eq_ignore_ascii_case(id)
                                    && s.start <= e.anchor.time
                                    && e.anchor.time <= s.verified
                            })
                            .collect::<Vec<_>>();
                        let device = match known.as_slice() {
                            [s] => Some(*s),
                            _ => None,
                        };
                        let storage = field(r.class_field.as_ref())
                            .unwrap_or("")
                            .eq_ignore_ascii_case("{4d36e967-e325-11ce-bfc1-08002be10318}")
                            || field(r.compatible_field.as_ref())
                                .unwrap_or("")
                                .to_uppercase()
                                .contains("USB\\CLASS_08");
                        if !upper.starts_with("USBSTOR\\DISK")
                            && !(upper.starts_with("USB\\VID_") && storage)
                            && device.is_none()
                        {
                            batch.push(notice(
                                e.anchor.time,
                                "unboundDenial",
                                &format!(
                                    "Нет идентификатора СНИ для {} #{}",
                                    r.channel, e.anchor.number
                                ),
                            ));
                            continue;
                        }
                        let uid = format!("{}/{}/{}", r.channel, e.anchor.number, e.anchor.time);
                        batch.push(json!({"type":"deviceDenied","session":device.map(|s|s.id.as_str()).unwrap_or(&uid),"uid":uid,
                            "evidenceKey":uid,"standalone":device.is_none(),"time":e.anchor.time,"deviceId":id,
                            "model":device.map(|s|s.device.model.as_str()).or(field(r.model_field.as_ref())),
                            "serial":device.and_then(|s|s.device.serial.as_deref()).or(field(r.serial_field.as_ref())),
                            "basis":format!("{} · {}",r.provider,e.id),"windowsEvent":{"channel":r.channel,"provider":r.provider,
                            "eventId":e.id,"recordId":e.anchor.number,"time":e.anchor.time}}));
                    }
                    if drained {
                        pos.cursor = Some(head)
                    }
                } else {
                    pos.cursor = Some(head)
                }
            }
            pos.seen = true;
            Ok(batch)
        })();
        match run {
            Ok(batch) => {
                pos.unavailable = false;
                rows.extend(batch);
                state.denial_positions.insert(key, pos);
            }
            Err(e) => {
                let previous = state.denial_positions.entry(key).or_default();
                if !previous.unavailable {
                    previous.unavailable = true;
                    rows.push(notice(
                        Utc::now(),
                        "logGap",
                        &format!("{}: {e:#}", r.channel),
                    ));
                }
            }
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labeled_payload_does_not_confuse_file_paths_with_device_roots() {
        let labels = payload_labels("Device: USBSTOR\\DISK\r\nPath: F:\\test.txt").unwrap();
        assert_eq!(labels["Device"], r"USBSTOR\DISK");
        assert!(!drive_root(labels["Path"]));
        assert!(drive_root("F:"));
        assert!(drive_root(r"F:\"));
        assert!(!drive_root("F:/test.txt"));
        assert!(payload_labels("Device: A\nDevice: B").is_none());
    }
}
