use crate::{
    eventlog,
    model::{notice, Anchor, State},
};
use anyhow::{bail, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};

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
                if pos.seen {
                    let filter = format!(
                        "EventID={} and Provider[@Name='{}']",
                        r.event_id, r.provider
                    );
                    let events =
                        eventlog::channel_page(&r.channel, after, head.number, 256, &filter)?;
                    let drained = events.len() < 256;
                    for e in events {
                        pos.cursor = Some(e.anchor.clone());
                        let field = |k: Option<&Value>| {
                            k.and_then(|v| match v {
                                Value::String(s) => e.fields.get(s),
                                Value::Number(n) => e.fields.get(&n.to_string()),
                                _ => None,
                            })
                            .map(String::as_str)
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
