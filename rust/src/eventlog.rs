use crate::model::{Anchor, Event};
use anyhow::{anyhow, Context, Result};
use roxmltree::Document;
use std::{ffi::c_void, io, ptr};
use windows_sys::Win32::System::EventLog::*;

pub const FILTER: &str = "(EventID=4656 or EventID=4663 or EventID=6416 or EventID=6423)";

struct Handle(EVT_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            EvtClose(self.0);
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn query(channel: &str, xpath: &str, reverse: bool, limit: usize) -> Result<Vec<String>> {
    let direction = if reverse {
        EvtQueryReverseDirection
    } else {
        EvtQueryForwardDirection
    };
    let handle = unsafe {
        EvtQuery(
            0,
            wide(channel).as_ptr(),
            wide(xpath).as_ptr(),
            (EvtQueryChannelPath | direction) as u32,
        )
    };
    if handle == 0 {
        return Err(io::Error::last_os_error()).context("EvtQuery(Security)");
    }
    let result = Handle(handle);
    let mut records = Vec::new();
    for _ in 0..limit {
        let mut record = 0;
        let mut returned = 0;
        if unsafe { EvtNext(result.0, 1, &mut record, 5000, 0, &mut returned) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(259) {
                break;
            }
            return Err(err).context("EvtNext(Security)");
        }
        let record = Handle(record);
        let (mut used, mut count) = (0, 0);
        unsafe {
            EvtRender(
                0,
                record.0,
                EvtRenderEventXml as u32,
                0,
                ptr::null_mut(),
                &mut used,
                &mut count,
            );
        }
        if used == 0 || used > 8 * 1024 * 1024 {
            return Err(anyhow!("Некорректный размер события Windows: {used}"));
        }
        let mut buffer = vec![0u16; (used as usize).div_ceil(2)];
        if unsafe {
            EvtRender(
                0,
                record.0,
                EvtRenderEventXml as u32,
                used,
                buffer.as_mut_ptr().cast::<c_void>(),
                &mut used,
                &mut count,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("EvtRender(Security)");
        }
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        records.push(String::from_utf16(&buffer[..end])?);
    }
    Ok(records)
}

pub fn parse(xml: &str) -> Result<Event> {
    let doc = Document::parse(xml)?;
    let root = doc.root_element();
    let system = root
        .children()
        .find(|n| n.has_tag_name("System"))
        .context("System отсутствует")?;
    let node = |name| system.children().find(|n| n.has_tag_name(name));
    let text = |name| node(name).and_then(|n| n.text()).unwrap_or("");
    let time = node("TimeCreated")
        .and_then(|n| n.attribute("SystemTime"))
        .context("SystemTime отсутствует")?;
    Ok(Event {
        anchor: Anchor {
            number: text("EventRecordID").parse()?,
            time: time.parse()?,
        },
        id: text("EventID").parse()?,
        task: text("Task").parse().unwrap_or(0),
        channel: text("Channel").to_owned(),
        provider: node("Provider")
            .and_then(|n| n.attribute("Name"))
            .unwrap_or("")
            .to_owned(),
        failure: u64::from_str_radix(text("Keywords").trim_start_matches("0x"), 16).unwrap_or(0)
            & 0x0010000000000000
            != 0,
        fields: root
            .children()
            .filter(|n| n.has_tag_name("EventData"))
            .flat_map(|n| n.children())
            .filter(|n| n.has_tag_name("Data"))
            .enumerate()
            .flat_map(|(i, n)| {
                std::iter::once(i.to_string())
                    .chain(n.attribute("Name").map(str::to_owned))
                    .map(move |key| (key, n.text().unwrap_or("").to_owned()))
            })
            .collect(),
    })
}

pub fn anchor(number: Option<u64>, reverse: bool) -> Result<Option<Anchor>> {
    channel_anchor("Security", number, reverse)
}
pub fn channel_anchor(channel: &str, number: Option<u64>, reverse: bool) -> Result<Option<Anchor>> {
    let xpath = number
        .map(|n| format!("*[System[EventRecordID={n}]]"))
        .unwrap_or_else(|| "*".into());
    query(channel, &xpath, reverse, 1)?
        .first()
        .map(|xml| parse(xml).map(|e| e.anchor))
        .transpose()
}

pub fn page(after: u64, through: u64, limit: usize) -> Result<Vec<Event>> {
    channel_page("Security", after, through, limit, FILTER)
}
pub fn channel_page(
    channel: &str,
    after: u64,
    through: u64,
    limit: usize,
    filter: &str,
) -> Result<Vec<Event>> {
    query(
        channel,
        &format!("*[System[EventRecordID > {after} and EventRecordID <= {through} and {filter}]]"),
        false,
        limit,
    )?
    .iter()
    .map(|xml| parse(xml))
    .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_a_real_application_event_by_record_number() {
        let rows = super::query("Application", "*", true, 1).unwrap();
        let latest = super::parse(rows.first().expect("Журнал Application пуст")).unwrap();
        let filter = format!("*[System[EventRecordID={}]]", latest.anchor.number);
        let rows = super::query("Application", &filter, false, 1).unwrap();
        let same = super::parse(&rows[0]).unwrap();
        assert_eq!(same.channel, "Application");
        assert_eq!(same.anchor, latest.anchor);
    }
}
