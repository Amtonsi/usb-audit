use crate::model::{Event, State};
use serde_json::{json, Value};
use std::{os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    Storage::FileSystem::*,
};

pub fn aliases(path: &Path) -> Vec<String> {
    let mut aliases = vec![path.to_string_lossy().trim_end_matches('\\').to_owned()];
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        );
        if handle != INVALID_HANDLE_VALUE {
            for mode in [VOLUME_NAME_NT, VOLUME_NAME_GUID] {
                let mut buf = vec![0u16; 32768];
                let n = GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, mode)
                    as usize;
                if n > 0 && n < buf.len() {
                    aliases.push(String::from_utf16_lossy(&buf[..n]));
                }
            }
            CloseHandle(handle);
        }
    }
    aliases
}
pub fn map(state: &State, e: &Event, bases: &[String]) -> Option<Value> {
    if !matches!(e.id, 4656 | 4663) {
        return None;
    }
    let f = |k| e.fields.get(k).map(String::as_str).unwrap_or("");
    if f("ObjectType") != "File" {
        return None;
    }
    let path = f("ObjectName");
    let canon = |p: &str| {
        p.trim_end_matches('\\')
            .trim_start_matches("\\??\\")
            .trim_start_matches("\\\\?\\")
            .to_lowercase()
    };
    let input = canon(path);
    let relative = bases.iter().find_map(|base| {
        let base = canon(base);
        let suffix = input.strip_prefix(&base)?;
        (suffix.is_empty() || suffix.starts_with('\\')).then_some(suffix.trim_start_matches('\\'))
    })?;
    let mask = u32::from_str_radix(f("AccessMask").trim_start_matches("0x"), 16).ok()?;
    if mask & 0xd0156 == 0 {
        return None;
    }
    let mut actions = Vec::new();
    if mask & 0x10040 != 0 {
        actions.push("Запрос права удаления или переименования")
    }
    if mask & 6 != 0 {
        actions.push("Запись данных")
    }
    if mask & 0x110 != 0 {
        actions.push("Изменение атрибутов")
    }
    if mask & 0xc0000 != 0 {
        actions.push("Изменение разрешений")
    }
    let result = if e.failure {
        "Отказано в доступе"
    } else if e.id == 4656 {
        "Доступ запрошен и разрешён"
    } else {
        "Право доступа использовано"
    };
    Some(
        json!({"type":"archiveAudit","time":e.anchor.time,"uid":format!("{}/{}/{}",e.channel,state.epoch,e.anchor.number),
        "archive":if relative.is_empty(){"(каталог архивов)"}else{relative},"path":path,"action":actions.join(", "),"result":result,
        "account":format!("{}\\{}",f("SubjectDomainName"),f("SubjectUserName")),"actorSid":f("SubjectUserSid"),"process":f("ProcessName"),
        "eventId":e.id,"recordId":e.anchor.number,"accessMask":f("AccessMask"),"logEpoch":state.epoch,
        "windowsEvent":{"channel":e.channel,"provider":e.provider,"eventId":e.id,"recordId":e.anchor.number,"time":e.anchor.time,"epoch":state.epoch}}),
    )
}
