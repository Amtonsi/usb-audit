//! Local ReadDirectoryChangesW subscriptions, one per observed session and volume GUID.
use crate::model::{notice, State};
use chrono::Utc;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io, ptr,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_IO_INCOMPLETE, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::*,
    System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
};

pub(crate) struct Directory {
    handle: HANDLE,
    io: Box<OVERLAPPED>,
    data: Box<[u32; 8192]>,
    pending: bool,
}
impl Directory {
    pub(crate) fn open(path: &str) -> io::Result<Self> {
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut watch = Self {
            handle,
            io: Box::new(unsafe { std::mem::zeroed() }),
            data: Box::new([0; 8192]),
            pending: false,
        };
        watch.arm()?;
        Ok(watch)
    }
    fn arm(&mut self) -> io::Result<()> {
        *self.io = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            ReadDirectoryChangesW(
                self.handle,
                self.data.as_mut_ptr().cast(),
                32768,
                1,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_DIR_NAME
                    | FILE_NOTIFY_CHANGE_LAST_WRITE,
                ptr::null_mut(),
                &mut *self.io,
                None,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        self.pending = true;
        Ok(())
    }
    pub(crate) fn poll(&mut self) -> io::Result<Vec<(u32, String)>> {
        let mut bytes = 0;
        if unsafe { GetOverlappedResult(self.handle, &*self.io, &mut bytes, 0) } == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_IO_INCOMPLETE as i32) {
                return Ok(vec![]);
            }
            return Err(e);
        }
        self.pending = false;
        if bytes == 0 || bytes > 32768 {
            return Err(io::Error::other("Windows указала потерю уведомлений тома"));
        }
        let raw =
            unsafe { std::slice::from_raw_parts(self.data.as_ptr().cast::<u8>(), bytes as usize) };
        let mut offset = 0;
        let mut events = Vec::new();
        loop {
            let r = &raw[offset..];
            if r.len() < 12 {
                return Err(io::Error::other("Повреждён заголовок уведомления"));
            }
            let word = |idx| u32::from_le_bytes(r[idx..idx + 4].try_into().unwrap());
            let step = word(0) as usize;
            let action = word(4);
            let len = word(8) as usize;
            if len % 2 != 0 || len > r.len() - 12 {
                return Err(io::Error::other("Повреждено имя объекта"));
            }
            let name: Vec<u16> = r[12..12 + len]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            events.push((action, String::from_utf16_lossy(&name)));
            if step == 0 {
                break;
            }
            if step < 12 + len || step >= r.len() {
                return Err(io::Error::other("Повреждена цепочка уведомлений"));
            }
            offset += step;
        }
        self.arm()?;
        Ok(events)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        unsafe {
            // Windows owns the pinned buffers until completion, including after cancellation.
            if self.pending {
                CancelIoEx(self.handle, &*self.io);
                let mut bytes = 0;
                GetOverlappedResult(self.handle, &*self.io, &mut bytes, 1);
            }
            CloseHandle(self.handle);
        }
    }
}
#[derive(Default)]
pub struct Watches {
    active: BTreeMap<(String, String), Directory>,
    failed: BTreeSet<(String, String)>,
}
impl Watches {
    pub fn update(&mut self, state: &State) -> Vec<Value> {
        let mut rows = Vec::new();
        let mut current = BTreeSet::new();
        let now = Utc::now();
        for s in state.sessions.iter().filter(|s| !s.closed) {
            for volume in &s.device.volumes {
                let Some(guid) = volume
                    .paths
                    .iter()
                    .find(|p| p.to_ascii_lowercase().starts_with("\\\\?\\volume{"))
                else {
                    continue;
                };
                let root = format!("{}\\", guid.trim_end_matches('\\'));
                let key = (s.id.clone(), root.clone());
                current.insert(key.clone());
                let result = (|| {
                    if !self.active.contains_key(&key) {
                        self.active.insert(key.clone(), Directory::open(&root)?);
                    }
                    self.active.get_mut(&key).unwrap().poll()
                })();
                match result {
                    Err(error) => {
                        self.active.remove(&key);
                        if self.failed.insert(key) {
                            rows.push(notice(
                                now,
                                "volumeWatchGap",
                                &format!("Пропуск уведомлений тома {root}: {error}"),
                            ));
                        }
                    }
                    Ok(events) => {
                        self.failed.remove(&key);
                        let mut events=events.into_iter().peekable();
                        while let Some((mut action, mut name))=events.next() {
                            let old_name=if action==4 && events.peek().is_some_and(|(next,_)|*next==5){
                                let (next,new_name)=events.next().unwrap();
                                action=next;
                                Some(std::mem::replace(&mut name,new_name))
                            }else{None};
                            // A rename notification is not a deletion. Preserve the two names as observations.
                            let change = match action {
                                1 => "created",
                                2 => "deleted",
                                3 => "changed",
                                4 | 5 => "renamed",
                                _ => continue,
                            };
                            let path = format!(
                                "{}\\{}",
                                volume
                                    .letter
                                    .as_deref()
                                    .unwrap_or(root.trim_end_matches('\\')),
                                name
                            );
                            let old_path=old_name.map(|old|format!("{}\\{}",volume.letter.as_deref().unwrap_or(root.trim_end_matches('\\')),old));
                            rows.push(json!({"type":"file","time":now,"timeBasis":"notificationReceived","uid":uuid::Uuid::new_v4().to_string(),
                                "session":s.id,"deviceId":s.device.device_id,"serial":s.device.serial,"volumeGuid":root,
                                "source":"volumeWatcher","change":change,"notificationAction":action,"path":path,"oldPath":old_path,"windowsEvent":null}));
                        }
                    }
                }
            }
        }
        self.active.retain(|k, _| current.contains(k));
        self.failed.retain(|k| current.contains(k));
        rows
    }
}
