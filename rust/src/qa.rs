use crate::{model::*, store::Store};
use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;

fn t(n: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1700000000 + n, 0).unwrap()
}
fn device(id: &str, drive: &str, serial: Option<&str>) -> Device {
    Device {
        device_id: id.into(),
        model: "Test".into(),
        serial: serial.map(str::to_owned),
        vid: Some("0001".into()),
        pid: Some("0002".into()),
        volumes: vec![Volume {
            letter: Some(drive.into()),
            paths: vec![
                drive.into(),
                format!("\\\\?\\Volume{{{id}}}"),
                format!("\\Device\\Disk{id}"),
            ],
        }],
    }
}
#[test]
fn simultaneous_devices_reused_letter_and_missing_serial() {
    let a = device("a", "H:", None);
    let b = device("b", "I:", Some("disk-b"));
    let mut s = State::default();
    let rows = s.observe(vec![a.clone(), b.clone()], t(0));
    assert!(rows[0]["serial"].is_null());
    s.observe(vec![a, b.clone()], t(5));
    let removed = s.observe(vec![b.clone()], t(8));
    assert_eq!(removed[0]["type"], "disconnect");
    assert_eq!(removed[0]["lastSeen"], json!(t(5)));
    let c = device("c", "H:", None);
    s.observe(vec![b.clone(), c.clone()], t(10));
    s.observe(vec![b, c], t(13));
    assert_eq!(s.owner("H:\\file", t(2)).unwrap().device.device_id, "a");
    assert!(s.owner("H:\\file", t(9)).is_none());
    assert_eq!(s.owner("H:\\file", t(12)).unwrap().device.device_id, "c");
    assert_eq!(
        s.owner("\\Device\\Diskb\\file", t(12))
            .unwrap()
            .device
            .device_id,
        "b"
    );
}
#[test]
fn file_access_evidence() {
    let mut s = State::default();
    s.observe(vec![device("a", "H:", None)], t(0));
    s.observe(vec![device("a", "H:", None)], t(3));
    for (mask, label) in [
        ("0x1", "Чтение"),
        ("0x2", "Запись"),
        ("0x10000", "Использование права удаления"),
    ] {
        let ev = Event {
            anchor: Anchor {
                number: 987,
                time: t(1),
            },
            channel: "Security".into(),
            provider: "test".into(),
            id: 4663,
            task: 12812,
            failure: false,
            fields: [
                ("ObjectName", "H:\\probe"),
                ("ObjectType", "File"),
                ("AccessMask", mask),
                ("SubjectUserName", "tester"),
                ("ProcessName", "test.exe"),
            ]
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect(),
        };
        let r = s.map(&ev).unwrap();
        assert!(r["action"].as_str().unwrap().starts_with(label));
        assert_eq!(r["windowsEvent"]["recordId"], 987);
        assert_eq!(r["account"], "tester");
        assert_eq!(r["process"], "test.exe");

        let mut gap = ev;
        gap.anchor.time = t(4);
        gap.fields.insert("SubjectDomainName".into(), "WORKSTATION".into());
        let row = s.map(&gap).unwrap();
        assert_eq!(row["kind"], "unboundFile");
        assert_eq!(row["account"], r"WORKSTATION\tester");
        assert!(row.get("session").is_none());
        assert_eq!(row["windowsEvent"]["recordId"], 987);
    }
}
#[test]
fn persistence_import_and_restart() {
    let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir(&dir).unwrap();
    let db = dir.join("journal.redb");
    let legacy = dir.join("old.jsonl");
    std::fs::write(
        &legacy,
        "{\"type\":\"connect\"}\n{\"type\":\"disconnect\"}\n",
    )
    .unwrap();
    let s = State {
        cursor: Some(Anchor {
            number: 88,
            time: t(0),
        }),
        ..State::default()
    };
    {
        let store = Store::open(&db).unwrap();
        store.commit(&s, &[json!({"type":"status"})]).unwrap();
        assert_eq!(store.import(&legacy).unwrap(), (2, 2, 3));
    }
    {
        let store = Store::open(&db).unwrap();
        assert_eq!(store.load().unwrap().cursor, s.cursor);
        assert_eq!(store.import(&legacy).unwrap(), (2, 0, 3));
        std::fs::write(&legacy, "{\"type\":\"connect\"}\nbroken\n").unwrap();
        assert!(store.import(&legacy).is_err());
        assert_eq!(store.export(&dir.join("out.jsonl")).unwrap(), 3);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn same_inventory_as_legacy() {
    #[derive(serde::Deserialize)]
    struct Frame {
        at: i64,
        devices: Vec<Device>,
    }
    let frames: Vec<Frame> = serde_json::from_str(include_str!("../qa/sessions.json")).unwrap();
    let mut state = State::default();
    let mut rust = Vec::new();
    for f in frames {
        rust.extend(state.observe(f.devices, t(f.at)));
    }
    let legacy: Vec<serde_json::Value> = include_str!("../qa/legacy-sessions.jsonl")
        .trim_start_matches('\u{feff}')
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    fn transitions(rows: &[serde_json::Value]) -> Vec<(String, String, Option<String>)> {
        let mut keys = rows
            .iter()
            .filter(|r| r["type"] == "connect" || r["type"] == "disconnect")
            .map(|r| {
                (
                    r["deviceId"].as_str().unwrap().to_string(),
                    r["type"].as_str().unwrap().to_string(),
                    r["serial"].as_str().map(str::to_owned),
                )
            })
            .collect::<Vec<_>>();
        keys.sort();
        keys
    }
    assert_eq!(transitions(&rust), transitions(&legacy));
    assert!(state.owner("H:\\test", t(12)).is_none());
    assert_eq!(
        state
            .owner("H:\\test", t(26))
            .unwrap()
            .device
            .serial
            .as_deref(),
        Some("B-002")
    );
}
#[test]
fn archive_rotation_preserves_counts_and_scope() {
    let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir(&root).unwrap();
    {
        let db = Store::open(&root.join("test.redb")).unwrap();
        db.commit(
            &State::default(),
            &[json!({"type":"status","uid":"archived"})],
        )
        .unwrap();
        let (name, count) = db.archive(&root.join("Archive")).unwrap();
        assert_eq!(count, 1);
        db.commit(
            &State::default(),
            &[json!({"type":"status","uid":"active"})],
        )
        .unwrap();
        let snapshot = db.report_snapshot(crate::store::ReportScope::All).unwrap();
        let rows = |section: &crate::store::ReportSection| {
            let mut json = Vec::new();
            snapshot.write_rows(section, &mut json).unwrap();
            String::from_utf8(json).unwrap()
        };
        assert_eq!(snapshot.sections[0].name, "Active/events.jsonl");
        assert_eq!(snapshot.sections[1].name, format!("Archive/{name}"));
        let active = rows(&snapshot.sections[0]);
        let archived = rows(&snapshot.sections[1]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&active).unwrap()["uid"],
            "active"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&archived).unwrap()["uid"],
            "archived"
        );
        assert_eq!(db.export(&root.join("all.jsonl")).unwrap(), 2);
    }
    std::fs::remove_dir_all(root).unwrap();
}


#[test]
fn prunes_only_old_closed_sessions_while_preserving_deferred_events() {
    use crate::model::{Anchor, Event, Session, State};
    use chrono::{Duration, Utc};
    let now = Utc::now();
    let old = now - Duration::days(3);
    let older = old - Duration::days(2);
    let make_session = |id: &str, verified, closed| Session {
        id: id.into(),
        device: crate::model::Device {
            device_id: id.into(),
            model: "Test".into(),
            serial: None,
            vid: None,
            pid: None,
            volumes: vec![],
        },
        start: verified,
        verified,
        closed,
    };
    let mut state = State {
        sessions: vec![
            make_session("expired", older, true),
            make_session("deferred", old, true),
            make_session("active", older, false),
            make_session("recent", now, true),
        ],
        deferred: vec![Event {
            anchor: Anchor { number: 1, time: old },
            id: 4663,
            task: 0,
            channel: "Security".into(),
            provider: String::new(),
            failure: false,
            fields: Default::default(),
        }],
        ..Default::default()
    };
    state.prune_closed_sessions(now, now);
    assert_eq!(state.sessions.len(), 3);
    assert!(!state.sessions.iter().any(|s| s.id == "expired"));
    state.deferred.clear();
    state.prune_closed_sessions(now, now);
    let ids: Vec<_> = state.sessions.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["active", "recent"]);
}

#[test]
fn delete_archive_erases_selected_rows_and_keeps_audit_and_active_data() {
    let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir(&root).unwrap();
    let store = crate::store::Store::open(&root.join("journal.redb")).unwrap();
    let state = crate::model::State::default();
    let old = serde_json::json!({"type":"status","time":chrono::Utc::now(),"uid":"in-archive"});
    let current = serde_json::json!({"type":"status","time":chrono::Utc::now(),"uid":"active"});
    store.commit(&state, &[old]).unwrap();
    let dir = root.join("Archive");
    let (name, _) = store.archive(&dir).unwrap();
    store.commit(&state, &[current]).unwrap();
    assert!(store.delete_archive(&dir, "../other.jsonl", "Test").is_err());
    assert_eq!(store.delete_archive(&dir, &name, "Test").unwrap(), 1);
    assert!(!dir.join(&name).exists());
    assert!(store.delete_archive(&dir, &name, "Test").is_err());
    let export = root.join("after.jsonl");
    store.export(&export).unwrap();
    let result = std::fs::read_to_string(export).unwrap();
    assert!(result.contains("archiveAudit") && result.contains("active") && !result.contains("in-archive"));
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}
