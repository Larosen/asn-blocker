#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::time::Instant;

use asnb_store::policies::Block;
use asnb_store::runs::{self, KEEP, Op, Phase, Ranges, RunKind, RunStatus};
use asnb_store::settings::{self, keys};
use asnb_store::{Db, watch};
use serde_json::json;

fn db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    (dir, db)
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn count(db: &Db, sql: &'static str) -> i64 {
    db.blocking_read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
}

#[test]
fn run_lifecycle() {
    let (_d, db) = db();
    let id = db
        .blocking_write(|tx| {
            let id = runs::create(tx, RunKind::Apply, "admin", 100.0)?;
            assert_eq!(runs::append_log(tx, id, "12:00:00 start")?, 0);
            assert_eq!(runs::append_log(tx, id, "12:00:01 push")?, 1);
            assert_eq!(runs::append_log(tx, id, "12:00:02 done")?, 2);
            Ok(id)
        })
        .unwrap();
    let r = db.blocking_read(|c| runs::get(c, id)).unwrap().unwrap().run;
    assert_eq!((r.kind, r.status), (RunKind::Apply, RunStatus::Running));
    assert_eq!((r.phase, r.progress), (Some(Phase::Sources), Some(0.0)));
    assert_eq!((r.started_at, r.finished_at, r.summary.clone()), (100.0, None, None));

    db.blocking_write(|tx| runs::set_phase(tx, id, Phase::Push, Some(0.5)))
        .unwrap();
    let r = db.blocking_read(|c| runs::get(c, id)).unwrap().unwrap().run;
    assert_eq!((r.phase, r.progress), (Some(Phase::Push), Some(0.5)));

    let changes = vec![
        (Op::Remove, Block::Captcha, "198.51.100.0/24".to_owned()),
        (Op::Add, Block::Ban, "192.0.2.0/24".to_owned()),
    ];
    db.blocking_write(|tx| {
        runs::add_changes(tx, id, &changes)?;
        runs::finish(tx, id, RunStatus::Ok, &json!({"ban": 1}), 105.0)
    })
    .unwrap();
    let d = db.blocking_read(|c| runs::get(c, id)).unwrap().unwrap();
    assert_eq!(d.log, ["12:00:00 start", "12:00:01 push", "12:00:02 done"]);
    assert_eq!(d.changes, changes);
    assert_eq!(d.run.status, RunStatus::Ok);
    assert_eq!((d.run.phase, d.run.progress), (None, None));
    assert_eq!(d.run.finished_at, Some(105.0));
    assert_eq!(d.run.summary, Some(json!({"ban": 1})));
    assert!(db.blocking_read(|c| runs::get(c, id + 1)).unwrap().is_none());
}

#[test]
fn changes_are_capped_at_500_in_insert_order() {
    let (_d, db) = db();
    let rows: Vec<_> = (0..600)
        .map(|i| (Op::Add, Block::Ban, format!("10.{}.{}.0/24", i / 256, i % 256)))
        .collect();
    let id = db
        .blocking_write(|tx| {
            let id = runs::create(tx, RunKind::Plan, "a", 1.0)?;
            runs::add_changes(tx, id, &rows)?;
            Ok(id)
        })
        .unwrap();
    let d = db.blocking_read(|c| runs::get(c, id)).unwrap().unwrap();
    assert_eq!(d.changes, rows[..500]);
}

#[test]
fn retention_keeps_100_runs_and_their_children() {
    assert_eq!(KEEP, 100);
    let (_d, db) = db();
    for i in 1..=105 {
        db.blocking_write(|tx| {
            let id = runs::create(tx, RunKind::Apply, "a", f64::from(i))?;
            assert_eq!(id, i64::from(i));
            runs::append_log(tx, id, "line")?;
            runs::add_changes(tx, id, &[(Op::Add, Block::Ban, "192.0.2.0/24".to_owned())])?;
            runs::save_plan(tx, id, &Ranges::default())?;
            tx.execute("INSERT INTO plan_snapshot VALUES(?, 'ban', 'x')", [id])?;
            runs::finish(tx, id, RunStatus::Ok, &json!({}), f64::from(i))
        })
        .unwrap();
    }
    let ids: Vec<i64> = db
        .blocking_read(|c| runs::list(c, 1000))
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(ids, (6..=105).rev().collect::<Vec<_>>());
    assert_eq!(count(&db, "SELECT count(*) FROM run_log"), 100);
    assert_eq!(count(&db, "SELECT min(run_id) FROM run_log"), 6);
    assert_eq!(count(&db, "SELECT count(*) FROM run_changes"), 100);
    assert_eq!(count(&db, "SELECT min(run_id) FROM run_changes"), 6);
    // the snapshot of the latest run only
    assert_eq!(count(&db, "SELECT count(*) FROM plan_snapshot WHERE run_id < 105"), 0);
    // the newest first, limited
    assert_eq!(db.blocking_read(|c| runs::list(c, 3)).unwrap().len(), 3);
}

#[test]
fn interrupted_runs_are_failed_with_a_log_line() {
    let (_d, db) = db();
    let (a, b, done) = db
        .blocking_write(|tx| {
            let a = runs::create(tx, RunKind::Apply, "a", 1.0)?;
            runs::append_log(tx, a, "first")?;
            let b = runs::create(tx, RunKind::Plan, "a", 2.0)?;
            let done = runs::create(tx, RunKind::Plan, "a", 3.0)?;
            runs::finish(tx, done, RunStatus::Ok, &json!({}), 4.0)?;
            Ok((a, b, done))
        })
        .unwrap();
    let ids = db
        .blocking_write(|tx| runs::mark_interrupted(tx, 50.0, "12:00:00 ERROR: interrupted by a restart"))
        .unwrap();
    assert_eq!(ids, [a, b]);
    for id in [a, b] {
        let d = db.blocking_read(|c| runs::get(c, id)).unwrap().unwrap();
        assert_eq!(d.run.status, RunStatus::Failed);
        assert_eq!(d.run.finished_at, Some(50.0));
        assert_eq!((d.run.phase, d.run.progress), (None, None));
        assert_eq!(d.log.last().unwrap(), "12:00:00 ERROR: interrupted by a restart");
    }
    assert_eq!(db.blocking_read(|c| runs::get(c, a)).unwrap().unwrap().log.len(), 2);
    let d = db.blocking_read(|c| runs::get(c, done)).unwrap().unwrap();
    assert_eq!(d.run.finished_at, Some(4.0));
    assert!(d.log.is_empty());
    assert!(
        db.blocking_write(|tx| runs::mark_interrupted(tx, 60.0, "x"))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn last_apply_can_skip_the_running_one() {
    let (_d, db) = db();
    assert!(db.blocking_read(|c| runs::last_apply(c, false)).unwrap().is_none());
    let (ok, running) = db
        .blocking_write(|tx| {
            let ok = runs::create(tx, RunKind::Apply, "a", 1.0)?;
            runs::finish(tx, ok, RunStatus::Blocked, &json!({}), 2.0)?;
            let _plan = runs::create(tx, RunKind::Plan, "a", 3.0)?;
            let running = runs::create(tx, RunKind::Apply, "a", 4.0)?;
            Ok((ok, running))
        })
        .unwrap();
    assert_eq!(
        db.blocking_read(|c| runs::last_apply(c, false)).unwrap().unwrap().id,
        running
    );
    let r = db.blocking_read(|c| runs::last_apply(c, true)).unwrap().unwrap();
    assert_eq!((r.id, r.status), (ok, RunStatus::Blocked));
}

#[test]
fn commit_apply_replaces_everything_in_one_go() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        watch::add(tx, &[("1.2.3.4".parse().unwrap(), String::new())])?;
        watch::add(tx, &[("5.6.7.8".parse().unwrap(), String::new())])?;
        runs::commit_apply(
            tx,
            &Ranges {
                ban: strs(&["9.9.9.0/24"]),
                captcha: strs(&["8.8.8.0/24"]),
            },
            &[("1.0.0.0/8".to_owned(), "old".to_owned())],
            &BTreeMap::new(),
            1,
        )
    })
    .unwrap();
    let desired = Ranges {
        ban: strs(&["192.0.2.0/24", "10.0.0.0/8", "2001:db8::/32"]),
        captcha: strs(&["198.51.100.0/24"]),
    };
    let exempt = vec![("203.0.113.0/24".to_owned(), "Manual: partner".to_owned())];
    let status = BTreeMap::from([("1.2.3.4".to_owned(), Some(Block::Ban)), ("5.6.7.8".to_owned(), None)]);
    db.blocking_write(|tx| runs::commit_apply(tx, &desired, &exempt, &status, 7))
        .unwrap();

    let got = db.blocking_read(runs::applied).unwrap();
    assert_eq!(got.ban, strs(&["10.0.0.0/8", "192.0.2.0/24", "2001:db8::/32"]));
    assert_eq!(got.captcha, strs(&["198.51.100.0/24"]));
    assert_eq!(db.blocking_read(runs::applied_counts).unwrap(), (3, 1));
    assert_eq!(db.blocking_read(runs::exempt_index).unwrap(), exempt);
    assert_eq!(db.blocking_read(|c| settings::get(c, &keys::APPLIED_REV)).unwrap(), 7);
    let w = db.blocking_read(watch::list).unwrap();
    assert_eq!(w[0].last_status, Some(watch::WatchStatus::Ban));
    assert_eq!(w[1].last_status, Some(watch::WatchStatus::Clear));
}

#[test]
fn plan_snapshot_keeps_only_the_latest() {
    let (_d, db) = db();
    let one = Ranges {
        ban: strs(&["192.0.2.0/24"]),
        captcha: vec![],
    };
    let two = Ranges {
        ban: strs(&["10.0.0.0/8", "11.0.0.0/8"]),
        captcha: strs(&["198.51.100.0/24"]),
    };
    db.blocking_write(|tx| {
        runs::create(tx, RunKind::Plan, "a", 1.0)?;
        runs::create(tx, RunKind::Plan, "a", 2.0)?;
        Ok(())
    })
    .unwrap();
    db.blocking_write(|tx| runs::save_plan(tx, 1, &one)).unwrap();
    assert_eq!(db.blocking_read(|c| runs::load_plan(c, 1)).unwrap(), Some(one));
    db.blocking_write(|tx| runs::save_plan(tx, 2, &two)).unwrap();
    assert_eq!(db.blocking_read(|c| runs::load_plan(c, 1)).unwrap(), None);
    assert_eq!(db.blocking_read(|c| runs::load_plan(c, 2)).unwrap(), Some(two.clone()));
    // saving the same run again replaces it
    db.blocking_write(|tx| runs::save_plan(tx, 2, &Ranges::default()))
        .unwrap();
    // an empty plan is still a plan
    assert_eq!(
        db.blocking_read(|c| runs::load_plan(c, 2)).unwrap(),
        Some(Ranges::default())
    );
}

#[test]
fn a_plan_whose_run_was_removed_is_gone() {
    let (_d, db) = db();
    let plan = Ranges {
        ban: strs(&["192.0.2.0/24"]),
        captcha: vec![],
    };
    let first = db
        .blocking_write(|tx| {
            let id = runs::create(tx, RunKind::Plan, "a", 1.0)?;
            runs::save_plan(tx, id, &plan)?;
            Ok(id)
        })
        .unwrap();
    assert_eq!(db.blocking_read(|c| runs::load_plan(c, first)).unwrap(), Some(plan));
    db.blocking_write(|tx| {
        for i in 0..KEEP {
            let id = runs::create(tx, RunKind::Plan, "a", 2.0 + i as f64)?;
            runs::finish(tx, id, RunStatus::Ok, &json!({}), 3.0)?;
        }
        Ok(())
    })
    .unwrap();
    assert!(db.blocking_read(|c| runs::get(c, first)).unwrap().is_none());
    assert_eq!(db.blocking_read(|c| runs::load_plan(c, first)).unwrap(), None);
}

#[test]
fn finish_drops_the_snapshot_rows_of_runs_beyond_keep() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        for i in 0..=KEEP {
            let id = runs::create(tx, RunKind::Plan, "a", i as f64)?;
            tx.execute("INSERT INTO plan_snapshot VALUES(?, 'ban', '192.0.2.0/24')", [id])?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM plan_snapshot"), 101);
    db.blocking_write(|tx| runs::finish(tx, 101, RunStatus::Ok, &json!({}), 9.0))
        .unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM plan_snapshot"), 100);
    assert_eq!(count(&db, "SELECT min(run_id) FROM plan_snapshot"), 2);
}

#[test]
fn legacy_runs_read() {
    let (dir, _file) = common::load_fixture("v5_full");
    let db = Db::open(dir.path()).unwrap();
    let all = db.blocking_read(|c| runs::list(c, 100)).unwrap();
    assert!(!all.is_empty());
    assert!(all.windows(2).all(|w| w[0].id > w[1].id));
    for r in &all {
        let d = db.blocking_read(|c| runs::get(c, r.id)).unwrap().unwrap();
        assert_eq!(&d.run, r);
    }

    let (dir, _file) = common::load_fixture("v0_quirks");
    let db = Db::open(dir.path()).unwrap();
    let all = db.blocking_read(|c| runs::list(c, 100)).unwrap();
    let by_id = |id: i64| all.iter().find(|r| r.id == id).unwrap();
    assert!(by_id(5).summary.is_none());
    assert_eq!(by_id(5).status, RunStatus::Running);
    assert!(by_id(1).summary.as_ref().unwrap().get("stopped").is_none());
    assert_eq!(by_id(2).status, RunStatus::Failed);
    let d = db.blocking_read(|c| runs::get(c, 1)).unwrap().unwrap();
    assert_eq!(d.log.first().unwrap(), "12:00:01 start");
}

#[test]
fn unknown_text_and_bad_summaries_read_leniently() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        tx.execute(
            "INSERT INTO runs(id,kind,status,triggered_by,started_at,summary,phase) VALUES(1,'apply','weird','u',1.0,'{oops','nowhere')",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let (r, warnings) = common::capture_warnings(|| db.blocking_read(|c| runs::list(c, 10)).unwrap());
    assert_eq!(r[0].status, RunStatus::Failed);
    assert_eq!((r[0].summary.clone(), r[0].phase), (None, None));
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("run=1"), "{warnings:?}");
}

#[test]
fn large_apply_is_fast() {
    // Timing only means something in an optimised build; a debug build returns early and passes. CI runs this with
    // `cargo test --release`.
    if cfg!(debug_assertions) {
        return;
    }
    const N: usize = 150_000;
    let (_d, db) = db();
    let ranges = |t: u32| -> Vec<String> {
        (0..N as u32)
            .map(|i| format!("{}/32", std::net::Ipv4Addr::from((t << 24) + i)))
            .collect()
    };
    let desired = Ranges {
        ban: ranges(10),
        captcha: vec![],
    };
    assert_eq!(desired.ban.iter().collect::<std::collections::BTreeSet<_>>().len(), N);
    let t = Instant::now();
    db.blocking_write(|tx| runs::commit_apply(tx, &desired, &[], &BTreeMap::new(), 1))
        .unwrap();
    let apply = t.elapsed();
    assert_eq!(db.blocking_read(runs::applied_counts).unwrap(), (N as u64, 0));
    eprintln!("commit_apply {N} ranges: {apply:?}");
    assert!(apply.as_secs_f64() < 2.0, "commit_apply took {apply:?}");

    // 3 runs beyond KEEP, each with N changes
    let rows: Vec<_> = ranges(11).into_iter().map(|v| (Op::Add, Block::Ban, v)).collect();
    db.blocking_write(|tx| {
        for i in 0..3 + KEEP {
            let id = runs::create(tx, RunKind::Apply, "a", i as f64)?;
            if i < 3 {
                runs::add_changes(tx, id, &rows)?;
                runs::append_log(tx, id, "x")?;
            }
        }
        Ok(())
    })
    .unwrap();
    let last = db.blocking_read(|c| runs::list(c, 1)).unwrap()[0].id;
    let t = Instant::now();
    db.blocking_write(|tx| runs::finish(tx, last, RunStatus::Ok, &json!({}), 2.0))
        .unwrap();
    let fin = t.elapsed();
    eprintln!("finish dropping 3 x {N} changes: {fin:?}");
    assert!(fin.as_secs_f64() < 2.0, "finish took {fin:?}");
    assert_eq!(count(&db, "SELECT count(*) FROM run_changes"), 0);
}

#[test]
fn finish_of_an_unknown_run_is_invalid() {
    let (_d, db) = db();
    let err = db
        .blocking_write(|tx| runs::finish(tx, 999, RunStatus::Ok, &json!({}), 1.0))
        .unwrap_err();
    assert!(matches!(err, asnb_store::StoreError::Invalid(_)), "{err:?}");
}

#[test]
fn retention_keeps_the_newest_apply_run() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        let id = runs::create(tx, RunKind::Apply, "a", 1.0)?;
        runs::finish(tx, id, RunStatus::Ok, &json!({}), 1.0)
    })
    .unwrap();
    for i in 2..=(KEEP as i64 + 5) {
        db.blocking_write(|tx| {
            let id = runs::create(tx, RunKind::Plan, "a", i as f64)?;
            runs::finish(tx, id, RunStatus::Ok, &json!({}), i as f64)
        })
        .unwrap();
    }
    let apply = db.blocking_read(|c| runs::last_apply(c, true)).unwrap();
    assert_eq!(apply.map(|r| r.id), Some(1));
    assert_eq!(count(&db, "SELECT count(*) FROM runs"), KEEP as i64 + 1);
}
