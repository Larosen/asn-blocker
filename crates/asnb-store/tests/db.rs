//! `Db`: file modes of everything it writes, and the read/write paths.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use asnb_store::{Db, StoreError, migrate};
use rusqlite::{Connection, OptionalExtension};

mod common;

const DB_NAME: &str = "asn-blocker.db";

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn open_creates_private_files() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    db.blocking_write(|tx| {
        tx.execute("INSERT INTO settings(key, value) VALUES('interval_hours', '24')", [])?;
        Ok(())
    })
    .unwrap();
    let file = dir.path().join(DB_NAME);
    assert!(file.exists());
    assert!(
        dir.path().join(format!("{DB_NAME}-wal")).exists(),
        "the database is not in WAL mode"
    );
    for suffix in ["", "-wal", "-shm", ".migrate-lock"] {
        let path = dir.path().join(format!("{DB_NAME}{suffix}"));
        if path.exists() {
            assert_eq!(mode(&path), 0o600, "{}", path.display());
        }
    }
    drop(db);

    // an existing v3 database (written with the default umask here): the backup and the database end up 0600
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(DB_NAME);
    let sql = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v3/input.sql")).unwrap();
    Connection::open(&file).unwrap().execute_batch(&sql).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let db = Db::open(dir.path()).unwrap();
    let bak = dir.path().join(format!("{DB_NAME}.schema-v3.bak"));
    let v5 = dir.path().join(format!("{DB_NAME}.schema-v5.bak"));
    assert_eq!(db.migration_report().backups, [bak.clone(), v5.clone()]);
    assert_eq!(mode(&v5), 0o600);
    assert_eq!(mode(&bak), 0o600);
    for suffix in ["", "-wal", "-shm"] {
        let path = dir.path().join(format!("{DB_NAME}{suffix}"));
        if path.exists() {
            assert_eq!(mode(&path), 0o600, "{}", path.display());
        }
    }
}

#[tokio::test]
async fn read_and_write_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    assert_eq!(
        (db.migration_report().from, db.migration_report().to),
        (0, migrate::LATEST)
    );

    let changed = db
        .write(|tx| Ok(tx.execute("INSERT INTO settings(key, value) VALUES('sanity_percent', '40')", [])?))
        .await
        .unwrap();
    assert_eq!(changed, 1);
    let value = db
        .read(|c| {
            Ok(
                c.query_row("SELECT value FROM settings WHERE key='sanity_percent'", [], |r| {
                    r.get::<_, String>(0)
                })?,
            )
        })
        .await
        .unwrap();
    assert_eq!(value, "40");

    // an Err from the closure rolls the whole transaction back
    let err = db
        .write(|tx| {
            tx.execute("UPDATE settings SET value='99' WHERE key='sanity_percent'", [])?;
            tx.execute(
                "INSERT INTO settings(key, value) VALUES('notify_format', '\"gotify\"')",
                [],
            )?;
            Err::<(), _>(StoreError::Invalid("changed my mind".into()))
        })
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    let (sanity, notify) = db
        .read(|c| {
            let get = |k: &str| {
                c.query_row("SELECT value FROM settings WHERE key=?1", [k], |r| {
                    r.get::<_, String>(0)
                })
            };
            Ok((get("sanity_percent")?, get("notify_format").optional()?))
        })
        .await
        .unwrap();
    assert_eq!((sanity.as_str(), notify), ("40", None));

    // readers cannot write
    let err = db
        .read(|c| Ok(c.execute("DELETE FROM settings", [])?))
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Sqlite(_)), "{err:?}");

    // many reads at once share the pool
    let reads: Vec<_> = (0..16)
        .map(|_| {
            let db = db.clone();
            tokio::spawn(async move {
                db.read(|c| Ok(c.query_row("SELECT count(*) FROM settings", [], |r| r.get::<_, i64>(0))?))
                    .await
            })
        })
        .collect();
    for r in reads {
        assert_eq!(r.await.unwrap().unwrap(), 2); // sanity_percent and the server_secret of migration 6
    }
}

#[tokio::test]
async fn close_writes_the_wal_back() {
    // After a clean shutdown no -wal content is left that SQLite would replay over a backup restored later.
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let other = db.clone();
    db.blocking_write(|tx| {
        tx.execute("INSERT INTO settings(key, value) VALUES('interval_hours', '24')", [])?;
        Ok(())
    })
    .unwrap();
    let wal = dir.path().join(format!("{DB_NAME}-wal"));
    assert!(fs::metadata(&wal).unwrap().len() > 0, "the write is in the WAL");

    db.close().unwrap();
    assert!(
        fs::metadata(&wal).map_or(true, |m| m.len() == 0),
        "{} still holds data",
        wal.display()
    );
    let shm = dir.path().join(format!("{DB_NAME}-shm"));
    assert!(!wal.exists() && !shm.exists(), "the last connection removes both files");
    // the write is in the database file itself: a copy of that file alone has it
    let copy = dir.path().join("copy.db");
    fs::copy(dir.path().join(DB_NAME), &copy).unwrap();
    for file in [dir.path().join(DB_NAME), copy] {
        let value: String = Connection::open(&file)
            .unwrap()
            .query_row("SELECT value FROM settings WHERE key='interval_hours'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(value, "24", "{}", file.display());
    }

    // a clone still around gets an error instead of waiting for a connection
    let err = other.blocking_write(|_| Ok(())).unwrap_err();
    assert!(matches!(err, StoreError::Closed), "{err:?}");
    let err = other.read(|_| Ok(())).await.unwrap_err();
    assert!(matches!(err, StoreError::Closed), "{err:?}");
    other.close().unwrap(); // closing twice is harmless
}

#[test]
fn open_errors_name_the_file() {
    // M3: a file that is not a database fails on the first pragma; the error says which file
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(DB_NAME);
    fs::write(&file, vec![b'x'; 4096]).unwrap();
    let err = Db::open(dir.path()).unwrap_err();
    assert!(
        matches!(&err, StoreError::Database { path, source }
            if path == &file && source.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase)),
        "{err:?}"
    );
    assert!(err.to_string().contains(&file.display().to_string()), "{err}");
}

#[tokio::test]
async fn a_read_sees_one_snapshot() {
    // M6: every statement of one read closure sees the same state, even if a write commits in between
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let writer = db.clone();
    let (before, after) = db
        .read(move |c| {
            let count =
                || -> Result<i64, StoreError> { Ok(c.query_row("SELECT count(*) FROM settings", [], |r| r.get(0))?) };
            let before = count()?;
            std::thread::spawn(move || {
                writer.blocking_write(|tx| {
                    tx.execute("INSERT INTO settings(key, value) VALUES('sanity_percent', '40')", [])?;
                    Ok(())
                })
            })
            .join()
            .unwrap()?;
            Ok((before, count()?))
        })
        .await
        .unwrap();
    assert_eq!(before, after);
    // the next read sees the write
    let now = db
        .read(|c| Ok(c.query_row("SELECT count(*) FROM settings", [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap();
    assert_eq!(now, after + 1);
}

#[test]
fn blocking_read_for_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let version = db
        .blocking_read(|c| Ok(c.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))?))
        .unwrap();
    assert_eq!(version, migrate::LATEST);
    let err = db
        .blocking_read(|c| Ok(c.execute("DELETE FROM settings", [])?))
        .unwrap_err();
    assert!(matches!(err, StoreError::Sqlite(_)), "{err:?}");
}

#[test]
fn newer_schema_is_refused_before_anything_changes() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(DB_NAME);
    {
        let c = Connection::open(&file).unwrap();
        c.pragma_update(None, "journal_mode", "DELETE").unwrap();
        c.pragma_update(None, "user_version", migrate::LATEST + 1).unwrap();
    }
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

    let err = Db::open(dir.path()).unwrap_err();
    assert!(matches!(err, StoreError::NewerSchema { .. }), "{err:?}");

    assert_eq!(mode(&file), 0o644);
    let c = Connection::open(&file).unwrap();
    let journal: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(journal, "delete");
    assert!(!dir.path().join(format!("{DB_NAME}-wal")).exists());
}

#[test]
fn negative_schema_version_is_refused_before_anything_changes() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(DB_NAME);
    {
        let c = Connection::open(&file).unwrap();
        c.pragma_update(None, "journal_mode", "DELETE").unwrap();
        c.pragma_update(None, "user_version", -1).unwrap();
    }
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

    let err = Db::open(dir.path()).unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");

    assert_eq!(mode(&file), 0o644);
    let c = Connection::open(&file).unwrap();
    let journal: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(journal, "delete");
}

#[test]
fn panic_in_write_rolls_back_and_the_writer_stays_usable() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        db.blocking_write(|tx| {
            tx.execute("INSERT INTO settings(key, value) VALUES('interval_hours', '24')", [])?;
            panic!("boom");
            #[allow(unreachable_code)]
            Ok(())
        })
    }));
    assert!(outcome.is_err());
    let rows: i64 = db
        .blocking_read(|c| {
            Ok(
                c.query_row("SELECT count(*) FROM settings WHERE key='interval_hours'", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .unwrap();
    assert_eq!(rows, 0);
    db.blocking_write(|tx| {
        tx.execute("INSERT INTO settings(key, value) VALUES('interval_hours', '24')", [])?;
        Ok(())
    })
    .unwrap();
}

#[test]
fn panic_in_read_returns_the_connection() {
    const READERS: usize = 4;
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    // one panic per read connection: a leaked lease would lose a connection each time
    for _ in 0..READERS {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            db.blocking_read(|_| -> Result<(), StoreError> { panic!("boom") })
        }));
        assert!(outcome.is_err());
    }
    // all connections must be lendable at the same time: every closure waits until all READERS are inside
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(READERS));
    let (tx, rx) = std::sync::mpsc::channel();
    for _ in 0..READERS {
        let (db, barrier, tx) = (db.clone(), barrier.clone(), tx.clone());
        std::thread::spawn(move || {
            let out = db.blocking_read(|c| {
                barrier.wait();
                Ok(c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))?)
            });
            let _ = tx.send(out.is_ok());
        });
    }
    for _ in 0..READERS {
        let ok = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a read connection was lost: the readers did not all get one");
        assert!(ok);
    }
}

#[test]
fn prototype_import_runs_once() {
    let (dir, _file) = common::load_fixture("prototype");
    // only config.json matters: the fixture's database file (if any) is migrated by open
    let count = |db: &Db| -> (i64, i64) {
        db.blocking_read(|c| {
            Ok((
                c.query_row("SELECT count(*) FROM policies", [], |r| r.get(0))?,
                c.query_row("SELECT value FROM settings WHERE key='config_rev'", [], |r| {
                    r.get::<_, String>(0)
                })?
                .parse()
                .unwrap(),
            ))
        })
        .unwrap()
    };
    let db = Db::open(dir.path()).unwrap();
    let first = count(&db);
    assert!(first.0 > 0);
    db.close().unwrap();

    let db = Db::open(dir.path()).unwrap();
    assert_eq!(count(&db), first);
    assert!(
        !db.migration_report().notes.iter().any(|n| n.contains("config.json")),
        "{:?}",
        db.migration_report().notes
    );
}
