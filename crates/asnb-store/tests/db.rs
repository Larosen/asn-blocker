//! `Db`: file modes of everything it writes, and the read/write paths.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use asnb_store::{Db, StoreError, migrate};
use rusqlite::{Connection, OptionalExtension};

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
