use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, backup::Backup};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::Duration,
};

const MAX_PRE_MIGRATE_BACKUPS: usize = 3;

const MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "initial",
        include_str!("../../src/server/db/migrations/0001_initial.sql"),
    ),
    (
        2,
        "push_targets",
        include_str!("../../src/server/db/migrations/0002_push_targets.sql"),
    ),
    (
        3,
        "caldav_sync",
        include_str!("../../src/server/db/migrations/0003_caldav_sync.sql"),
    ),
    (
        4,
        "record_version",
        include_str!("../../src/server/db/migrations/0004_record_version.sql"),
    ),
];

pub struct Database {
    conn: Mutex<Connection>,
    pub db_path: String,
    pub wal_mode: String,
}

fn is_memory_path(db_path: &str) -> bool {
    db_path == ":memory:" || db_path.starts_with("file::memory:")
}

fn chmod_600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn precreate_600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if !path.exists() {
            let _ = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn prune_old_backups(backup_dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return;
    };
    let mut files: Vec<(i64, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let rest = name.strip_prefix("pre-migrate-v")?.strip_suffix(".db")?;
            let ver = rest.parse::<i64>().ok()?;
            Some((ver, e.path()))
        })
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, stale) in files.into_iter().skip(keep) {
        let _ = fs::remove_file(stale);
    }
}

fn write_backup(conn: &Connection, db_path: &str, name: &str) -> rusqlite::Result<PathBuf> {
    let io_err = |e: std::io::Error| rusqlite::Error::ToSqlConversionFailure(Box::new(e));
    let backup_dir = Path::new(db_path)
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("backups");
    fs::create_dir_all(&backup_dir).map_err(io_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o700));
    }
    let tmp = backup_dir.join(format!("{name}.tmp"));
    let _ = fs::remove_file(&tmp);
    precreate_600(&tmp);
    let mut dst = Connection::open(&tmp)?;
    Backup::new(conn, &mut dst)?.run_to_completion(100, Duration::from_millis(5), None)?;
    drop(dst);
    fs::rename(&tmp, backup_dir.join(name)).map_err(io_err)?;
    Ok(backup_dir)
}

fn run_migrations(conn: &mut Connection, db_path: &str) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
           version INTEGER PRIMARY KEY,
           name TEXT NOT NULL,
           applied_at TEXT NOT NULL
         );",
    )?;

    let mut applied = HashSet::new();
    {
        let mut stmt = conn.prepare("SELECT version FROM schema_migrations")?;
        let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
        for r in rows {
            applied.insert(r?);
        }
    }

    let pending: Vec<_> = MIGRATIONS
        .iter()
        .copied()
        .filter(|(v, _, _)| !applied.contains(v))
        .collect();

    if pending.is_empty() {
        return Ok(());
    }

    if !is_memory_path(db_path) {
        let p = Path::new(db_path);
        if p.exists() && fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false) {
            let target_ver = pending[0].0;
            let backup_dir = write_backup(conn, db_path, &format!("pre-migrate-v{target_ver}.db"))?;
            prune_old_backups(&backup_dir, MAX_PRE_MIGRATE_BACKUPS);
        }
    }

    for (version, name, sql) in pending {
        conn.execute_batch("BEGIN EXCLUSIVE")?;
        let res = (|| -> rusqlite::Result<()> {
            let already: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM schema_migrations WHERE version = ?1",
                    rusqlite::params![version],
                    |r| r.get(0),
                )
                .optional()?;
            if already.is_none() {
                conn.execute_batch(sql)?;
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                    rusqlite::params![version, name, Utc::now().to_rfc3339()],
                )?;
            }
            conn.execute_batch("COMMIT")?;
            Ok(())
        })();
        if let Err(err) = res {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(err);
        }
    }

    Ok(())
}

impl Database {
    pub fn open(db_path: &str) -> rusqlite::Result<Self> {
        let is_file_db = !is_memory_path(db_path);
        if is_file_db {
            if let Some(parent) = Path::new(db_path).parent() {
                let _ = fs::create_dir_all(parent);
            }
            precreate_600(Path::new(db_path));
        }

        let mut conn = if db_path == ":memory:" {
            Connection::open_in_memory()?
        } else {
            Connection::open(db_path)?
        };

        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA cache_size = -8000;",
        )?;

        let wal_mode: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .unwrap_or_else(|_| "unknown".to_string());

        run_migrations(&mut conn, db_path)?;

        if is_file_db {
            chmod_600(Path::new(db_path));
            chmod_600(Path::new(&format!("{db_path}-wal")));
            chmod_600(Path::new(&format!("{db_path}-shm")));
        }

        Ok(Self {
            conn: Mutex::new(conn),
            db_path: db_path.to_string(),
            wal_mode,
        })
    }

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        match self.conn.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                let g = poisoned.into_inner();
                let _ = g.execute_batch("ROLLBACK");
                g
            }
        }
    }

    pub fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        let guard = self.lock_conn();
        f(&guard)
    }

    pub fn with_tx<T, E>(&self, f: impl FnOnce(&Connection) -> Result<T, E>) -> Result<T, E>
    where
        E: From<rusqlite::Error>,
    {
        let guard = self.lock_conn();
        guard.execute_batch("BEGIN IMMEDIATE")?;
        match f(&guard) {
            Ok(v) => {
                if let Err(err) = guard.execute_batch("COMMIT") {
                    let _ = guard.execute_batch("ROLLBACK");
                    return Err(err.into());
                }
                Ok(v)
            }
            Err(err) => {
                let _ = guard.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    pub fn schema_version(&self) -> i64 {
        self.with_conn(|c| {
            c.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0)
        })
    }

    pub fn checkpoint_passive(&self) {
        if is_memory_path(&self.db_path) {
            return;
        }
        self.with_conn(|c| {
            let _ = c.execute_batch("PRAGMA wal_checkpoint(PASSIVE)");
        });
    }

    pub fn snapshot(&self) {
        if is_memory_path(&self.db_path) {
            return;
        }
        if let Err(err) = self.with_conn(|c| write_backup(c, &self.db_path, "latest.db")) {
            eprintln!("[selfhosted] snapshot failed: {err}");
        }
    }

    pub fn checkpoint_truncate(&self) {
        if is_memory_path(&self.db_path) {
            return;
        }
        self.with_conn(|c| {
            let _ = c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
        });
    }
}

pub fn now_iso() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn clamp_pagination(limit: Option<i64>, offset: Option<i64>) -> (i64, i64) {
    let l = limit.unwrap_or(500).clamp(1, 1000);
    let o = offset.unwrap_or(0).max(0);
    (l, o)
}
