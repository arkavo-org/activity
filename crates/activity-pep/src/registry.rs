//! Records which account owns each app key.

use activity_core::{app, note::MlDsa87NoteVerifier};
use rusqlite::{Connection, OptionalExtension, params};
use signed_note::NoteVerifier;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Why a key wasn't registered or looked up.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("producer IDs must be app- and 32 lowercase hex digits")]
    BadId,
    #[error("this producer ID is taken")]
    Taken,
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// App keys, and the private links to the accounts that own them.
pub struct Registry {
    db: Mutex<Connection>,
    app_keys: PathBuf,
}

impl Registry {
    /// Opens the database of links. Public keys go in `app_keys`, where the log reads them.
    ///
    /// # Errors
    ///
    /// Returns an error if the database or folder can't be opened or created.
    pub fn open(db: &Path, app_keys: &Path) -> Result<Self, RegistryError> {
        fs::create_dir_all(app_keys)?;
        // Only this user may read the links.
        let mut options = File::options();
        options.create(true).append(true).mode(0o600).open(db)?;
        let db = Connection::open(db)?;
        // Deleted links must not stay readable in the file.
        db.pragma_update(None, "secure_delete", true)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS producers (
                id TEXT PRIMARY KEY,
                account TEXT NOT NULL,
                month TEXT NOT NULL
            ) STRICT",
        )?;
        Ok(Self {
            db: Mutex::new(db),
            app_keys: app_keys.to_owned(),
        })
    }

    /// Links a new key to an account. Registering the same key again is safe.
    ///
    /// # Errors
    ///
    /// Returns an error if the producer ID was ever used for anything else.
    pub fn register(
        &self,
        account: &str,
        key: &MlDsa87NoteVerifier,
        now: i64,
    ) -> Result<(), RegistryError> {
        let id = key.name().as_str();
        if !app::is_producer_id(id) {
            return Err(RegistryError::BadId);
        }
        let file = self.app_keys.join(format!("{id}.vkey"));
        let vkey = key.to_vkey();
        let db = self.current_links(now)?;
        let owner: Option<String> = db
            .query_row("SELECT account FROM producers WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        if owner.as_deref() == Some(account) && fs::read_to_string(&file)? == vkey {
            return Ok(());
        }
        // The key must be safely stored before anything can be published with it.
        // Write and sync to a temp file first, then publish without overwriting via hard_link so
        // concurrent readers never observe an empty/partial file and failed writes leave no key.
        let tmp = self
            .app_keys
            .join(format!(".{id}.{}.tmp", std::process::id()));
        let publish = (|| -> io::Result<()> {
            let mut tmp_file = File::create(&tmp)?;
            tmp_file.write_all(vkey.as_bytes())?;
            tmp_file.sync_all()?;
            fs::hard_link(&tmp, &file)
        })();
        let _ = fs::remove_file(&tmp);
        publish.map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => RegistryError::Taken,
            _ => e.into(),
        })?;
        File::open(&self.app_keys)?.sync_all()?;
        db.execute(
            "INSERT INTO producers VALUES (?1, ?2, strftime('%Y-%m', ?3, 'unixepoch'))",
            params![id, account, now],
        )?;
        Ok(())
    }

    /// Whether the account may publish this producer's entry for the hour `time_bucket`.
    ///
    /// A key covers the month it was registered in. Entries can arrive up to 7 days after the month
    /// ends, and their hour can be at most an hour ahead of `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database can't be read.
    pub fn may_publish(
        &self,
        account: &str,
        producer: &str,
        time_bucket: i64,
        now: i64,
    ) -> Result<bool, RegistryError> {
        Ok(self.current_links(now)?.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM producers
                WHERE id = ?1 AND account = ?2
                AND month = strftime('%Y-%m', ?3, 'unixepoch')
                AND ?3 <= ?4 + 3600
            )",
            params![producer, account, time_bucket, now],
            |row| row.get(0),
        )?)
    }

    /// Deletes every link between the account and its keys. The public keys stay, because auditors
    /// need them to check old entries.
    ///
    /// # Errors
    ///
    /// Returns an error if the database can't be written.
    pub fn forget(&self, account: &str) -> Result<(), RegistryError> {
        self.db()
            .execute("DELETE FROM producers WHERE account = ?1", [account])?;
        Ok(())
    }

    /// The database, once links that can't be used any more have been deleted.
    fn current_links(&self, now: i64) -> Result<MutexGuard<'_, Connection>, RegistryError> {
        let db = self.db();
        db.execute(
            "DELETE FROM producers WHERE ?1 >= unixepoch(month || '-01', '+1 month', '+7 days')",
            [now],
        )?;
        Ok(db)
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use activity_core::note::MlDsa87NoteSigner;
    use signed_note::KeyName;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;
    use tempfile::{TempDir, tempdir};

    const APP: &str = "app-000102030405060708090a0b0c0d0e0f";
    const ACCOUNT: &str = "0f3c1f5e-aaaa-4bbb-8ccc-123456789abc";
    const DEC4: i64 = 1_796_342_400;
    const NOVEMBER: i64 = 1_796_079_600;
    const END_OF_DECEMBER: i64 = 1_798_758_000;
    const JAN8: i64 = 1_799_366_400;

    fn key(id: &str, seed: u8) -> MlDsa87NoteVerifier {
        MlDsa87NoteSigner::from_seed(KeyName::new(id.into()).unwrap(), &[seed; 32]).verifier()
    }

    fn registry(dir: &TempDir) -> (Registry, PathBuf) {
        let apps = dir.path().join("producers/apps");
        (Registry::open(&dir.path().join("db"), &apps).unwrap(), apps)
    }

    fn is_stored(dir: &TempDir) -> bool {
        let db = std::fs::read(dir.path().join("db")).unwrap();
        db.windows(ACCOUNT.len()).any(|w| w == ACCOUNT.as_bytes())
    }

    #[test]
    fn keys_last_one_month() {
        let dir = tempdir().unwrap();
        let (registry, _) = registry(&dir);
        registry.register("alice", &key(APP, 1), DEC4).unwrap();
        for (account, hour, now, expected) in [
            ("alice", DEC4, DEC4, true),
            ("bob", DEC4, DEC4, false),
            ("alice", NOVEMBER, DEC4, false),
            ("alice", DEC4 + 3600, DEC4, true),
            ("alice", DEC4 + 7200, DEC4, false),
            ("alice", END_OF_DECEMBER, JAN8 - 1, true),
            ("alice", END_OF_DECEMBER, JAN8, false),
        ] {
            let allowed = registry.may_publish(account, APP, hour, now).unwrap();
            assert_eq!(allowed, expected, "{account} {hour} {now}");
        }
        assert!(!registry.may_publish("alice", "other", DEC4, DEC4).unwrap());
    }

    #[test]
    fn retries_are_safe_but_ids_are_never_reused() {
        let dir = tempdir().unwrap();
        let (registry, apps) = registry(&dir);
        registry.register("alice", &key(APP, 1), DEC4).unwrap();
        registry.register("alice", &key(APP, 1), DEC4).unwrap();
        let taken = |result| matches!(result, Err(RegistryError::Taken));
        assert!(taken(registry.register("bob", &key(APP, 1), DEC4)));
        assert!(taken(registry.register("alice", &key(APP, 2), DEC4)));

        // The service stopped after saving the key but before linking it.
        let orphan = APP.replace("app-00", "app-ff");
        let vkey = key(&orphan, 1).to_vkey();
        std::fs::write(apps.join(format!("{orphan}.vkey")), vkey).unwrap();
        assert!(taken(registry.register("alice", &key(&orphan, 1), DEC4)));

        let result = registry.register("alice", &key("../evil", 1), DEC4);
        assert!(matches!(result, Err(RegistryError::BadId)));

        // No temporary files should remain after registration or conflict.
        let leftover_tmps = fs::read_dir(&apps)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!leftover_tmps);
    }

    #[test]
    fn expired_links_are_erased() {
        let dir = tempdir().unwrap();
        let (registry, _) = registry(&dir);
        registry.register(ACCOUNT, &key(APP, 1), DEC4).unwrap();
        registry
            .may_publish("bob", "other", JAN8, JAN8 - 1)
            .unwrap();
        assert!(is_stored(&dir));
        registry.may_publish("bob", "other", JAN8, JAN8).unwrap();
        assert!(!is_stored(&dir));
    }

    #[test]
    fn forget_erases_the_account() {
        let dir = tempdir().unwrap();
        let (registry, apps) = registry(&dir);
        registry.register(ACCOUNT, &key(APP, 1), DEC4).unwrap();
        assert!(is_stored(&dir));
        let mode = fs::metadata(dir.path().join("db")).unwrap().mode();
        assert_eq!(mode & 0o077, 0, "others can read the links");
        registry.forget(ACCOUNT).unwrap();
        assert!(!is_stored(&dir));
        assert!(!registry.may_publish(ACCOUNT, APP, DEC4, DEC4).unwrap());
        let again = registry.register(ACCOUNT, &key(APP, 1), DEC4);
        assert!(matches!(again, Err(RegistryError::Taken)));
        assert!(apps.join(format!("{APP}.vkey")).exists());
    }
}
