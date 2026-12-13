use std::path::Path;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use rusqlite::{params, Connection, OptionalExtension};

use crate::dht::{DhtRecord, RecordSource};
use crate::types::{DhtId, Error, PeerId, PrivacyLevel, RecordType, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageLimits {
    pub max_records: usize,
    pub max_total_bytes: usize,
    pub max_records_per_key: usize,
    pub max_bytes_per_key: usize,
    pub max_value_bytes: usize,
}

impl Default for StorageLimits {
    fn default() -> Self {
        Self {
            max_records: 4_096,
            max_total_bytes: 16 * 1024 * 1024,
            max_records_per_key: 16,
            max_bytes_per_key: 256 * 1024,
            // What a storage node admits: above what this release writes
            // (`tns::publication::MAX_VALUE_BYTES`, enforced in
            // `dht_publish`), so a later release can write up to this much
            // and today's nodes still store it. The wire's u16 length bounds
            // value plus envelope anyway.
            max_value_bytes: crate::tns::publication::READ_MAX_VALUE_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedRecord {
    pub key: [u8; 64],
    pub record_type: u8,
    pub sequence: u64,
    pub signer: [u8; 32],
    pub ttl_secs: u64,
    pub expires_at_unix: u64,
    /// Who handed us the record: `None` if this node minted it, else the
    /// link peer that delivered it. Persisted so a restarted node still knows
    /// which records are its own to republish.
    pub source: Option<[u8; 32]>,
    pub value: Vec<u8>,
    pub signature: Vec<u8>,
    pub signer_algo: u8,
    pub signer_pubkey: Vec<u8>,
    /// The record's signed extension block, encoded.
    pub ext: Vec<u8>,
}

impl PersistedRecord {
    /// The row for a stored record and who handed it to us. Lifetimes are
    /// kept on this node's own wall clock across restarts (nodes never
    /// compare clocks): `expires_at_unix` is now plus the remaining TTL, and
    /// `ttl_secs` that remaining TTL.
    pub fn from_stored(record: &DhtRecord, source: RecordSource) -> Option<Self> {
        if record.is_expired() {
            return None;
        }
        let ttl_secs = record.remaining_ttl().as_secs().max(1);
        Some(Self {
            key: *record.key.as_bytes(),
            record_type: record.record_type.as_u8(),
            sequence: record.sequence,
            signer: *record.signer.as_bytes(),
            ttl_secs,
            expires_at_unix: crate::dht::unix_secs().saturating_add(ttl_secs),
            source: match source {
                RecordSource::Local => None,
                RecordSource::Peer(p) => Some(*p.as_bytes()),
            },
            value: record.value.clone(),
            signature: record.signature.to_vec(),
            signer_algo: record.signer_algo,
            signer_pubkey: record.signer_pubkey.clone(),
            ext: record.ext.to_bytes(),
        })
    }

    /// Back to a live record with what is left of its TTL, or `None` if it
    /// has expired. Fails safe on a clock that can't be trusted: if the clock
    /// is now earlier than when the row was written (no RTC, reset), the
    /// downtime is unknown and the record is dropped; it never gets more than
    /// the TTL it had when written.
    pub fn into_stored(self) -> Option<(DhtRecord, RecordSource)> {
        let now = crate::dht::unix_secs();
        let written = self.expires_at_unix.saturating_sub(self.ttl_secs);
        if now < written || self.expires_at_unix <= now {
            return None;
        }
        let remaining = (self.expires_at_unix - now).min(self.ttl_secs);
        let source = match self.source {
            None => RecordSource::Local,
            Some(p) => RecordSource::Peer(PeerId(p)),
        };
        // Accepted once, so only a corrupt row fails here; drop it.
        let ext = tarnet_api::ext::Ext::decode_exact(&self.ext, &[]).ok()?;
        let record = DhtRecord {
            ext,
            key: DhtId(self.key),
            record_type: RecordType::from_u8(self.record_type),
            sequence: self.sequence,
            signer: PeerId(self.signer),
            signer_algo: self.signer_algo,
            signer_pubkey: self.signer_pubkey,
            value: self.value,
            expires: Instant::now() + Duration::from_secs(remaining),
            stored_at: Instant::now(),
            signature: self.signature,
        };
        Some((record, source))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedIdentity {
    pub label: String,
    pub scheme: u8,
    pub signing_key_material: Vec<u8>,
    pub kem_key_material: Vec<u8>,
    pub signing_algo: u8,
    pub kem_algo: u8,
    pub privacy: PrivacyLevel,
    pub outbound_hops: u8,
    pub is_default: bool,
}

impl PersistedIdentity {
    /// The row for an identity: its whole v2 key material in
    /// `signing_key_material` (`kem_key_material` stays empty; the static KEM
    /// key derives from the seed).
    pub fn from_keypair(
        label: &str,
        kp: &crate::identity::Keypair,
        privacy: PrivacyLevel,
        outbound_hops: u8,
        is_default: bool,
    ) -> Self {
        Self {
            label: label.to_string(),
            scheme: kp.scheme() as u8,
            signing_key_material: kp.to_full_bytes(),
            kem_key_material: Vec::new(),
            signing_algo: kp.identity.signing_algo() as u8,
            // Informational: the node's preferred KEM when saved.
            kem_algo: crate::suite::policy().preferred_kem().as_u8(),
            privacy,
            outbound_hops,
            is_default,
        }
    }
}

/// Pure write-through persistent storage.
///
/// Every mutation is a single atomic SQL statement — no transactions,
/// no dirty tracking, no periodic flush.
pub struct StateDb {
    conn: StdMutex<Connection>,
}

// Safety: rusqlite::Connection is Send but not Sync.
// We protect it with std::sync::Mutex, so StateDb is Send + Sync.
unsafe impl Sync for StateDb {}

/// Layout version stored in `PRAGMA user_version` (1 = wire v13; wire v12
/// databases are 0 and are upgraded on open). A later layout raises it and
/// migrates up from each older one; this release refuses a higher one.
const SCHEMA_VERSION: u32 = 1;

/// Replaced certificates kept per identity for republishing.
pub(crate) const MAX_REPLACED_CERTS: usize = 8;
/// Certificate floors persisted (about 90 bytes each).
pub(crate) const MAX_CERT_FLOORS: usize = 100_000;

impl StateDb {
    /// Open (or create) the database at `path`.
    /// Creates tables, enables WAL mode, sets busy timeout.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(Error::Io)?;
            }
        }

        let conn = Connection::open(path).map_err(sqlite_err)?;
        // Identity seeds live here: readable by this user only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
                log::warn!("restricting {} to this user failed: {e}", path.display());
            }
        }
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(sqlite_err)?;
        // A database a newer release laid out is refused untouched.
        let version: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(sqlite_err)?;
        if version > SCHEMA_VERSION {
            return Err(Error::Protocol(format!(
                "state.db has schema version {version}, newer than this release's {SCHEMA_VERSION}; \
                 run a newer tarnetd (the file is left untouched)"
            )));
        }
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(sqlite_err)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(sqlite_err)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(sqlite_err)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS metadata (
                 key TEXT PRIMARY KEY,
                 value INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS identities (
                 label TEXT PRIMARY KEY,
                 identity_scheme INTEGER NOT NULL,
                 signing_key_material BLOB NOT NULL,
                 kem_key_material BLOB NOT NULL,
                 signing_algo INTEGER NOT NULL,
                 kem_algo INTEGER NOT NULL,
                 privacy_type INTEGER NOT NULL,
                 privacy_param INTEGER NOT NULL,
                 outbound_hops INTEGER NOT NULL,
                 is_default INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS tns_labels (
                 identity TEXT NOT NULL DEFAULT '',
                 label TEXT NOT NULL,
                 publish INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (identity, label)
             );
             CREATE TABLE IF NOT EXISTS tns_records (
                 identity TEXT NOT NULL DEFAULT '',
                 label TEXT NOT NULL,
                 record BLOB NOT NULL,
                 FOREIGN KEY (identity, label) REFERENCES tns_labels(identity, label) ON DELETE CASCADE
             );
             CREATE TABLE IF NOT EXISTS pools (
                 name TEXT PRIMARY KEY,
                 kind INTEGER NOT NULL,
                 key BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS tns_tombstones (
                 sid BLOB NOT NULL,
                 label TEXT NOT NULL,
                 PRIMARY KEY (sid, label)
             );
             CREATE TABLE IF NOT EXISTS cert_floors (
                 sid BLOB PRIMARY KEY,
                 seq INTEGER NOT NULL,
                 cert_id BLOB NOT NULL,
                 revoked_below INTEGER NOT NULL,
                 updated INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS replaced_certs (
                 sid BLOB NOT NULL,
                 cert_id BLOB NOT NULL,
                 bytes BLOB NOT NULL,
                 PRIMARY KEY (sid, cert_id)
             );
             CREATE TABLE IF NOT EXISTS identity_holds (
                 sid BLOB PRIMARY KEY,
                 secs INTEGER NOT NULL
             );
             DROP TABLE IF EXISTS tns_zone_records;",
        )
        .map_err(sqlite_err)?;
        // Upgrades a wire v12 database (user_version 0) to this layout.
        ensure_dht_records_table(&conn).map_err(sqlite_err)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(sqlite_err)?;
        // Old roots exposed every record value to their storage nodes. Never
        // reload or republish that cache after the opaque-label wire break.
        conn.execute("DELETE FROM dht_records WHERE record_type = 3", [])
            .map_err(sqlite_err)?;

        Ok(Self {
            conn: StdMutex::new(conn),
        })
    }

    // ── Metadata ──

    pub(crate) fn set_tns_tombstone(
        &self,
        sid: &tarnet_api::types::ServiceId,
        label: &str,
        retired: bool,
    ) -> Result<()> {
        if retired {
            self.exec(
                "INSERT OR IGNORE INTO tns_tombstones(sid, label) VALUES(?1, ?2)",
                params![sid.as_bytes().as_slice(), label],
            )?;
        } else {
            self.exec(
                "DELETE FROM tns_tombstones WHERE sid = ?1 AND label = ?2",
                params![sid.as_bytes().as_slice(), label],
            )?;
        }
        Ok(())
    }

    /// Keep a certificate identity `sid` replaced, to republish it at
    /// `cert_archive_key`. The newest [`MAX_REPLACED_CERTS`] are kept.
    pub(crate) fn save_replaced_cert(&self, sid: &tarnet_api::types::ServiceId, bytes: &[u8]) -> Result<()> {
        let id = tarnet_api::cert::cert_id(bytes);
        let conn = self.lock()?;
        exec_on(
            &conn,
            "INSERT OR IGNORE INTO replaced_certs(sid, cert_id, bytes) VALUES(?1, ?2, ?3)",
            params![sid.as_bytes().as_slice(), id.as_slice(), bytes],
        )?;
        exec_on(
            &conn,
            "DELETE FROM replaced_certs WHERE sid = ?1 AND rowid NOT IN
                 (SELECT rowid FROM replaced_certs WHERE sid = ?1 ORDER BY rowid DESC LIMIT ?2)",
            params![sid.as_bytes().as_slice(), MAX_REPLACED_CERTS as i64],
        )?;
        Ok(())
    }

    /// Persist certificate floors (sequence and revocation), raising any
    /// already stored. The most recently updated [`MAX_CERT_FLOORS`] are
    /// kept.
    pub(crate) fn save_cert_floors(&self, rows: &[crate::identity::certs::FloorRow]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(sqlite_err)?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO cert_floors(sid, seq, cert_id, revoked_below, updated)
                     VALUES(?1, ?2, ?3, ?4, (SELECT COALESCE(MAX(updated), 0) + 1 FROM cert_floors))
                     ON CONFLICT(sid) DO UPDATE SET
                         cert_id = CASE WHEN excluded.seq > seq THEN excluded.cert_id ELSE cert_id END,
                         seq = MAX(seq, excluded.seq),
                         revoked_below = MAX(revoked_below, excluded.revoked_below),
                         updated = excluded.updated",
                )
                .map_err(sqlite_err)?;
            for r in rows {
                stmt.execute(params![
                    r.sid.as_bytes().as_slice(),
                    r.seq.min(i64::MAX as u64) as i64,
                    r.cert_id.as_slice(),
                    r.revoked_below.min(i64::MAX as u64) as i64
                ])
                .map_err(sqlite_err)?;
            }
        }
        exec_on(
            &tx,
            "DELETE FROM cert_floors WHERE sid NOT IN
                 (SELECT sid FROM cert_floors ORDER BY updated DESC LIMIT ?1)",
            params![MAX_CERT_FLOORS as i64],
        )?;
        tx.commit().map_err(sqlite_err)
    }

    /// Persisted certificate floors, most recently updated first.
    pub(crate) fn cert_floors(&self) -> Result<Vec<crate::identity::certs::FloorRow>> {
        let rows = self.query_all(
            "SELECT sid, seq, cert_id, revoked_below FROM cert_floors ORDER BY updated DESC",
            [],
            |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?, row.get::<_, Vec<u8>>(2)?, row.get::<_, i64>(3)?))
            },
        )?;
        let mut out = Vec::new();
        for (sid, seq, id, revoked) in rows {
            // Skip a corrupt row rather than fail startup.
            let (Ok(sid), Ok(cert_id)) = (<[u8; 32]>::try_from(sid), <[u8; 32]>::try_from(id)) else {
                continue;
            };
            out.push(crate::identity::certs::FloorRow {
                sid: tarnet_api::types::ServiceId(sid),
                seq: seq as u64,
                cert_id,
                revoked_below: revoked as u64,
            });
        }
        Ok(out)
    }

    /// Certificates identity `sid` replaced, oldest first.
    pub(crate) fn replaced_certs(&self, sid: &tarnet_api::types::ServiceId) -> Result<Vec<Vec<u8>>> {
        self.query_all(
            "SELECT bytes FROM replaced_certs WHERE sid = ?1 ORDER BY rowid",
            params![sid.as_bytes().as_slice()],
            |row| row.get(0),
        )
    }

    pub(crate) fn tns_tombstones(&self, sid: &tarnet_api::types::ServiceId) -> Result<Vec<String>> {
        self.query_all(
            "SELECT label FROM tns_tombstones WHERE sid = ?1",
            params![sid.as_bytes().as_slice()],
            |row| row.get(0),
        )
    }

    /// Delete everything filed under identity `sid`: its TNS labels and
    /// records (filed under its base32 ServiceId) and its tombstones.
    pub fn delete_identity_state(&self, sid: &tarnet_api::types::ServiceId) -> Result<()> {
        let key = tarnet_api::types::encode_base32(sid.as_bytes());
        let conn = self.lock()?;
        exec_on(&conn, "DELETE FROM tns_records WHERE identity = ?1", params![key])?;
        exec_on(&conn, "DELETE FROM tns_labels WHERE identity = ?1", params![key])?;
        exec_on(&conn, "DELETE FROM tns_tombstones WHERE sid = ?1", params![sid.as_bytes().as_slice()])?;
        exec_on(&conn, "DELETE FROM replaced_certs WHERE sid = ?1", params![sid.as_bytes().as_slice()])?;
        // The in-memory floor stays (it guards verification); the disk keeps
        // no trace of a deleted identity.
        exec_on(&conn, "DELETE FROM cert_floors WHERE sid = ?1", params![sid.as_bytes().as_slice()])?;
        exec_on(&conn, "DELETE FROM identity_holds WHERE sid = ?1", params![sid.as_bytes().as_slice()])?;
        Ok(())
    }

    /// Set (or with `None`, clear back to the default) how long an
    /// identity's circuits ask relays to hold them for repair.
    pub fn save_identity_hold(&self, sid: &tarnet_api::types::ServiceId, secs: Option<u32>) -> Result<()> {
        match secs {
            Some(secs) => self.exec(
                "INSERT INTO identity_holds (sid, secs) VALUES (?1, ?2)
                 ON CONFLICT(sid) DO UPDATE SET secs = excluded.secs",
                params![sid.as_bytes().as_slice(), secs as i64],
            )?,
            None => self.exec("DELETE FROM identity_holds WHERE sid = ?1", params![sid.as_bytes().as_slice()])?,
        };
        Ok(())
    }

    /// Every identity's hold time that differs from the default.
    pub fn load_identity_holds(&self) -> Result<Vec<(tarnet_api::types::ServiceId, u32)>> {
        let rows = self.query_all("SELECT sid, secs FROM identity_holds", [], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
        })?;
        Ok(rows
            .into_iter()
            .filter_map(|(sid, secs)| {
                let sid: [u8; 32] = sid.try_into().ok()?;
                Some((tarnet_api::types::ServiceId(sid), secs.clamp(0, u32::MAX as i64) as u32))
            })
            .collect())
    }

    /// Startup sweep: delete identity-bound rows whose identity no longer
    /// exists (a crash mid-delete, or a write path that missed a check), and
    /// this node's own signed records whose signer is gone. `live` are the
    /// identities held; `own_signers` the DHT signers that are this node's
    /// (the node key and every live identity). Returns rows deleted.
    pub fn sweep_orphans(
        &self,
        live: &[tarnet_api::types::ServiceId],
        own_signers: &[PeerId],
    ) -> Result<usize> {
        let keys: std::collections::HashSet<String> =
            live.iter().map(|s| tarnet_api::types::encode_base32(s.as_bytes())).collect();
        let sids: std::collections::HashSet<[u8; 32]> = live.iter().map(|s| s.0).collect();
        let signers: std::collections::HashSet<[u8; 32]> = own_signers.iter().map(|p| p.0).collect();
        let conn = self.lock()?;
        let mut deleted = 0;
        // Labels: "" files the default identity's (it can't be deleted).
        let label_keys: Vec<String> =
            query_rows(&conn, "SELECT DISTINCT identity FROM tns_labels", [], |row| row.get(0))?;
        for key in label_keys.iter().filter(|k| !k.is_empty() && !keys.contains(*k)) {
            exec_on(&conn, "DELETE FROM tns_records WHERE identity = ?1", params![key])?;
            deleted += exec_on(&conn, "DELETE FROM tns_labels WHERE identity = ?1", params![key])?;
        }
        let tomb_sids: Vec<Vec<u8>> =
            query_rows(&conn, "SELECT DISTINCT sid FROM tns_tombstones", [], |row| row.get(0))?;
        for sid in tomb_sids.iter().filter(|s| <[u8; 32]>::try_from(s.as_slice()).map_or(true, |a| !sids.contains(&a))) {
            deleted += exec_on(&conn, "DELETE FROM tns_tombstones WHERE sid = ?1", params![sid])?;
        }
        let archived_sids: Vec<Vec<u8>> =
            query_rows(&conn, "SELECT DISTINCT sid FROM replaced_certs", [], |row| row.get(0))?;
        for sid in archived_sids.iter().filter(|s| <[u8; 32]>::try_from(s.as_slice()).map_or(true, |a| !sids.contains(&a))) {
            deleted += exec_on(&conn, "DELETE FROM replaced_certs WHERE sid = ?1", params![sid])?;
        }
        let hold_sids: Vec<Vec<u8>> =
            query_rows(&conn, "SELECT sid FROM identity_holds", [], |row| row.get(0))?;
        for sid in hold_sids.iter().filter(|s| <[u8; 32]>::try_from(s.as_slice()).map_or(true, |a| !sids.contains(&a))) {
            deleted += exec_on(&conn, "DELETE FROM identity_holds WHERE sid = ?1", params![sid])?;
        }
        // Own signed records (not replicas, not unsigned content, not the
        // disposable-key TNS and pool candidates, which expire in minutes).
        let own_rows: Vec<(Vec<u8>, Vec<u8>, i64)> = query_rows(
            &conn,
            "SELECT key, signer, record_type FROM dht_records WHERE source IS NULL",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        for (key, signer, record_type) in own_rows {
            let identity_bound = matches!(
                RecordType::from_u8(record_type as u8),
                RecordType::SignedContent | RecordType::ZoneKey | RecordType::Hello
            );
            let gone = <[u8; 32]>::try_from(signer.as_slice()).map_or(true, |s| !signers.contains(&s));
            if identity_bound && gone {
                deleted += exec_on(&conn, "DELETE FROM dht_records WHERE key = ?1 AND signer = ?2", params![key, signer])?;
            }
        }
        Ok(deleted)
    }

    /// Every table in the database, for the schema registry test.
    #[cfg(test)]
    pub fn table_names(&self) -> Vec<String> {
        let conn = self.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap();
        stmt.query_map([], |row| row.get(0)).unwrap().map(|r| r.unwrap()).collect()
    }

    pub fn get_metadata(&self, key: &str) -> Result<Option<u64>> {
        let conn = self.lock()?;
        query_opt(&conn, "SELECT value FROM metadata WHERE key = ?1", params![key], |row| {
            row.get::<_, u64>(0)
        })
    }

    pub fn set_metadata(&self, key: &str, value: u64) -> Result<()> {
        self.exec(
            "INSERT INTO metadata(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    // ── Identities ──

    pub fn load_identities(&self) -> Result<Vec<PersistedIdentity>> {
        self.query_all(
            "SELECT label, identity_scheme, signing_key_material, kem_key_material,
                    signing_algo, kem_algo, privacy_type, privacy_param,
                    outbound_hops, is_default
             FROM identities ORDER BY label ASC",
            [],
            |row| {
                let privacy_type: u8 = row.get(6)?;
                let privacy_param: u8 = row.get(7)?;
                let privacy = match privacy_type {
                    0 => PrivacyLevel::Public,
                    1 => PrivacyLevel::Hidden {
                        intro_points: privacy_param,
                    },
                    // A level a newer release wrote: fail closed.
                    other => {
                        log::warn!("identity has unknown privacy type {other}; treating it as hidden");
                        PrivacyLevel::Hidden {
                            intro_points: privacy_param.max(1),
                        }
                    }
                };
                Ok(PersistedIdentity {
                    label: row.get(0)?,
                    scheme: row.get(1)?,
                    signing_key_material: row.get(2)?,
                    kem_key_material: row.get(3)?,
                    signing_algo: row.get(4)?,
                    kem_algo: row.get(5)?,
                    privacy,
                    outbound_hops: row.get(8)?,
                    is_default: row.get(9)?,
                })
            },
        )
    }

    pub fn save_identity(&self, id: &PersistedIdentity) -> Result<()> {
        let (privacy_type, privacy_param): (u8, u8) = match id.privacy {
            PrivacyLevel::Public => (0, 0),
            PrivacyLevel::Hidden { intro_points } => (1, intro_points),
        };
        self.exec(
            "INSERT INTO identities(label, identity_scheme, signing_key_material, kem_key_material,
                                    signing_algo, kem_algo, privacy_type, privacy_param,
                                    outbound_hops, is_default)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(label) DO UPDATE SET
                 identity_scheme = excluded.identity_scheme,
                 signing_key_material = excluded.signing_key_material,
                 kem_key_material = excluded.kem_key_material,
                 signing_algo = excluded.signing_algo,
                 kem_algo = excluded.kem_algo,
                 privacy_type = excluded.privacy_type,
                 privacy_param = excluded.privacy_param,
                 outbound_hops = excluded.outbound_hops,
                 is_default = excluded.is_default",
            params![
                id.label,
                id.scheme,
                &id.signing_key_material,
                &id.kem_key_material,
                id.signing_algo,
                id.kem_algo,
                privacy_type,
                privacy_param,
                id.outbound_hops,
                id.is_default,
            ],
        )?;
        Ok(())
    }

    pub fn delete_identity(&self, label: &str) -> Result<()> {
        self.exec("DELETE FROM identities WHERE label = ?1", params![label])?;
        Ok(())
    }

    // ── Pools (virtual cluster membership) ──

    /// Load all joined pools as (name, kind_tag, key_blob). kind_tag 0 = Closed.
    pub fn load_pools(&self) -> Result<Vec<(String, u8, Vec<u8>)>> {
        self.query_all("SELECT name, kind, key FROM pools", [], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)? as u8,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
    }

    pub fn save_pool(&self, name: &str, kind: u8, key: &[u8]) -> Result<()> {
        self.exec(
            "INSERT INTO pools(name, kind, key) VALUES(?1, ?2, ?3)
             ON CONFLICT(name) DO UPDATE SET kind = excluded.kind, key = excluded.key",
            params![name, kind as i64, key],
        )?;
        Ok(())
    }

    pub fn delete_pool(&self, name: &str) -> Result<()> {
        self.exec("DELETE FROM pools WHERE name = ?1", params![name])?;
        Ok(())
    }

    // ── DHT Records ──

    pub fn load_dht_records(&self) -> Result<Vec<PersistedRecord>> {
        self.query_all(
            "SELECT key, signer, record_type, sequence, ttl_secs, expires_at_unix, source,
                    value, signature, signer_algo, signer_pubkey, ext
             FROM dht_records
             WHERE expires_at_unix > ?1",
            params![crate::dht::unix_secs()],
            |row| {
                Ok(PersistedRecord {
                    key: vec_to_array::<64>(row.get::<_, Vec<u8>>(0)?)?,
                    signer: vec_to_array::<32>(row.get::<_, Vec<u8>>(1)?)?,
                    record_type: row.get(2)?,
                    sequence: row.get(3)?,
                    ttl_secs: row.get(4)?,
                    expires_at_unix: row.get(5)?,
                    source: row
                        .get::<_, Option<Vec<u8>>>(6)?
                        .map(vec_to_array::<32>)
                        .transpose()?,
                    value: row.get(7)?,
                    signature: row.get(8)?,
                    signer_algo: row.get(9)?,
                    signer_pubkey: row.get(10)?,
                    ext: row.get(11)?,
                })
            },
        )
    }

    /// Write a record's row, replacing whatever its signer had at its key.
    pub fn upsert_dht_record(&self, record: &PersistedRecord) -> Result<()> {
        self.exec(
            "INSERT OR REPLACE INTO dht_records(key, signer, record_type, sequence, ttl_secs,
                                                expires_at_unix, source, value, signature,
                                                signer_algo, signer_pubkey, ext)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                &record.key[..],
                &record.signer[..],
                record.record_type,
                record.sequence,
                record.ttl_secs,
                record.expires_at_unix,
                record.source.as_ref().map(|p| &p[..]),
                &record.value,
                &record.signature,
                record.signer_algo,
                &record.signer_pubkey,
                &record.ext,
            ],
        )?;
        Ok(())
    }

    /// Delete the row of a record the store no longer holds.
    pub fn delete_dht_record(&self, key: &[u8; 64], signer: &[u8; 32]) -> Result<()> {
        self.exec(
            "DELETE FROM dht_records WHERE key = ?1 AND signer = ?2",
            params![&key[..], &signer[..]],
        )?;
        Ok(())
    }

    pub fn delete_expired_dht_records(&self) -> Result<()> {
        self.exec(
            "DELETE FROM dht_records WHERE expires_at_unix <= ?1",
            params![crate::dht::unix_secs()],
        )?;
        Ok(())
    }

    // ── Labels (TNS local store) ──

    pub fn label_set(
        &self,
        identity: &str,
        label: &str,
        records: &[Vec<u8>],
        publish: bool,
    ) -> Result<()> {
        let conn = self.lock()?;
        conn.execute_batch("BEGIN").map_err(sqlite_err)?;
        let result = (|| {
            exec_on(
                &conn,
                "INSERT INTO tns_labels(identity, label, publish) VALUES(?1, ?2, ?3)
                 ON CONFLICT(identity, label) DO UPDATE SET publish = excluded.publish",
                params![identity, label, publish as i32],
            )?;
            exec_on(
                &conn,
                "DELETE FROM tns_records WHERE identity = ?1 AND label = ?2",
                params![identity, label],
            )?;
            let mut ins = conn
                .prepare_cached(
                    "INSERT INTO tns_records(identity, label, record) VALUES(?1, ?2, ?3)",
                )
                .map_err(sqlite_err)?;
            for rec_bytes in records {
                ins.execute(params![identity, label, rec_bytes])
                    .map_err(sqlite_err)?;
            }
            Ok(())
        })();
        if result.is_ok() {
            conn.execute_batch("COMMIT").map_err(sqlite_err)?;
        } else {
            let _ = conn.execute_batch("ROLLBACK");
        }
        result
    }

    pub fn label_get(&self, identity: &str, label: &str) -> Result<Option<(Vec<Vec<u8>>, bool)>> {
        let conn = self.lock()?;
        let publish = query_opt(
            &conn,
            "SELECT publish FROM tns_labels WHERE identity = ?1 AND label = ?2",
            params![identity, label],
            |row| Ok(row.get::<_, i32>(0)? != 0),
        )?;
        let Some(publish) = publish else {
            return Ok(None);
        };
        let records = query_rows(
            &conn,
            "SELECT record FROM tns_records WHERE identity = ?1 AND label = ?2",
            params![identity, label],
            |row| row.get::<_, Vec<u8>>(0),
        )?;
        Ok(Some((records, publish)))
    }

    pub fn label_remove(&self, identity: &str, label: &str) -> Result<()> {
        self.exec(
            "DELETE FROM tns_labels WHERE identity = ?1 AND label = ?2",
            params![identity, label],
        )?;
        Ok(())
    }

    pub fn label_list(&self, identity: &str) -> Result<Vec<(String, Vec<Vec<u8>>, bool)>> {
        let rows = self.query_all(
            "SELECT l.label, l.publish, r.record
             FROM tns_labels l
             LEFT JOIN tns_records r ON r.identity = l.identity AND r.label = l.label
             WHERE l.identity = ?1
             ORDER BY l.label",
            params![identity],
            |row| {
                let label: String = row.get(0)?;
                let publish: i32 = row.get(1)?;
                let record: Option<Vec<u8>> = row.get(2)?;
                Ok((label, publish != 0, record))
            },
        )?;

        let mut result: Vec<(String, Vec<Vec<u8>>, bool)> = Vec::new();
        for (label, publish, record) in rows {
            if let Some(last) = result.last_mut().filter(|(l, _, _)| l == &label) {
                if let Some(rec) = record {
                    last.1.push(rec);
                }
            } else {
                let records = record.map_or_else(Vec::new, |r| vec![r]);
                result.push((label, records, publish));
            }
        }
        Ok(result)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|e| Error::Protocol(format!("state db lock: {}", e)))
    }

    /// Run one statement; returns the rows it changed.
    fn exec(&self, sql: &str, params: impl rusqlite::Params) -> Result<usize> {
        exec_on(&*self.lock()?, sql, params)
    }

    /// Run one query and collect every row through `f`.
    fn query_all<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        f: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>> {
        query_rows(&*self.lock()?, sql, params, f)
    }

    /// Expose the inner connection for test assertions.
    #[cfg(test)]
    pub fn lock_for_test(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }
}

fn sqlite_err(err: rusqlite::Error) -> Error {
    Error::Protocol(format!("sqlite error: {}", err))
}

fn exec_on(conn: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<usize> {
    conn.prepare_cached(sql)
        .map_err(sqlite_err)?
        .execute(params)
        .map_err(sqlite_err)
}

fn query_rows<T>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    f: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut stmt = conn.prepare_cached(sql).map_err(sqlite_err)?;
    let rows = stmt.query_map(params, f).map_err(sqlite_err)?;
    let out = rows.collect::<rusqlite::Result<Vec<_>>>().map_err(sqlite_err);
    out
}

fn query_opt<T>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    f: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Option<T>> {
    conn.prepare_cached(sql)
        .map_err(sqlite_err)?
        .query_row(params, f)
        .optional()
        .map_err(sqlite_err)
}

/// A unique temp path for a test database.
#[cfg(test)]
pub(crate) fn temp_db_path(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("tarnet-{}-{}.sqlite3", tag, nanos))
}

/// Columns of `dht_records`, in order.
const DHT_RECORD_COLUMNS: [&str; 12] = [
    "key",
    "signer",
    "record_type",
    "sequence",
    "ttl_secs",
    "expires_at_unix",
    "source",
    "value",
    "signature",
    "signer_algo",
    "signer_pubkey",
    "ext",
];

/// Create `dht_records`, or recreate it if its columns differ. The table is a
/// cache of records their owners republish, so a layout change drops it
/// rather than migrating it. One row per (key, signer): every record type
/// keeps at most one version per signer at a key, and unsigned content (zero
/// signer) is self-certifying, one valid blob per key.
fn ensure_dht_records_table(conn: &Connection) -> rusqlite::Result<()> {
    let columns: Vec<String> = conn
        .prepare("PRAGMA table_info(dht_records)")?
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    // A layout change keeps the rows: this node's own records (source NULL)
    // live only here. Columns a later layout adds must have defaults so old
    // rows carry over; if they can't, the old table is dropped as before.
    let migrate = !columns.is_empty() && columns.iter().map(String::as_str).ne(DHT_RECORD_COLUMNS);
    if migrate {
        conn.execute_batch("ALTER TABLE dht_records RENAME TO dht_records_old")?;
    }
    create_dht_records_table(conn)?;
    if migrate {
        let common: Vec<&str> = DHT_RECORD_COLUMNS
            .iter()
            .copied()
            .filter(|c| columns.iter().any(|o| o == c))
            .collect();
        let list = common.join(", ");
        if conn
            .execute_batch(&format!(
                "INSERT OR IGNORE INTO dht_records ({list}) SELECT {list} FROM dht_records_old"
            ))
            .is_err()
        {
            log::warn!("dht_records layout changed and old rows couldn't be kept");
        }
        conn.execute_batch("DROP TABLE dht_records_old")?;
    }
    Ok(())
}

/// Create `dht_records`. One row per (key, signer): every record type keeps
/// at most one version per signer at a key, and unsigned content (zero
/// signer) is self-certifying, one valid blob per key.
fn create_dht_records_table(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS dht_records (
             key BLOB NOT NULL,
             signer BLOB NOT NULL,
             record_type INTEGER NOT NULL,
             sequence INTEGER NOT NULL,
             ttl_secs INTEGER NOT NULL,
             expires_at_unix INTEGER NOT NULL,
             source BLOB,
             value BLOB NOT NULL,
             signature BLOB NOT NULL,
             signer_algo INTEGER NOT NULL,
             signer_pubkey BLOB NOT NULL,
             ext BLOB NOT NULL DEFAULT X'00',
             PRIMARY KEY (key, signer)
         );",
    )
}

fn vec_to_array<const N: usize>(value: Vec<u8>) -> rusqlite::Result<[u8; N]> {
    if value.len() != N {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            value.len(),
            rusqlite::types::Type::Blob,
            format!("expected {} bytes, got {}", N, value.len()).into(),
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&value);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_db_roundtrip() {
        let path = temp_db_path("db-roundtrip");
        let db = StateDb::open(&path).unwrap();

        // Metadata
        db.set_metadata("hello_sequence", 7).unwrap();
        db.set_metadata("signed_content_sequence", 11).unwrap();
        assert_eq!(db.get_metadata("hello_sequence").unwrap(), Some(7));
        assert_eq!(
            db.get_metadata("signed_content_sequence").unwrap(),
            Some(11)
        );

        // Identity
        let id = PersistedIdentity {
            label: "default".to_string(),
            scheme: 1,
            signing_key_material: vec![0xAB; 32],
            kem_key_material: vec![],
            signing_algo: 1,
            kem_algo: 1,
            privacy: PrivacyLevel::Public,
            outbound_hops: 1,
            is_default: true,
        };
        db.save_identity(&id).unwrap();
        let loaded_ids = db.load_identities().unwrap();
        assert_eq!(loaded_ids.len(), 1);
        assert_eq!(loaded_ids[0], id);

        // DHT record
        let record = PersistedRecord {
            ext: vec![0],
            key: [1u8; 64],
            record_type: RecordType::SignedContent.as_u8(),
            sequence: 3,
            signer: [2u8; 32],
            ttl_secs: 42,
            expires_at_unix: crate::dht::unix_secs() + 42,
            source: None,
            value: b"value".to_vec(),
            signature: vec![3u8; 64],
            signer_algo: 1,
            signer_pubkey: vec![4u8; 32],
        };
        db.upsert_dht_record(&record).unwrap();
        let loaded_records = db.load_dht_records().unwrap();
        assert_eq!(loaded_records.len(), 1);
        assert_eq!(loaded_records[0], record);

        // Labels
        let zone_rec = vec![1u8, 0x42, 0x42, 0x42]; // dummy record blob
        db.label_set("", "alice", &[zone_rec.clone()], false)
            .unwrap();
        let result = db.label_get("", "alice").unwrap();
        assert!(result.is_some());
        let (blobs, publish) = result.unwrap();
        assert_eq!(blobs, vec![zone_rec]);
        assert!(!publish);
        let list = db.label_list("").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, "alice");
        db.label_remove("", "alice").unwrap();
        assert!(db.label_get("", "alice").unwrap().is_none());

        cleanup(&path);
    }

    #[test]
    fn dht_record_upsert() {
        let path = temp_db_path("dht-upsert");
        let db = StateDb::open(&path).unwrap();

        let record = PersistedRecord {
            ext: vec![0],
            key: [1u8; 64],
            record_type: 1,
            sequence: 1,
            signer: [2u8; 32],
            ttl_secs: 100,
            expires_at_unix: crate::dht::unix_secs() + 100,
            source: None,
            value: b"v1".to_vec(),
            signature: vec![0; 64],
            signer_algo: 1,
            signer_pubkey: vec![0; 32],
        };
        db.upsert_dht_record(&record).unwrap();

        // Upsert same key+signer with new sequence
        let updated = PersistedRecord {
            sequence: 2,
            value: b"v2".to_vec(),
            ..record.clone()
        };
        db.upsert_dht_record(&updated).unwrap();
        let loaded = db.load_dht_records().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].sequence, 2);
        assert_eq!(loaded[0].value, b"v2");

        // Delete
        db.delete_dht_record(&record.key, &record.signer).unwrap();
        assert!(db.load_dht_records().unwrap().is_empty());

        cleanup(&path);
    }

    #[test]
    fn dht_content_records_are_one_per_key() {
        let path = temp_db_path("dht-content-candidates");
        let db = StateDb::open(&path).unwrap();
        let key = [9u8; 64];
        let signer = [0u8; 32];

        for (seq, value) in [(0u64, b"first".to_vec()), (0u64, b"second".to_vec())] {
            let record = PersistedRecord {
                ext: vec![0],
                key,
                record_type: RecordType::Content.as_u8(),
                sequence: seq,
                signer,
                ttl_secs: 100,
                expires_at_unix: crate::dht::unix_secs() + 100,
                source: None,
                value,
                signature: Vec::new(),
                signer_algo: 0,
                signer_pubkey: Vec::new(),
            };
            db.upsert_dht_record(&record).unwrap();
        }

        // One row per (key, signer): content is self-certifying, one valid
        // blob per key, so a second blob replaces the row.
        let loaded = db.load_dht_records().unwrap();
        assert_eq!(loaded.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn dht_expired_records_not_loaded() {
        let path = temp_db_path("dht-expired");
        let db = StateDb::open(&path).unwrap();
        let key = [7u8; 64];
        let signer = [8u8; 32];
        let record = PersistedRecord {
            ext: vec![0],
            key,
            record_type: RecordType::Content.as_u8(),
            sequence: 0,
            signer,
            ttl_secs: 1,
            expires_at_unix: crate::dht::unix_secs().saturating_sub(1),
            source: None,
            value: b"expired".to_vec(),
            signature: Vec::new(),
            signer_algo: 0,
            signer_pubkey: Vec::new(),
        };
        db.upsert_dht_record(&record).unwrap();

        assert!(db.load_dht_records().unwrap().is_empty());
        db.delete_expired_dht_records().unwrap();
        assert!(db.load_dht_records().unwrap().is_empty());
        cleanup(&path);
    }

    #[test]
    fn identity_upsert() {
        let path = temp_db_path("id-upsert");
        let db = StateDb::open(&path).unwrap();

        let id = PersistedIdentity {
            label: "test".to_string(),
            scheme: 1,
            signing_key_material: vec![0x01; 32],
            kem_key_material: vec![],
            signing_algo: 1,
            kem_algo: 1,
            privacy: PrivacyLevel::Public,
            outbound_hops: 1,
            is_default: false,
        };
        db.save_identity(&id).unwrap();

        // Update privacy
        let updated = PersistedIdentity {
            privacy: PrivacyLevel::Hidden { intro_points: 3 },
            ..id.clone()
        };
        db.save_identity(&updated).unwrap();
        let loaded = db.load_identities().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].privacy, PrivacyLevel::Hidden { intro_points: 3 });

        // Delete
        db.delete_identity("test").unwrap();
        assert!(db.load_identities().unwrap().is_empty());

        cleanup(&path);
    }

    #[test]
    fn persisted_record_signature_verifies() {
        use crate::identity::{self, peer_id_from_signing_pubkey, Keypair};
        use crate::wire::DhtPutMsg;
        use tarnet_api::types::SigningAlgo;

        let kp = Keypair::generate();
        let peer_id = kp.peer_id();
        let signer = peer_id;
        let key = [0xABu8; 64];
        let value = b"hello-record-value".to_vec();

        let mut put = DhtPutMsg {
            ext: Default::default(),
            key,
            record_type: RecordType::Hello,
            sequence: 1,
            signer,
            ttl: 600,
            value: value.clone(),
            signature: Vec::new(),
            signer_algo: kp.identity.signing_algo() as u8,
            signer_pubkey: kp.identity.signing.signing_pubkey_bytes(),
            walk: Default::default(),
        };
        put.signature = kp.sign(&put.signable_bytes());

        assert!(identity::verify_peer(
            identity::SignedBy::Peer(&put.signer),
            Some(put.signer_algo),
            &put.signer_pubkey,
            &put.signable_bytes(),
            &put.signature
        ));

        let record = DhtRecord {
            ext: Default::default(),
            key: crate::types::DhtId(key),
            record_type: RecordType::Hello,
            sequence: 1,
            signer,
            signer_algo: put.signer_algo,
            signer_pubkey: put.signer_pubkey.clone(),
            value: value.clone(),
            expires: crate::dht::expires_in(Duration::from_secs(600)),
            stored_at: Instant::now(),
            signature: put.signature.clone(),
        };
        let persisted = PersistedRecord::from_stored(&record, RecordSource::Local).unwrap();
        let path = temp_db_path("sig-verify");
        let db = StateDb::open(&path).unwrap();
        db.upsert_dht_record(&persisted).unwrap();

        let loaded_records = db.load_dht_records().unwrap();
        let loaded = loaded_records[0].clone().into_stored().unwrap().0;

        let forwarded_put = DhtPutMsg {
            ext: Default::default(),
            key: *loaded.key.as_bytes(),
            record_type: loaded.record_type,
            sequence: loaded.sequence,
            signer: loaded.signer,
            ttl: loaded.remaining_ttl().as_secs() as u32,
            value: loaded.value.clone(),
            signature: loaded.signature.clone(),
            signer_algo: loaded.signer_algo,
            signer_pubkey: loaded.signer_pubkey.clone(),
            walk: Default::default(),
        };

        let algo = SigningAlgo::from_u8(forwarded_put.signer_algo).unwrap();
        assert!(
            !forwarded_put.signer_pubkey.is_empty(),
            "signer_pubkey must survive persistence"
        );
        let expected_peer = peer_id_from_signing_pubkey(&forwarded_put.signer_pubkey);
        assert_eq!(
            expected_peer,
            forwarded_put.signer,
            "signer_pubkey must match signer PeerId"
        );
        assert!(
            identity::verify_peer(
                identity::SignedBy::Peer(&forwarded_put.signer),
                Some(algo as u8),
                &forwarded_put.signer_pubkey,
                &forwarded_put.signable_bytes(),
                &forwarded_put.signature,
            ),
            "signature must verify after persist→load→forward round-trip"
        );

        cleanup(&path);
    }

    #[test]
    fn v12_database_is_upgraded_keeping_its_records() {
        // A wire v12 database: user_version 0 and a records table without
        // the `ext` column.
        let path = temp_db_path("v12-upgrade");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE dht_records (
                     key BLOB NOT NULL, signer BLOB NOT NULL,
                     record_type INTEGER NOT NULL, sequence INTEGER NOT NULL,
                     ttl_secs INTEGER NOT NULL, expires_at_unix INTEGER NOT NULL,
                     source BLOB, value BLOB NOT NULL, signature BLOB NOT NULL,
                     signer_algo INTEGER NOT NULL, signer_pubkey BLOB NOT NULL,
                     PRIMARY KEY (key, signer));
                 INSERT INTO dht_records VALUES
                     (zeroblob(64), zeroblob(32), 1, 7, 60, 9999999999, NULL, X'AA', X'BB', 1, X'CC');",
            )
            .unwrap();
        }
        let db = StateDb::open(&path).unwrap();
        let rows = db.load_dht_records().unwrap();
        assert_eq!(rows.len(), 1, "the v12 row survives the layout change");
        assert_eq!(rows[0].sequence, 7);
        db.upsert_dht_record(&rows[0]).unwrap();
        drop(db);
        let conn = Connection::open(&path).unwrap();
        let v: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        drop(conn);
        cleanup(&path);
    }

    #[test]
    fn newer_schema_is_refused_untouched() {
        let path = temp_db_path("newer-schema");
        drop(StateDb::open(&path).unwrap());
        {
            let conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1).unwrap();
        }
        assert!(StateDb::open(&path).is_err());
        let conn = Connection::open(&path).unwrap();
        let v: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(v, SCHEMA_VERSION + 1);
        drop(conn);
        cleanup(&path);
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }
}
