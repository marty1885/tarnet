use std::path::Path;
use std::time::{Duration, Instant};

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};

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

/// Pure write-through persistent storage, in one redb file (pure Rust, no C).
///
/// Every mutation is one committed, durable write transaction: no dirty
/// tracking, no periodic flush. Values are this module's own encodings
/// (`crate::codec`), keyed so that everything filed under one identity is a
/// key prefix.
///
/// Rows grow by appending: a later release adds fields only at the end of a
/// value, readers ignore bytes after the fields they know, and a field
/// missing from an older row takes its default. So a new field needs no
/// schema bump; [`SCHEMA_VERSION`] rises only for changes an older release
/// must not read.
pub struct StateDb {
    db: Database,
}

/// Layout version, kept in [`META`] under [`SCHEMA_KEY`] (1 = wire v13, the
/// first redb layout). A later layout raises it and migrates up from each
/// older one; this release refuses a higher one.
const SCHEMA_VERSION: u64 = 1;
const SCHEMA_KEY: &str = "schema_version";
/// The clock that orders certificate floors by last update.
const FLOOR_CLOCK_KEY: &str = "cert_floor_clock";

/// Replaced certificates kept per identity for republishing.
pub(crate) const MAX_REPLACED_CERTS: usize = 8;
/// Certificate floors persisted (about 90 bytes each).
pub(crate) const MAX_CERT_FLOORS: usize = 100_000;

/// Counters: name → u64.
const META: TableDefinition<&str, u64> = TableDefinition::new("metadata");
/// label → [`encode_identity`].
const IDENTITIES: TableDefinition<&str, &[u8]> = TableDefinition::new("identities");
/// [`label_key`] → `publish(u8) || count(u32) || count × vec(record)`.
const TNS_LABELS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tns_labels");
/// name → `kind(u8) || key`.
const POOLS: TableDefinition<&str, &[u8]> = TableDefinition::new("pools");
/// `sid(32) || label` → empty.
const TNS_TOMBSTONES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tns_tombstones");
/// sid(32) → `seq(u64) || cert_id(32) || revoked_below(u64) || updated(u64)`.
const CERT_FLOORS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("cert_floors");
/// `sid(32) || order(u64)` → certificate bytes; order rises with each one kept.
const REPLACED_CERTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("replaced_certs");
/// sid(32) → seconds.
const IDENTITY_HOLDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("identity_holds");
/// `key(64) || signer(32)` → [`encode_record`]. One row per (key, signer):
/// every record type keeps at most one version per signer at a key, and
/// unsigned content (zero signer) is self-certifying, one valid blob per key.
const DHT_RECORDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("dht_records");

impl StateDb {
    /// Open (or create) the database at `path`; `":memory:"` gives a
    /// database that lives in memory only (tests, throwaway nodes). The file
    /// is compacted on open, so space freed while running is returned.
    pub fn open(path: &Path) -> Result<Self> {
        let mut db = if path.as_os_str() == ":memory:" {
            Database::builder()
                .create_with_backend(redb::backends::InMemoryBackend::new())
                .map_err(db_err)?
        } else {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(Error::Io)?;
                }
            }
            // Identity seeds live here: readable by this user only, from the
            // moment the file exists.
            #[cfg(unix)]
            {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .mode(0o600)
                    .open(path)
                    .map_err(Error::Io)?;
                if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
                    log::warn!("restricting {} to this user failed: {e}", path.display());
                }
            }
            // Not a redb file (an old SQLite state, say): refused, untouched.
            Database::create(path).map_err(|e| match e {
                redb::DatabaseError::DatabaseAlreadyOpen => {
                    Error::Protocol(format!("{} is already open in another process (is another tarnetd running?)", path.display()))
                }
                e => Error::Protocol(format!("{} is not a usable state database ({e}); it is left untouched", path.display())),
            })?
        };
        // A database a newer release laid out is refused untouched.
        let version = {
            let tx = db.begin_read().map_err(db_err)?;
            match tx.open_table(META) {
                Ok(t) => t.get(SCHEMA_KEY).map_err(db_err)?.map(|v| v.value()),
                Err(redb::TableError::TableDoesNotExist(_)) => None,
                Err(e) => return Err(db_err(e)),
            }
        };
        if let Some(v) = version.filter(|v| *v > SCHEMA_VERSION) {
            return Err(Error::Protocol(format!(
                "the state database has schema version {v}, newer than this release's {SCHEMA_VERSION}; \
                 run a newer tarnetd (the file is left untouched)"
            )));
        }
        {
            let tx = db.begin_write().map_err(db_err)?;
            // Create every table, so readers never meet a missing one.
            tx.open_table(META).map_err(db_err)?.insert(SCHEMA_KEY, SCHEMA_VERSION).map_err(db_err)?;
            tx.open_table(IDENTITIES).map_err(db_err)?;
            tx.open_table(TNS_LABELS).map_err(db_err)?;
            tx.open_table(POOLS).map_err(db_err)?;
            tx.open_table(TNS_TOMBSTONES).map_err(db_err)?;
            tx.open_table(CERT_FLOORS).map_err(db_err)?;
            tx.open_table(REPLACED_CERTS).map_err(db_err)?;
            tx.open_table(IDENTITY_HOLDS).map_err(db_err)?;
            tx.open_table(DHT_RECORDS).map_err(db_err)?;
            tx.commit().map_err(db_err)?;
        }
        while db.compact(redb::CompactionMode::default()).map_err(db_err)? {}
        Ok(Self { db })
    }

    // ── Metadata ──

    pub(crate) fn set_tns_tombstone(
        &self,
        sid: &tarnet_api::types::ServiceId,
        label: &str,
        refresh_until: Option<u64>,
    ) -> Result<()> {
        let key = [sid.as_bytes().as_slice(), label.as_bytes()].concat();
        self.write(|tx| {
            let mut t = tx.open_table(TNS_TOMBSTONES).map_err(db_err)?;
            if let Some(refresh_until) = refresh_until {
                t.insert(key.as_slice(), refresh_until.to_be_bytes().as_slice()).map_err(db_err)?;
            } else {
                t.remove(key.as_slice()).map_err(db_err)?;
            }
            Ok(())
        })
    }

    /// Keep a certificate identity `sid` replaced, to republish it at
    /// `cert_archive_key`. The newest [`MAX_REPLACED_CERTS`] are kept.
    pub(crate) fn save_replaced_cert(&self, sid: &tarnet_api::types::ServiceId, bytes: &[u8]) -> Result<()> {
        let id = tarnet_api::cert::cert_id(bytes);
        let prefix = sid.as_bytes().to_vec();
        self.write(|tx| {
            let mut t = tx.open_table(REPLACED_CERTS).map_err(db_err)?;
            let held = prefix_rows(&t, &prefix)?;
            if held.iter().any(|(_, v)| tarnet_api::cert::cert_id(v) == id) {
                return Ok(());
            }
            let order = held.last().map_or(0, |(k, _)| order_of(k) + 1);
            let key = [prefix.as_slice(), &order.to_be_bytes()].concat();
            t.insert(key.as_slice(), bytes).map_err(db_err)?;
            let excess = (held.len() + 1).saturating_sub(MAX_REPLACED_CERTS);
            for (k, _) in held.iter().take(excess) {
                t.remove(k.as_slice()).map_err(db_err)?;
            }
            Ok(())
        })
    }

    /// Persist certificate floors (sequence and revocation), raising any
    /// already stored. The most recently updated [`MAX_CERT_FLOORS`] are
    /// kept.
    pub(crate) fn save_cert_floors(&self, rows: &[crate::identity::certs::FloorRow]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        self.write(|tx| {
            let mut meta = tx.open_table(META).map_err(db_err)?;
            let mut clock = meta.get(FLOOR_CLOCK_KEY).map_err(db_err)?.map_or(0, |v| v.value());
            let mut t = tx.open_table(CERT_FLOORS).map_err(db_err)?;
            for r in rows {
                let old = t.get(r.sid.as_bytes().as_slice()).map_err(db_err)?.and_then(|v| decode_floor(v.value()));
                let (seq, cert_id, revoked) = match old {
                    Some((seq, cert_id, revoked, _)) => (
                        seq.max(r.seq),
                        if r.seq > seq { r.cert_id } else { cert_id },
                        revoked.max(r.revoked_below),
                    ),
                    None => (r.seq, r.cert_id, r.revoked_below),
                };
                clock += 1;
                let v = encode_floor(seq, &cert_id, revoked, clock);
                t.insert(r.sid.as_bytes().as_slice(), v.as_slice()).map_err(db_err)?;
            }
            meta.insert(FLOOR_CLOCK_KEY, clock).map_err(db_err)?;
            let len = t.len().map_err(db_err)? as usize;
            if len > MAX_CERT_FLOORS {
                let mut by_age: Vec<(u64, Vec<u8>)> = Vec::with_capacity(len);
                for e in t.iter().map_err(db_err)? {
                    let (k, v) = e.map_err(db_err)?;
                    let updated = decode_floor(v.value()).map_or(0, |f| f.3);
                    by_age.push((updated, k.value().to_vec()));
                }
                by_age.sort_unstable();
                for (_, k) in by_age.iter().take(len - MAX_CERT_FLOORS) {
                    t.remove(k.as_slice()).map_err(db_err)?;
                }
            }
            Ok(())
        })
    }

    /// Persisted certificate floors, most recently updated first.
    pub(crate) fn cert_floors(&self) -> Result<Vec<crate::identity::certs::FloorRow>> {
        let mut rows = Vec::new();
        self.read(CERT_FLOORS, |t| {
            for e in t.iter().map_err(db_err)? {
                let (k, v) = e.map_err(db_err)?;
                // Skip a corrupt row rather than fail startup.
                let (Ok(sid), Some((seq, cert_id, revoked_below, updated))) =
                    (<[u8; 32]>::try_from(k.value()), decode_floor(v.value()))
                else {
                    continue;
                };
                rows.push((
                    updated,
                    crate::identity::certs::FloorRow {
                        sid: tarnet_api::types::ServiceId(sid),
                        seq,
                        cert_id,
                        revoked_below,
                    },
                ));
            }
            Ok(())
        })?;
        rows.sort_by(|a, b| b.0.cmp(&a.0));
        Ok(rows.into_iter().map(|(_, r)| r).collect())
    }

    /// Certificates identity `sid` replaced, oldest first.
    pub(crate) fn replaced_certs(&self, sid: &tarnet_api::types::ServiceId) -> Result<Vec<Vec<u8>>> {
        self.read(REPLACED_CERTS, |t| {
            Ok(prefix_rows(t, sid.as_bytes())?.into_iter().map(|(_, v)| v).collect())
        })
    }

    pub(crate) fn tns_tombstones(&self, sid: &tarnet_api::types::ServiceId) -> Result<Vec<(String, Option<u64>)>> {
        self.read(TNS_TOMBSTONES, |t| {
            Ok(prefix_rows(t, sid.as_bytes())?
                .into_iter()
                .filter_map(|(k, v)| {
                    let label = String::from_utf8(k[32..].to_vec()).ok()?;
                    Some((label, v.as_slice().try_into().ok().map(u64::from_be_bytes)))
                })
                .collect())
        })
    }

    /// Delete everything filed under identity `sid`: its TNS labels and
    /// records (filed under its base32 ServiceId) and its tombstones.
    pub fn delete_identity_state(&self, sid: &tarnet_api::types::ServiceId) -> Result<()> {
        self.write(|tx| delete_identity_state_in(tx, sid))
    }

    /// Delete identity `label` (`sid`) and everything filed under it in one
    /// transaction: either all of it is gone or none of it.
    pub fn delete_identity_and_state(&self, label: &str, sid: &tarnet_api::types::ServiceId) -> Result<()> {
        self.write(|tx| {
            tx.open_table(IDENTITIES).map_err(db_err)?.remove(label).map_err(db_err)?;
            delete_identity_state_in(tx, sid)
        })
    }

    /// Set (or with `None`, clear back to the default) how long an
    /// identity's circuits ask relays to hold them for repair.
    pub fn save_identity_hold(&self, sid: &tarnet_api::types::ServiceId, secs: Option<u32>) -> Result<()> {
        self.write(|tx| {
            let mut t = tx.open_table(IDENTITY_HOLDS).map_err(db_err)?;
            match secs {
                // secs (u32 BE); later fields append.
                Some(secs) => t.insert(sid.as_bytes().as_slice(), secs.to_be_bytes().as_slice()).map_err(db_err)?,
                None => t.remove(sid.as_bytes().as_slice()).map_err(db_err)?,
            };
            Ok(())
        })
    }

    /// Every identity's hold time that differs from the default.
    pub fn load_identity_holds(&self) -> Result<Vec<(tarnet_api::types::ServiceId, u32)>> {
        self.read(IDENTITY_HOLDS, |t| {
            let mut out = Vec::new();
            for e in t.iter().map_err(db_err)? {
                let (k, v) = e.map_err(db_err)?;
                let secs = v.value().get(..4).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(u32::from_be_bytes);
                if let (Ok(sid), Some(secs)) = (<[u8; 32]>::try_from(k.value()), secs) {
                    out.push((tarnet_api::types::ServiceId(sid), secs));
                }
            }
            Ok(out)
        })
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
        let keys: std::collections::HashSet<Vec<u8>> = live
            .iter()
            .map(|s| tarnet_api::types::encode_base32(s.as_bytes()).into_bytes())
            .collect();
        let sids: std::collections::HashSet<[u8; 32]> = live.iter().map(|s| s.0).collect();
        let signers: std::collections::HashSet<[u8; 32]> = own_signers.iter().map(|p| p.0).collect();
        let sid_gone = |k: &[u8]| k.get(..32).and_then(|s| <[u8; 32]>::try_from(s).ok()).map_or(true, |s| !sids.contains(&s));
        self.write(|tx| {
            let mut deleted = 0;
            // Labels: "" files the default identity's (it can't be deleted).
            deleted += remove_where(&mut tx.open_table(TNS_LABELS).map_err(db_err)?, |k, _| {
                label_owner(k).is_some_and(|o| !o.is_empty() && !keys.contains(o))
            })?;
            deleted += remove_where(&mut tx.open_table(TNS_TOMBSTONES).map_err(db_err)?, |k, _| sid_gone(k))?;
            deleted += remove_where(&mut tx.open_table(REPLACED_CERTS).map_err(db_err)?, |k, _| sid_gone(k))?;
            {
                let mut t = tx.open_table(IDENTITY_HOLDS).map_err(db_err)?;
                let gone: Vec<Vec<u8>> = t
                    .iter()
                    .map_err(db_err)?
                    .filter_map(|e| e.ok())
                    .map(|(k, _)| k.value().to_vec())
                    .filter(|k| k.len() != 32 || sid_gone(k))
                    .collect();
                for k in &gone {
                    t.remove(k.as_slice()).map_err(db_err)?;
                }
                deleted += gone.len();
            }
            // Own signed records (not replicas, not unsigned content, not the
            // disposable-key TNS and pool candidates, which expire in minutes).
            deleted += remove_where(&mut tx.open_table(DHT_RECORDS).map_err(db_err)?, |k, v| {
                let Some(r) = decode_record(k, v) else { return false };
                let identity_bound = matches!(
                    RecordType::from_u8(r.record_type),
                    RecordType::SignedContent | RecordType::ZoneKey | RecordType::Hello
                );
                r.source.is_none() && identity_bound && !signers.contains(&r.signer)
            })?;
            Ok(deleted)
        })
    }

    /// Every table in the database, for the schema registry test.
    #[cfg(test)]
    pub fn table_names(&self) -> Vec<String> {
        use redb::TableHandle as _;
        let tx = self.db.begin_read().unwrap();
        let mut names: Vec<String> = tx.list_tables().unwrap().map(|t| t.name().to_string()).collect();
        names.sort();
        names
    }

    /// Rows in every table, by table name order.
    #[cfg(test)]
    pub fn row_counts(&self) -> Vec<u64> {
        use redb::TableHandle as _;
        let tx = self.db.begin_read().unwrap();
        let mut tables: Vec<redb::UntypedTableHandle> = tx.list_tables().unwrap().collect();
        tables.sort_by(|a, b| a.name().cmp(b.name()));
        tables.into_iter().map(|t| tx.open_untyped_table(t).unwrap().len().unwrap()).collect()
    }

    /// The tables that still hold anything of identity `sid` (its signer
    /// `signer`, its label `label`), for the persistence invariant tests.
    #[cfg(test)]
    pub fn traces_of(&self, sid: &tarnet_api::types::ServiceId, signer: &PeerId, label: &str) -> Vec<&'static str> {
        let key = tarnet_api::types::encode_base32(sid.as_bytes());
        let sid = sid.as_bytes().as_slice();
        let tx = self.db.begin_read().unwrap();
        let mut found = Vec::new();
        if tx.open_table(IDENTITIES).unwrap().get(label).unwrap().is_some() {
            found.push("identities");
        }
        if !prefix_rows(&tx.open_table(TNS_LABELS).unwrap(), &label_prefix(&key)).unwrap().is_empty() {
            found.push("tns_labels");
        }
        for (name, def) in [("tns_tombstones", TNS_TOMBSTONES), ("replaced_certs", REPLACED_CERTS)] {
            if !prefix_rows(&tx.open_table(def).unwrap(), sid).unwrap().is_empty() {
                found.push(name);
            }
        }
        if tx.open_table(CERT_FLOORS).unwrap().get(sid).unwrap().is_some() {
            found.push("cert_floors");
        }
        if tx.open_table(IDENTITY_HOLDS).unwrap().get(sid).unwrap().is_some() {
            found.push("identity_holds");
        }
        let records = tx.open_table(DHT_RECORDS).unwrap();
        if records.iter().unwrap().filter_map(|e| e.ok()).any(|(k, _)| k.value().get(64..) == Some(signer.as_bytes())) {
            found.push("dht_records");
        }
        found
    }

    pub fn get_metadata(&self, key: &str) -> Result<Option<u64>> {
        self.read(META, |t| Ok(t.get(key).map_err(db_err)?.map(|v| v.value())))
    }

    pub fn set_metadata(&self, key: &str, value: u64) -> Result<()> {
        self.write(|tx| {
            tx.open_table(META).map_err(db_err)?.insert(key, value).map_err(db_err)?;
            Ok(())
        })
    }

    // ── Identities ──

    pub fn load_identities(&self) -> Result<Vec<PersistedIdentity>> {
        self.read(IDENTITIES, |t| {
            let mut out = Vec::new();
            for e in t.iter().map_err(db_err)? {
                let (k, v) = e.map_err(db_err)?;
                out.push(decode_identity(k.value(), v.value())?);
            }
            Ok(out)
        })
    }

    pub fn save_identity(&self, id: &PersistedIdentity) -> Result<()> {
        let v = encode_identity(id);
        self.write(|tx| {
            tx.open_table(IDENTITIES).map_err(db_err)?.insert(id.label.as_str(), v.as_slice()).map_err(db_err)?;
            Ok(())
        })
    }

    pub fn delete_identity(&self, label: &str) -> Result<()> {
        self.write(|tx| {
            tx.open_table(IDENTITIES).map_err(db_err)?.remove(label).map_err(db_err)?;
            Ok(())
        })
    }

    // ── Pools (virtual cluster membership) ──

    /// Load all joined pools as (name, kind_tag, key_blob). kind_tag 0 = Closed.
    pub fn load_pools(&self) -> Result<Vec<(String, u8, Vec<u8>)>> {
        self.read(POOLS, |t| {
            let mut out = Vec::new();
            for e in t.iter().map_err(db_err)? {
                let (k, v) = e.map_err(db_err)?;
                // kind(u8) || key (u32-length-prefixed); later fields append.
                let mut r = crate::codec::Reader::new(v.value());
                if let (Ok(kind), Ok(key)) = (r.read_u8(), r.read_vec()) {
                    out.push((k.value().to_string(), kind, key));
                }
            }
            Ok(out)
        })
    }

    pub fn save_pool(&self, name: &str, kind: u8, key: &[u8]) -> Result<()> {
        let mut v = vec![kind];
        crate::codec::write_vec(&mut v, key);
        self.write(|tx| {
            tx.open_table(POOLS).map_err(db_err)?.insert(name, v.as_slice()).map_err(db_err)?;
            Ok(())
        })
    }

    pub fn delete_pool(&self, name: &str) -> Result<()> {
        self.write(|tx| {
            tx.open_table(POOLS).map_err(db_err)?.remove(name).map_err(db_err)?;
            Ok(())
        })
    }

    // ── DHT Records ──

    pub fn load_dht_records(&self) -> Result<Vec<PersistedRecord>> {
        let now = crate::dht::unix_secs();
        self.read(DHT_RECORDS, |t| {
            let mut out = Vec::new();
            for e in t.iter().map_err(db_err)? {
                let (k, v) = e.map_err(db_err)?;
                // A corrupt row is skipped; the store's load deletes what it
                // doesn't admit.
                if let Some(r) = decode_record(k.value(), v.value()).filter(|r| r.expires_at_unix > now) {
                    out.push(r);
                }
            }
            Ok(out)
        })
    }

    /// Write a record's row, replacing whatever its signer had at its key.
    pub fn upsert_dht_record(&self, record: &PersistedRecord) -> Result<()> {
        let key = record_key(&record.key, &record.signer);
        let v = encode_record(record);
        self.write(|tx| {
            tx.open_table(DHT_RECORDS).map_err(db_err)?.insert(key.as_slice(), v.as_slice()).map_err(db_err)?;
            Ok(())
        })
    }

    /// Delete the row of a record the store no longer holds.
    pub fn delete_dht_record(&self, key: &[u8; 64], signer: &[u8; 32]) -> Result<()> {
        let key = record_key(key, signer);
        self.write(|tx| {
            tx.open_table(DHT_RECORDS).map_err(db_err)?.remove(key.as_slice()).map_err(db_err)?;
            Ok(())
        })
    }

    pub fn delete_expired_dht_records(&self) -> Result<()> {
        let now = crate::dht::unix_secs();
        self.write(|tx| {
            remove_where(&mut tx.open_table(DHT_RECORDS).map_err(db_err)?, |k, v| {
                // A row this release can't read is left alone, not deleted.
                decode_record(k, v).is_some_and(|r| r.expires_at_unix <= now)
            })?;
            Ok(())
        })
    }

    // ── Labels (TNS local store) ──

    pub fn label_set(
        &self,
        identity: &str,
        label: &str,
        records: &[Vec<u8>],
        publish: bool,
    ) -> Result<()> {
        let key = label_key(identity, label);
        let mut v = vec![publish as u8];
        v.extend_from_slice(&(records.len() as u32).to_be_bytes());
        for r in records {
            crate::codec::write_vec(&mut v, r);
        }
        self.write(|tx| {
            tx.open_table(TNS_LABELS).map_err(db_err)?.insert(key.as_slice(), v.as_slice()).map_err(db_err)?;
            Ok(())
        })
    }

    pub fn label_get(&self, identity: &str, label: &str) -> Result<Option<(Vec<Vec<u8>>, bool)>> {
        let key = label_key(identity, label);
        self.read(TNS_LABELS, |t| match t.get(key.as_slice()).map_err(db_err)? {
            Some(v) => Ok(Some(decode_label(v.value())?)),
            None => Ok(None),
        })
    }

    pub fn label_remove(&self, identity: &str, label: &str) -> Result<()> {
        let key = label_key(identity, label);
        self.write(|tx| {
            tx.open_table(TNS_LABELS).map_err(db_err)?.remove(key.as_slice()).map_err(db_err)?;
            Ok(())
        })
    }

    /// Every label of `identity` with its records and publish flag, by label.
    pub fn label_list(&self, identity: &str) -> Result<Vec<(String, Vec<Vec<u8>>, bool)>> {
        let prefix = label_prefix(identity);
        self.read(TNS_LABELS, |t| {
            let mut out = Vec::new();
            for (k, v) in prefix_rows(t, &prefix)? {
                // One unreadable row doesn't hide the others.
                let (Ok(label), Ok((records, publish))) = (String::from_utf8(k[prefix.len()..].to_vec()), decode_label(&v)) else {
                    log::warn!("state db: skipping an unreadable label row of identity {identity:?}");
                    continue;
                };
                out.push((label, records, publish));
            }
            Ok(out)
        })
    }

    /// Run `f` in one write transaction and commit it durably.
    fn write<T>(&self, f: impl FnOnce(&WriteTransaction) -> Result<T>) -> Result<T> {
        let tx = self.db.begin_write().map_err(db_err)?;
        let out = f(&tx)?;
        tx.commit().map_err(db_err)?;
        Ok(out)
    }

    /// Run `f` over one table in a read transaction.
    fn read<K: redb::Key + 'static, V: redb::Value + 'static, T>(
        &self,
        def: TableDefinition<K, V>,
        f: impl FnOnce(&redb::ReadOnlyTable<K, V>) -> Result<T>,
    ) -> Result<T> {
        let tx = self.db.begin_read().map_err(db_err)?;
        f(&tx.open_table(def).map_err(db_err)?)
    }
}

fn db_err(err: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("state db: {err}"))
}

/// `(key, value)` of every row whose key starts with `prefix`, in key order.
fn prefix_rows(t: &impl ReadableTable<&'static [u8], &'static [u8]>, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    for e in t.range(prefix..).map_err(db_err)? {
        let (k, v) = e.map_err(db_err)?;
        if !k.value().starts_with(prefix) {
            break;
        }
        out.push((k.value().to_vec(), v.value().to_vec()));
    }
    Ok(out)
}

fn remove_prefix(t: &mut redb::Table<&'static [u8], &'static [u8]>, prefix: &[u8]) -> Result<usize> {
    let keys: Vec<Vec<u8>> = prefix_rows(t, prefix)?.into_iter().map(|(k, _)| k).collect();
    for k in &keys {
        t.remove(k.as_slice()).map_err(db_err)?;
    }
    Ok(keys.len())
}

/// Delete every row `gone(key, value)` picks; returns how many.
fn remove_where(
    t: &mut redb::Table<&'static [u8], &'static [u8]>,
    mut gone: impl FnMut(&[u8], &[u8]) -> bool,
) -> Result<usize> {
    let mut keys = Vec::new();
    for e in t.iter().map_err(db_err)? {
        let (k, v) = e.map_err(db_err)?;
        if gone(k.value(), v.value()) {
            keys.push(k.value().to_vec());
        }
    }
    for k in &keys {
        t.remove(k.as_slice()).map_err(db_err)?;
    }
    Ok(keys.len())
}

/// The order number at the end of a [`REPLACED_CERTS`] key.
fn order_of(key: &[u8]) -> u64 {
    key.get(32..40).and_then(|b| b.try_into().ok()).map_or(0, u64::from_be_bytes)
}

/// A [`TNS_LABELS`] key: `len(identity)(u16) || identity || label`, so one
/// identity's labels share the prefix [`label_prefix`] and sort by label.
fn label_key(identity: &str, label: &str) -> Vec<u8> {
    [label_prefix(identity).as_slice(), label.as_bytes()].concat()
}

fn label_prefix(identity: &str) -> Vec<u8> {
    let mut k = (identity.len() as u16).to_be_bytes().to_vec();
    k.extend_from_slice(identity.as_bytes());
    k
}

/// The identity a [`TNS_LABELS`] key files under.
fn label_owner(key: &[u8]) -> Option<&[u8]> {
    let n = u16::from_be_bytes(key.get(..2)?.try_into().ok()?) as usize;
    key.get(2..2 + n)
}

fn decode_label(v: &[u8]) -> Result<(Vec<Vec<u8>>, bool)> {
    let mut r = crate::codec::Reader::new(v);
    let publish = r.read_u8()? != 0;
    let n = r.read_u32()?;
    let records = (0..n).map(|_| r.read_vec()).collect::<Result<Vec<_>>>()?;
    Ok((records, publish))
}

fn encode_floor(seq: u64, cert_id: &[u8; 32], revoked_below: u64, updated: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(56);
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(cert_id);
    v.extend_from_slice(&revoked_below.to_be_bytes());
    v.extend_from_slice(&updated.to_be_bytes());
    v
}

/// `(seq, cert_id, revoked_below, updated)`, or `None` for a corrupt row.
fn decode_floor(v: &[u8]) -> Option<(u64, [u8; 32], u64, u64)> {
    let mut r = crate::codec::Reader::new(v);
    let out = (r.read_u64().ok()?, r.read_array::<32>().ok()?, r.read_u64().ok()?, r.read_u64().ok()?);
    Some(out)
}

/// The value of an [`IDENTITIES`] row.
fn encode_identity(id: &PersistedIdentity) -> Vec<u8> {
    let (privacy_type, privacy_param): (u8, u8) = match id.privacy {
        PrivacyLevel::Public => (0, 0),
        PrivacyLevel::Hidden { intro_points } => (1, intro_points),
    };
    let mut v = vec![id.scheme, id.signing_algo, id.kem_algo, privacy_type, privacy_param, id.outbound_hops, id.is_default as u8];
    crate::codec::write_vec(&mut v, &id.signing_key_material);
    crate::codec::write_vec(&mut v, &id.kem_key_material);
    v
}

fn decode_identity(label: &str, v: &[u8]) -> Result<PersistedIdentity> {
    let mut r = crate::codec::Reader::new(v);
    let (scheme, signing_algo, kem_algo) = (r.read_u8()?, r.read_u8()?, r.read_u8()?);
    let (privacy_type, privacy_param) = (r.read_u8()?, r.read_u8()?);
    let (outbound_hops, is_default) = (r.read_u8()?, r.read_u8()? != 0);
    let signing_key_material = r.read_vec()?;
    let kem_key_material = r.read_vec()?;
    let privacy = match privacy_type {
        0 => PrivacyLevel::Public,
        1 => PrivacyLevel::Hidden { intro_points: privacy_param },
        // A level a newer release wrote: fail closed.
        other => {
            log::warn!("identity has unknown privacy type {other}; treating it as hidden");
            PrivacyLevel::Hidden { intro_points: privacy_param.max(1) }
        }
    };
    Ok(PersistedIdentity {
        label: label.to_string(),
        scheme,
        signing_key_material,
        kem_key_material,
        signing_algo,
        kem_algo,
        privacy,
        outbound_hops,
        is_default,
    })
}

fn record_key(key: &[u8; 64], signer: &[u8; 32]) -> Vec<u8> {
    [key.as_slice(), signer.as_slice()].concat()
}

/// The value of a [`DHT_RECORDS`] row (its key holds `key` and `signer`).
fn encode_record(r: &PersistedRecord) -> Vec<u8> {
    let mut v = Vec::with_capacity(64 + r.value.len() + r.signature.len() + r.signer_pubkey.len());
    v.push(r.record_type);
    v.extend_from_slice(&r.sequence.to_be_bytes());
    v.extend_from_slice(&r.ttl_secs.to_be_bytes());
    v.extend_from_slice(&r.expires_at_unix.to_be_bytes());
    match &r.source {
        None => v.push(0),
        Some(p) => {
            v.push(1);
            v.extend_from_slice(p);
        }
    }
    v.push(r.signer_algo);
    crate::codec::write_vec(&mut v, &r.value);
    crate::codec::write_vec(&mut v, &r.signature);
    crate::codec::write_vec(&mut v, &r.signer_pubkey);
    crate::codec::write_vec(&mut v, &r.ext);
    v
}

/// A [`DHT_RECORDS`] row back, or `None` if it is corrupt.
fn decode_record(key: &[u8], v: &[u8]) -> Option<PersistedRecord> {
    let k: [u8; 64] = key.get(..64)?.try_into().ok()?;
    let signer: [u8; 32] = key.get(64..)?.try_into().ok()?;
    let mut r = crate::codec::Reader::new(v);
    let record_type = r.read_u8().ok()?;
    let sequence = r.read_u64().ok()?;
    let ttl_secs = r.read_u64().ok()?;
    let expires_at_unix = r.read_u64().ok()?;
    let source = match r.read_u8().ok()? {
        0 => None,
        1 => Some(r.read_array::<32>().ok()?),
        _ => return None,
    };
    let signer_algo = r.read_u8().ok()?;
    let value = r.read_vec().ok()?;
    let signature = r.read_vec().ok()?;
    let signer_pubkey = r.read_vec().ok()?;
    let ext = r.read_vec().ok()?;
    Some(PersistedRecord {
        key: k,
        record_type,
        sequence,
        signer,
        ttl_secs,
        expires_at_unix,
        source,
        value,
        signature,
        signer_algo,
        signer_pubkey,
        ext,
    })
}

/// The SQLite file wire v12 kept its state in. This release doesn't read it
/// (v13 starts fresh); it is left in place, holding the old identity seeds,
/// for the operator to delete.
pub const RETIRED_SQLITE_STATE: &str = "state.sqlite3";

/// Warn once if `data_dir` still holds the retired SQLite state.
pub fn warn_retired_state(data_dir: &Path) {
    let old = data_dir.join(RETIRED_SQLITE_STATE);
    if old.exists() {
        log::warn!(
            "{} is from wire v12 and is no longer read: this node starts with fresh state. \
             It still holds the old identity seeds; delete it when you no longer need them.",
            old.display()
        );
    }
}

/// A unique temp path for a test database.
#[cfg(test)]
pub(crate) fn temp_db_path(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("tarnet-{}-{}.redb", tag, nanos))
}

/// The rows filed under identity `sid`: its TNS labels and records (filed
/// under its base32 ServiceId), tombstones, replaced certificates, floor and
/// hold. The in-memory floor stays (it guards verification). The rows leave
/// the tables, but redb is copy-on-write: old page contents can linger in the
/// file's free space until those pages are reused.
fn delete_identity_state_in(tx: &WriteTransaction, sid: &tarnet_api::types::ServiceId) -> Result<()> {
    let key = tarnet_api::types::encode_base32(sid.as_bytes());
    let sid = sid.as_bytes().as_slice();
    remove_prefix(&mut tx.open_table(TNS_LABELS).map_err(db_err)?, &label_prefix(&key))?;
    remove_prefix(&mut tx.open_table(TNS_TOMBSTONES).map_err(db_err)?, sid)?;
    remove_prefix(&mut tx.open_table(REPLACED_CERTS).map_err(db_err)?, sid)?;
    tx.open_table(CERT_FLOORS).map_err(db_err)?.remove(sid).map_err(db_err)?;
    tx.open_table(IDENTITY_HOLDS).map_err(db_err)?.remove(sid).map_err(db_err)?;
    Ok(())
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

        // Holds round-trip; the identity and its state go in one delete.
        let sid = tarnet_api::types::ServiceId([9; 32]);
        db.save_identity(&id).unwrap();
        db.save_identity_hold(&sid, Some(1234)).unwrap();
        assert_eq!(db.load_identity_holds().unwrap(), vec![(sid, 1234)]);
        db.delete_identity_and_state("test", &sid).unwrap();
        assert!(db.load_identities().unwrap().is_empty());
        assert!(db.load_identity_holds().unwrap().is_empty());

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
    fn newer_schema_is_refused_untouched() {
        let path = temp_db_path("newer-schema");
        drop(StateDb::open(&path).unwrap());
        let write_version = |v: u64| {
            let db = Database::create(&path).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(META).unwrap().insert(SCHEMA_KEY, v).unwrap();
            tx.commit().unwrap();
        };
        write_version(SCHEMA_VERSION + 1);
        assert!(StateDb::open(&path).is_err());
        let db = Database::create(&path).unwrap();
        let tx = db.begin_read().unwrap();
        let v = tx.open_table(META).unwrap().get(SCHEMA_KEY).unwrap().unwrap().value();
        assert_eq!(v, SCHEMA_VERSION + 1, "the newer database is left as it was");
        drop(tx);
        drop(db);
        cleanup(&path);
    }

    #[test]
    fn a_file_that_is_not_redb_is_refused_untouched() {
        let path = temp_db_path("not-redb");
        std::fs::write(&path, b"SQLite format 3\0 an old state file").unwrap();
        assert!(StateDb::open(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"SQLite format 3\0 an old state file");
        cleanup(&path);
    }

    #[test]
    fn replaced_certs_keep_the_newest_without_repeats() {
        let db = StateDb::open(Path::new(":memory:")).unwrap();
        let sid = tarnet_api::types::ServiceId([5; 32]);
        for i in 0..(MAX_REPLACED_CERTS as u8 + 3) {
            db.save_replaced_cert(&sid, &[i; 40]).unwrap();
        }
        db.save_replaced_cert(&sid, &[MAX_REPLACED_CERTS as u8 + 2; 40]).unwrap();
        let kept = db.replaced_certs(&sid).unwrap();
        let expect: Vec<Vec<u8>> = (3..(MAX_REPLACED_CERTS as u8 + 3)).map(|i| vec![i; 40]).collect();
        assert_eq!(kept, expect, "oldest dropped, a repeat not stored twice, oldest first");
    }

    #[test]
    fn rows_from_a_later_release_with_appended_fields_still_load() {
        let db = StateDb::open(Path::new(":memory:")).unwrap();
        let id = PersistedIdentity {
            label: "x".into(),
            scheme: 1,
            signing_key_material: vec![7; 40],
            kem_key_material: vec![],
            signing_algo: 2,
            kem_algo: 4,
            privacy: PrivacyLevel::Hidden { intro_points: 3 },
            outbound_hops: 3,
            is_default: false,
        };
        let mut v = encode_identity(&id);
        v.extend_from_slice(b"a field added later");
        db.write(|tx| {
            tx.open_table(IDENTITIES).map_err(db_err)?.insert("x", v.as_slice()).map_err(db_err)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(db.load_identities().unwrap(), vec![id]);
    }

    #[test]
    fn labels_of_one_identity_stay_apart_from_another() {
        let db = StateDb::open(Path::new(":memory:")).unwrap();
        db.label_set("ab", "c", &[vec![1]], true).unwrap();
        db.label_set("a", "bc", &[vec![2], vec![3]], false).unwrap();
        db.label_set("a", "a", &[], false).unwrap();
        let a = db.label_list("a").unwrap();
        assert_eq!(a, vec![("a".into(), vec![], false), ("bc".into(), vec![vec![2], vec![3]], false)]);
        assert_eq!(db.label_list("ab").unwrap(), vec![("c".into(), vec![vec![1]], true)]);
        assert!(db.label_get("a", "c").unwrap().is_none());
    }

    #[test]
    fn cert_floors_only_rise_and_list_newest_first() {
        use crate::identity::certs::FloorRow;
        let db = StateDb::open(Path::new(":memory:")).unwrap();
        let row = |s: u8, seq, id: u8, rev| FloorRow { sid: tarnet_api::types::ServiceId([s; 32]), seq, cert_id: [id; 32], revoked_below: rev };
        db.save_cert_floors(&[row(1, 5, 1, 2), row(2, 1, 9, 0)]).unwrap();
        db.save_cert_floors(&[row(1, 3, 7, 4)]).unwrap();
        let floors = db.cert_floors().unwrap();
        assert_eq!(floors[0].sid.0, [1; 32], "most recently updated first");
        assert_eq!((floors[0].seq, floors[0].cert_id, floors[0].revoked_below), (5, [1; 32], 4));
        assert_eq!(floors[1].sid.0, [2; 32]);
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
    }
}
