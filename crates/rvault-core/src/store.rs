// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::item::{ItemType, SealedItem};
use crate::{Error, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS items (
                id TEXT PRIMARY KEY, item_type TEXT NOT NULL, version INTEGER NOT NULL,
                nonce BLOB NOT NULL, ct BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS ratchet_sessions (
                peer_device_pub BLOB PRIMARY KEY,
                nonce BLOB NOT NULL,
                ct BLOB NOT NULL,
                updated_at INTEGER NOT NULL);",
        )?;
        // Idempotent migration: a vault created before key rotation has an
        // `items` table with no `key_id` column. `PRAGMA table_info(items)`
        // lists every column (column 1 of each row is its name); if `key_id`
        // is absent, add it with a DEFAULT of sixteen zero bytes — the epoch-0
        // sentinel every pre-rotation item belongs to. Existing rows therefore
        // read back as EPOCH0 and keep decrypting (their ct authenticates
        // under the v2/v1 AAD-fallback, which does not bind key_id). Mirrors
        // the server's idempotent `pairing.created_at` migration.
        let has_key_id = conn
            .prepare("PRAGMA table_info(items)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(std::result::Result::ok)
            .any(|name| name == "key_id");
        if !has_key_id {
            conn.execute(
                "ALTER TABLE items ADD COLUMN key_id BLOB NOT NULL DEFAULT X'00000000000000000000000000000000'",
                [],
            )?;
        }
        Ok(Store { conn })
    }

    pub fn put_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta(key,value) VALUES(?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Runs `f` inside ONE immediate transaction on the shared
    /// connection — COMMIT on success, ROLLBACK on error. Use for writes
    /// that must commit together (e.g. the epoch cursor and its history
    /// row: a crash between them must never leave a current epoch with
    /// no history row). Must NOT nest inside [`Store::transaction`] or
    /// another `atomic`; `f` uses the raw [`Connection`], so helpers
    /// taking `&Store` cannot be called from inside.
    pub fn atomic(&self, f: impl FnOnce(&Connection) -> Result<()>) -> Result<()> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match f(&self.conn) {
            Ok(()) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
    /// Delete a meta row (idempotent — deleting an absent key is a no-op, not
    /// an error). Used by key rotation to clear its in-progress marker on
    /// commit.
    pub fn delete_meta(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM meta WHERE key=?1", params![key])?;
        Ok(())
    }
    pub fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()?)
    }

    /// The converged cross-handle guard (Thomas + Harry): EVERY writer of the
    /// key material (`META_WRAPPED_KWK` / `META_WRAPPED_KEYS`) goes through
    /// this helper. Begins `BEGIN IMMEDIATE` (write lock at the start) and
    /// checks, inside the transaction, that the on-disk KWK wrap is still the
    /// one `expected_kwk_wrap` (the blob this handle loaded at open) — then
    /// runs `f`. A mismatch means another handle changed the vault after this
    /// one loaded it: fail CLEAN with [`VAULT_CHANGED_REOPEN`] and write
    /// NOTHING. One shared helper so no writer can skip the check (same
    /// "no caller can skip it" principle as the Argon2 range check).
    pub fn write_key_material_guarded(
        &mut self,
        expected_kwk_wrap: &[u8],
        f: impl FnOnce(&StoreTx<'_>) -> Result<()>,
    ) -> Result<()> {
        self.transaction(|tx| {
            if tx.get_meta(crate::keyring::META_WRAPPED_KWK)?.as_deref() != Some(expected_kwk_wrap)
            {
                return Err(Error::Storage(VAULT_CHANGED_REOPEN.into()));
            }
            f(tx)
        })
    }

    /// Guarded read-modify-write of `META_WRAPPED_KEYS`: the CAS check, the
    /// blob read, the pure merge (`f`), and the write are ONE `BEGIN
    /// IMMEDIATE` transaction. Used by every key-map mutation (password
    /// change, key install, local rotation).
    pub fn update_wrapped_keys_guarded(
        &mut self,
        expected_kwk_wrap: &[u8],
        f: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<()> {
        self.write_key_material_guarded(expected_kwk_wrap, |tx| {
            let blob = tx
                .get_meta(crate::keyring::META_WRAPPED_KEYS)?
                .ok_or_else(|| Error::Storage("keyring: missing wrapped_keys".into()))?;
            let new_blob = f(&blob)?;
            tx.put_meta(crate::keyring::META_WRAPPED_KEYS, &new_blob)
        })
    }

    /// Run `f` inside ONE SQLite transaction: every `StoreTx` write commits
    /// together or rolls back together. This is a real change from the rest
    /// of the store API, where every `put_meta`/`delete_meta` is its own
    /// autocommit — acceptable for independent writes (e.g. the rotation LWW
    /// cursor, where any cursor state still names a held key), but NOT for
    /// the password change: KWK rotation plus deletion of the legacy
    /// `wrapped_key` blob makes partial state dangerous (spec §3.2), so the
    /// whole change is atomic with the commit as its boundary.
    ///
    /// Begins `BEGIN IMMEDIATE` (the write lock is taken at the START, not at
    /// the first write): the password change's guard — "the on-disk KWK wrap
    /// must still be the one this handle loaded" — must be checked atomically
    /// with the writes against other writers (Thomas's cross-handle must-fix:
    /// a second handle with a stale KWK must fail clean, not rewrite the key
    /// map under its stale KWK).
    pub fn transaction(&mut self, f: impl FnOnce(&StoreTx<'_>) -> Result<()>) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let store_tx = StoreTx { tx: &tx };
        f(&store_tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Purge freed pages so superseded key material (the old KWK's wrapping,
    /// deleted by a password change) doesn't linger in the file: scope
    /// `PRAGMA secure_delete` to this connection, `VACUUM` (rewrites the
    /// whole file, zeroing/overwriting freed pages), then checkpoint and
    /// truncate the WAL if one exists. **Best-effort contract (spec §3.1
    /// step 6):** any failure here is logged and swallowed — the caller's new
    /// state is already committed and correct; the attempt is mandatory.
    /// rusqlite is the `bundled` feature, so `PRAGMA secure_delete` is
    /// available at runtime; the pragma is connection-scoped and restored
    /// afterwards so later item churn doesn't pay the zeroing cost.
    pub fn purge_freed_pages(&self) {
        let purge = || -> std::result::Result<(), rusqlite::Error> {
            let prev: i64 = self
                .conn
                .query_row("PRAGMA secure_delete", [], |r| r.get(0))?;
            self.conn.execute_batch("PRAGMA secure_delete = ON")?;
            self.conn.execute_batch("VACUUM")?;
            self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
            self.conn
                .execute_batch(&format!("PRAGMA secure_delete = {prev}"))?;
            Ok(())
        };
        if let Err(e) = purge() {
            tracing::warn!("purge_freed_pages failed (best-effort, state is committed): {e}");
        }
    }

    pub fn upsert(&self, s: &SealedItem) -> Result<()> {
        upsert_conn(&self.conn, s)
    }

    /// Upsert a batch of sealed items atomically: all writes happen inside a
    /// single transaction that commits once, or rolls back entirely on
    /// error. Used by the seal-format migration so a re-seal pass doesn't
    /// leave the vault half-upgraded (some items v2, some still v1) if it is
    /// interrupted partway through.
    pub fn upsert_many(&self, items: &[SealedItem]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for s in items {
            tx.execute(
                "INSERT INTO items(id,item_type,version,nonce,ct,key_id) VALUES(?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(id) DO UPDATE SET item_type=excluded.item_type, version=excluded.version, nonce=excluded.nonce, ct=excluded.ct, key_id=excluded.key_id",
                params![s.id, item_type_str(s.item_type), s.version as i64, s.nonce.to_vec(), s.ct, s.key_id.to_vec()])?;
        }
        tx.commit()?;
        Ok(())
    }
    pub fn get(&self, id: &str) -> Result<Option<SealedItem>> {
        self.conn
            .query_row(
                "SELECT id,item_type,version,nonce,ct,key_id FROM items WHERE id=?1",
                params![id],
                row_to_sealed,
            )
            .optional()
            .map_err(Into::into)
    }
    pub fn list(&self) -> Result<Vec<SealedItem>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id,item_type,version,nonce,ct,key_id FROM items ORDER BY id")?;
        let rows = stmt.query_map([], row_to_sealed)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// List items TOLERANTLY: per-row conversion failures (an unknown type
    /// tag — e.g. a future second `ItemType` this build doesn't know — or a
    /// malformed blob) are skipped and counted instead of aborting the whole
    /// query. Used by the export selection: an escrow/recovery path must
    /// never die on one odd row (spec §2.2; only store/IO errors propagate).
    pub fn list_tolerant(&self) -> Result<(Vec<SealedItem>, usize)> {
        let mut stmt = self
            .conn
            .prepare("SELECT id,item_type,version,nonce,ct,key_id FROM items ORDER BY id")?;
        let rows = stmt.query_map([], row_to_sealed)?;
        let mut items = Vec::new();
        let mut skipped = 0usize;
        for r in rows {
            match r {
                Ok(sealed) => items.push(sealed),
                // ONLY a per-row DATA problem (unknown tag, malformed blob)
                // skips and counts — a real disk/SQLite error must fail the
                // export, never be silently counted as a skipped row
                // (Thomas's catch on the tolerant list).
                Err(e @ rusqlite::Error::FromSqlConversionFailure(..)) => {
                    let _ = e;
                    skipped += 1;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok((items, skipped))
    }

    /// Test-only: insert an items row directly, bypassing `upsert`'s
    /// invariants, to simulate a row written by a future build (e.g. a second
    /// `ItemType` this one doesn't know) or a hand-corrupted row.
    #[cfg(test)]
    pub(crate) fn insert_raw_row_for_test(
        &self,
        id: &str,
        item_type: &str,
        version: i64,
        nonce: &[u8],
        ct: &[u8],
        key_id: &[u8],
    ) {
        self.conn
            .execute(
                "INSERT INTO items(id,item_type,version,nonce,ct,key_id) VALUES(?1,?2,?3,?4,?5,?6)",
                params![id, item_type, version, nonce, ct, key_id],
            )
            .unwrap();
    }

    // --- Sealed ratchet-session store (E1b) ---------------------------------
    // Rows hold the sealed (nonce, ct) of a serialized `DoubleRatchet`, keyed
    // by the peer's device public key. The store never sees the plaintext
    // session; sealing/unsealing lives in `ratchet_session`.

    /// Insert or replace the sealed session for a peer device.
    pub fn put_session(
        &self,
        peer: &[u8; 32],
        nonce: &[u8; 12],
        ct: &[u8],
        updated_at: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO ratchet_sessions(peer_device_pub,nonce,ct,updated_at) VALUES(?1,?2,?3,?4)
             ON CONFLICT(peer_device_pub) DO UPDATE SET nonce=excluded.nonce, ct=excluded.ct, updated_at=excluded.updated_at",
            params![peer.to_vec(), nonce.to_vec(), ct, updated_at],
        )?;
        Ok(())
    }

    /// Fetch the sealed `(nonce, ct)` for a peer, if a session row exists.
    pub fn get_session(&self, peer: &[u8; 32]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT nonce,ct FROM ratchet_sessions WHERE peer_device_pub=?1",
                params![peer.to_vec()],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?)
    }

    /// Delete the session row for a peer (idempotent).
    pub fn delete_session(&self, peer: &[u8; 32]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM ratchet_sessions WHERE peer_device_pub=?1",
            params![peer.to_vec()],
        )?;
        Ok(())
    }

    /// List all peer device pubkeys with a stored session. Errors (never
    /// panics) on a stored key that is not exactly 32 bytes.
    pub fn list_session_peers(&self) -> Result<Vec<[u8; 32]>> {
        let mut stmt = self
            .conn
            .prepare("SELECT peer_device_pub FROM ratchet_sessions ORDER BY peer_device_pub")?;
        let rows = stmt.query_map([], |r| {
            let v: Vec<u8> = r.get(0)?;
            let arr: [u8; 32] = v.as_slice().try_into().map_err(|_| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    "peer_device_pub must be 32 bytes".into(),
                )
            })?;
            Ok(arr)
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
}

/// The cross-handle refusal message: another writer changed the vault after
/// this handle loaded it. Sync treats a key-material write refused with this
/// message specially (the delta is NOT consumed; it is re-fetched after the
/// user reopens — Thomas's condition), so it is one shared, matched constant.
pub const VAULT_CHANGED_REOPEN: &str = "vault changed, reopen";

/// True when `e` is the cross-handle refusal (see [`VAULT_CHANGED_REOPEN`]).
pub fn is_vault_changed(e: &crate::Error) -> bool {
    matches!(e, crate::Error::Storage(m) if m == VAULT_CHANGED_REOPEN)
}

/// Transaction-scoped view of the store: the only way to write meta inside
/// [`Store::transaction`]. Mirrors `put_meta`/`delete_meta` so the atomic
/// paths don't hand-write SQL.
pub struct StoreTx<'a> {
    tx: &'a rusqlite::Transaction<'a>,
}

impl StoreTx<'_> {
    /// Read a meta row inside the transaction (the cross-handle guard reads
    /// `META_WRAPPED_KWK` after BEGIN IMMEDIATE has taken the write lock).
    pub fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .tx
            .query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()?)
    }
    pub fn put_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        self.tx.execute(
            "INSERT INTO meta(key,value) VALUES(?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }
    pub fn delete_meta(&self, key: &str) -> Result<()> {
        self.tx
            .execute("DELETE FROM meta WHERE key=?1", params![key])?;
        Ok(())
    }
}

/// Connection-level item upsert, for use inside [`Store::atomic`] (an
/// edit and its conflict marker, or a conflict copy + adoption + marker
/// clear, must commit together — a crash between them would silently
/// drop a concurrent edit).
pub(crate) fn upsert_conn(conn: &Connection, s: &SealedItem) -> Result<()> {
    conn.execute(
        "INSERT INTO items(id,item_type,version,nonce,ct,key_id) VALUES(?1,?2,?3,?4,?5,?6)
         ON CONFLICT(id) DO UPDATE SET item_type=excluded.item_type, version=excluded.version, nonce=excluded.nonce, ct=excluded.ct, key_id=excluded.key_id",
        params![s.id, item_type_str(s.item_type), s.version as i64, s.nonce.to_vec(), s.ct, s.key_id.to_vec()])?;
    Ok(())
}

/// Connection-level meta read, for use inside [`Store::atomic`].
pub(crate) fn get_meta_conn(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .optional()?)
}

/// Connection-level meta write, for use inside [`Store::atomic`].
pub(crate) fn put_meta_conn(conn: &Connection, key: &str, value: &[u8]) -> Result<()> {
    conn.execute(
        "INSERT INTO meta(key,value) VALUES(?1,?2)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn item_type_str(t: ItemType) -> &'static str {
    match t {
        ItemType::Login => "login",
    }
}
// Real round-trip parse (R9 spec §2.4, reviewer Q2): an unknown stored tag
// is a CHECKED error — never a guessed default. Before this fix the function
// silently returned `Login` for anything (the latent hazard that would make
// a future second `ItemType` fail to open, since the tag is bound into the
// AEAD AAD). Callers surface the error through `row_to_sealed`'s existing
// `FromSqlConversionFailure` guard.
fn item_type_from(s: &str) -> std::result::Result<ItemType, String> {
    match s {
        "login" => Ok(ItemType::Login),
        other => Err(format!("unknown item_type tag: {other}")),
    }
}

fn row_to_sealed(r: &rusqlite::Row) -> rusqlite::Result<SealedItem> {
    let nonce_vec: Vec<u8> = r.get(3)?;
    let nonce: [u8; 12] = nonce_vec.as_slice().try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Blob,
            "nonce must be 12 bytes".into(),
        )
    })?;
    // Checked conversion (never panics): a malformed key_id blob surfaces as
    // an Err, same guard as the nonce above.
    let key_id_vec: Vec<u8> = r.get(5)?;
    let key_id: [u8; 16] = key_id_vec.as_slice().try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Blob,
            "key_id must be 16 bytes".into(),
        )
    })?;
    let type_str: String = r.get(1)?;
    let item_type = item_type_from(&type_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, e.into())
    })?;
    Ok(SealedItem {
        id: r.get(0)?,
        item_type,
        version: r.get::<_, i64>(2)? as u64,
        key_id,
        nonce,
        ct: r.get(4)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Item, Login, VaultKey};
    #[test]
    fn atomic_commits_together_and_rolls_back_together() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        // Success: both writes persist.
        store
            .atomic(|conn| {
                conn.execute("INSERT INTO meta(key,value) VALUES('k1', X'01')", [])?;
                conn.execute("INSERT INTO meta(key,value) VALUES('k2', X'02')", [])?;
                Ok(())
            })
            .unwrap();
        assert!(store.get_meta("k1").unwrap().is_some());
        assert!(store.get_meta("k2").unwrap().is_some());
        // Error after a write: the write rolls back too — the pair never
        // commits half-way (a crash must not leave a current epoch with
        // no history row).
        let err = store
            .atomic(|conn| {
                conn.execute("INSERT INTO meta(key,value) VALUES('k3', X'03')", [])?;
                Err(crate::error::Error::Storage("boom".into()))
            })
            .unwrap_err();
        assert!(matches!(err, crate::error::Error::Storage(_)));
        assert!(store.get_meta("k3").unwrap().is_none());
    }

    #[test]
    fn upsert_get_list() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let vk = VaultKey::generate();
        let sealed = Item::new_login(Login {
            title: "A".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        })
        .seal(&vk, [0u8; 16])
        .unwrap();
        let id = sealed.id.clone();
        store.upsert(&sealed).unwrap();
        assert!(store.get(&id).unwrap().is_some());
        assert_eq!(store.list().unwrap().len(), 1);
    }
    #[test]
    fn get_returns_err_on_malformed_nonce_instead_of_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        // Insert a row with a deliberately wrong-length (8-byte) nonce blob,
        // bypassing the normal upsert() path which always writes 12 bytes.
        store
            .conn
            .execute(
                "INSERT INTO items(id,item_type,version,nonce,ct) VALUES(?1,?2,?3,?4,?5)",
                params!["bad-nonce-id", "login", 1i64, vec![0u8; 8], vec![0u8; 4]],
            )
            .unwrap();
        assert!(store.get("bad-nonce-id").is_err());
        assert!(store.list().is_err());
    }
    #[test]
    fn upsert_many_writes_all_items_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let vk = VaultKey::generate();
        let sealed: Vec<_> = ["A", "B", "C"]
            .iter()
            .map(|title| {
                Item::new_login(Login {
                    title: (*title).into(),
                    username: "u".into(),
                    password: "p".into(),
                    url: None,
                    notes: None,
                    totp: None,
                    conflict_of: None,
                    conflicted_at: None,
                })
                .seal(&vk, [0u8; 16])
                .unwrap()
            })
            .collect();
        let ids: Vec<_> = sealed.iter().map(|s| s.id.clone()).collect();
        store.upsert_many(&sealed).unwrap();
        assert_eq!(store.list().unwrap().len(), 3);
        for id in &ids {
            assert!(store.get(id).unwrap().is_some());
        }
    }
    #[test]
    fn non_zero_key_id_round_trips_through_upsert_and_get() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let vk = VaultKey::generate();
        let sealed = Item::new_login(Login {
            title: "A".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        })
        .seal(&vk, [7u8; 16])
        .unwrap();
        let id = sealed.id.clone();
        store.upsert(&sealed).unwrap();
        let got = store.get(&id).unwrap().unwrap();
        assert_eq!(got.key_id, [7u8; 16]);
        // And it still opens (v3, since key_id is bound in the AAD).
        assert_eq!(got.open(&vk).unwrap().title(), "A");
    }

    #[test]
    fn legacy_items_table_without_key_id_column_migrates_and_reads_epoch0() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        // Simulate a pre-rotation vault: create the OLD items table (no key_id
        // column) and insert a row directly, then let Store::open run the
        // idempotent ALTER-TABLE migration.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE items (
                    id TEXT PRIMARY KEY, item_type TEXT NOT NULL, version INTEGER NOT NULL,
                    nonce BLOB NOT NULL, ct BLOB NOT NULL);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO items(id,item_type,version,nonce,ct) VALUES(?1,?2,?3,?4,?5)",
                params!["legacy-1", "login", 1i64, vec![0u8; 12], vec![1u8; 8]],
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        let got = store.get("legacy-1").unwrap().unwrap();
        assert_eq!(
            got.key_id, [0u8; 16],
            "a pre-existing row must read as the epoch-0 sentinel after migration"
        );
        // Migration is idempotent: opening again must not fail or double-add.
        let store2 = Store::open(&path).unwrap();
        assert!(store2.get("legacy-1").unwrap().is_some());
    }

    #[test]
    fn transaction_commits_all_writes_or_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("v.db")).unwrap();
        store
            .transaction(|tx| {
                tx.put_meta("k1", b"v1")?;
                tx.put_meta("k2", b"v2")?;
                Ok(())
            })
            .unwrap();
        assert_eq!(store.get_meta("k1").unwrap().unwrap(), b"v1");
        assert_eq!(store.get_meta("k2").unwrap().unwrap(), b"v2");

        let err = store
            .transaction(|tx| {
                tx.put_meta("k3", b"v3")?;
                tx.delete_meta("k1")?;
                Err(crate::Error::Storage("injected".into()))
            })
            .unwrap_err();
        assert!(matches!(err, crate::Error::Storage(_)));
        assert!(store.get_meta("k3").unwrap().is_none());
        assert_eq!(store.get_meta("k1").unwrap().unwrap(), b"v1");
    }

    #[test]
    fn item_type_from_is_a_real_round_trip_parse() {
        assert_eq!(item_type_from("login").unwrap(), ItemType::Login);
        assert!(item_type_from("note").is_err());
        assert!(item_type_from("").is_err());
        assert_eq!(item_type_str(ItemType::Login), "login");
    }

    #[test]
    fn unknown_item_type_tag_errors_strictly_but_tolerant_list_skips() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let vk = crate::VaultKey::generate();
        let sealed = crate::Item::new_login(crate::Login {
            title: "A".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        })
        .seal(&vk, [0u8; 16])
        .unwrap();
        store.upsert(&sealed).unwrap();
        // A row a future second ItemType would write (tag this build doesn't
        // know), its body sealed under the v1 AAD (which doesn't bind the
        // type) so only the TAG parse discriminates.
        let future_id = "future-1";
        let pt = serde_json::to_vec(&crate::ItemBody::Login(crate::Login {
            title: "N".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        }))
        .unwrap();
        use ratchet_crypto::cipher::{generate_nonce, Cipher};
        let nonce = generate_nonce();
        let ct = Cipher::new(vk.as_bytes())
            .encrypt(&nonce, future_id.as_bytes(), &pt)
            .unwrap();
        store.insert_raw_row_for_test(future_id, "note", 1, &nonce, &ct, &[0u8; 16]);

        // Strict reads surface the unknown tag as an error, never a guessed
        // Login (spec §2.4 Q2).
        assert!(store.get("future-1").is_err());
        assert!(store.list().is_err());

        // The tolerant list (export selection) skips and counts it.
        let (items, skipped) = store.list_tolerant().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, sealed.id);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn meta_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        store.put_meta("wrapped_key", b"blob").unwrap();
        assert_eq!(store.get_meta("wrapped_key").unwrap().unwrap(), b"blob");
        assert!(store.get_meta("missing").unwrap().is_none());
    }
}
