// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use ratchet_crypto::cipher::{generate_key, generate_nonce, Cipher};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
const WRAP_AAD: &[u8] = b"rvault-vault-key-v1";

/// A named set of Argon2id cost parameters (memory KiB, iterations, lanes).
/// Used to pin the floor/ceiling constants below with a single ordering test.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Argon2Cost {
    m: u32,
    t: u32,
    p: u32,
}

/// Argon2id floors and ceiling — the named invariant (R9 spec §3.3, Harry's
/// must, settled in plan review):
///
/// - `FLOOR_MIN` is the ORIGINAL floor: 64 MiB, t=3, p=1 (the parameters
///   `WrappedKey` blobs have been written with since phase 1a). It is used
///   ONLY by the unlock-time range check in [`VaultKey::unwrap`], and it is
///   FROZEN FOREVER: the unlock check must never compare against
///   `FLOOR_CURRENT`. A future raise of `FLOOR_CURRENT` must not retroactively
///   brick every existing vault whose stored params sit at the old floor —
///   that is exactly the fail-closed wedge the rest of the design avoids.
/// - `FLOOR_CURRENT` is the cost for NEW wraps (`VaultKey::wrap`: vault
///   creation, KWK wraps). Raising it later is a one-line change affecting
///   only newly written blobs (`WrappedKey` persists its params).
///   `FLOOR_CURRENT.m` must stay within the app-extension memory budget
///   (Thomas's invariant, settled in R9 plan review): the AutoFill extension
///   on iOS is limited to ~120 MB and must keep its master-password fallback,
///   so the cost is raised in iterations, never memory. The unit test pinning
///   `FLOOR_CURRENT.m <= FLOOR_MIN.m` (64 MiB) sits right here so a future
///   raise can't quietly break the extension.
/// - `CEILING_MAX` is an upper bound on every stored param: a tampered
///   `m_cost` would otherwise make the next unlock attempt a huge allocation
///   (local-DoS / crash). Stored params outside `[FLOOR_MIN, CEILING_MAX]`
///   fail unlock hard, and the check is a pure integer comparison run BEFORE
///   any `Params::new` or allocation, so a tampered `m_cost` never becomes an
///   allocation attempt.
const FLOOR_MIN: Argon2Cost = Argon2Cost {
    m: 65536, // 64 MiB
    t: 3,
    p: 1,
};
/// t=6 target (t=4 if the on-device AutoFill measurement exceeds ~1 s — an R9
/// merge gate; memory is pinned at the floor either way).
const FLOOR_CURRENT: Argon2Cost = Argon2Cost {
    m: 65536,
    t: 6,
    p: 1,
};
const CEILING_MAX: Argon2Cost = Argon2Cost {
    m: 1048576, // 1 GiB
    t: 16,
    p: 4,
};

/// Argon2id params for TEST FIXTURES ONLY (1 MiB, t=1, p=1): negligible cost,
/// valid per-`WrappedKey` params (the params are persisted with the blob and
/// unwrap derives with whatever is stored, so fixtures exercise the identical
/// code paths). Reachable only in test builds: `cfg(test)` in rvault-core's
/// own tests, or the `cheap-test-kdf` feature which is enabled ONLY in the
/// dev-dependencies of workspace test crates. The range check in
/// `derive_luk` exempts EXACTLY these params (and nothing else) in such
/// builds; production builds can never produce or accept them.
#[cfg(any(test, feature = "cheap-test-kdf"))]
pub(crate) const TEST_FIXTURE_M_COST: u32 = 1024; // 1 MiB
#[cfg(any(test, feature = "cheap-test-kdf"))]
pub(crate) const TEST_FIXTURE_T_COST: u32 = 1;
#[cfg(any(test, feature = "cheap-test-kdf"))]
pub(crate) const TEST_FIXTURE_P_COST: u32 = 1;
#[cfg(any(test, feature = "cheap-test-kdf"))]
const TEST_FIXTURE_COST: Argon2Cost = Argon2Cost {
    m: TEST_FIXTURE_M_COST,
    t: TEST_FIXTURE_T_COST,
    p: TEST_FIXTURE_P_COST,
};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; KEY_LEN]);

impl VaultKey {
    pub fn generate() -> Self {
        VaultKey(generate_key())
    }
    pub fn from_bytes(b: [u8; KEY_LEN]) -> Self {
        VaultKey(b)
    }
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn wrap(&self, master_password: &[u8]) -> Result<WrappedKey> {
        self.wrap_with_cost(master_password, FLOOR_CURRENT)
    }

    /// Wrap at an explicit Argon2 cost (shared body of `wrap` and
    /// `wrap_new_vault`).
    fn wrap_with_cost(&self, master_password: &[u8], cost: Argon2Cost) -> Result<WrappedKey> {
        let mut salt = vec![0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let luk = derive_luk(master_password, &salt, cost.m, cost.t, cost.p)?;
        let cipher = Cipher::new(&luk);
        let nonce = generate_nonce();
        let ct = cipher.encrypt(&nonce, WRAP_AAD, &self.0)?;
        Ok(WrappedKey {
            salt,
            nonce,
            ct,
            m_cost: cost.m,
            t_cost: cost.t,
            p_cost: cost.p,
        })
    }

    /// Wrap for a NEW vault or KWK (vault creation, pairing bootstrap, legacy
    /// migration): the production params are [`FLOOR_CURRENT`]. In test
    /// builds (`cfg(test)` / the `cheap-test-kdf` dev-feature) this uses the
    /// negligible [`TEST_FIXTURE_COST`] instead so test fixtures don't pay
    /// production KDF cost; the persisted per-wrap params make the blobs
    /// equally valid and the unwrap path identical. `wrap` itself always
    /// writes production params — use it directly in params tests.
    pub(crate) fn wrap_new_vault(&self, master_password: &[u8]) -> Result<WrappedKey> {
        #[cfg(any(test, feature = "cheap-test-kdf"))]
        let cost = TEST_FIXTURE_COST;
        #[cfg(not(any(test, feature = "cheap-test-kdf")))]
        let cost = FLOOR_CURRENT;
        self.wrap_with_cost(master_password, cost)
    }

    pub fn unwrap(wrapped: &WrappedKey, master_password: &[u8]) -> Result<VaultKey> {
        // The stored params are range-checked inside `derive_luk` before any
        // allocation: frozen floor, never FLOOR_CURRENT; hard-fail, not warn
        // (a legitimate out-of-range blob cannot exist — rvault has only
        // ever written within the range — and failing closed on tampered key
        // wrapping matches the vault's posture everywhere else).
        // R9 device-measurement seam (the FLOOR_CURRENT t=6/t=4 merge gate):
        // in debug builds, log how long the Argon2 derivation took and the
        // params it ran at — NOTHING about the vault or password (Thomas's
        // telemetry rule: this line must never carry item or credential
        // data). To measure: build the app/AutoFill in DEBUG, unlock a vault
        // (ideally inside the AutoFill extension on a real device), and read
        // this line; it fires once per unwrap. Delete or re-gate once the
        // t=6-vs-t=4 decision lands.
        #[cfg(debug_assertions)]
        let kdf_timer = std::time::Instant::now();
        let luk = derive_luk(
            master_password,
            &wrapped.salt,
            wrapped.m_cost,
            wrapped.t_cost,
            wrapped.p_cost,
        )?;
        #[cfg(debug_assertions)]
        tracing::debug!(
            target: "rvault-kdf-timing",
            m_cost = wrapped.m_cost,
            t_cost = wrapped.t_cost,
            p_cost = wrapped.p_cost,
            elapsed_ms = kdf_timer.elapsed().as_millis(),
            "vault KDF unwrap timing"
        );
        let cipher = Cipher::new(&luk);
        let pt = Zeroizing::new(
            cipher
                .decrypt(&wrapped.nonce, WRAP_AAD, &wrapped.ct)
                .map_err(|_| Error::BadPassword)?,
        );
        // Zeroizing so this intermediate 32-byte key copy is wiped on drop,
        // same as the `pt` buffer it was copied from.
        let arr: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(
            pt.as_slice()
                .try_into()
                .map_err(|_| Error::Crypto("corrupt wrapped key".into()))?,
        );
        Ok(VaultKey(*arr))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WrappedKey {
    pub salt: Vec<u8>,
    pub nonce: [u8; 12],
    pub ct: Vec<u8>,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

/// Range-check Argon2id params `(m, t, p)` against `[FLOOR_MIN,
/// CEILING_MAX]` per parameter. Lives at the TOP of [`derive_luk`] so NO
/// caller can skip it (Thomas's review on the floors PR: the check must be
/// caller-proof, covering `crate::pair`'s persisted `SealedPairingJoinState`
/// as well as the vault-key wrap) and runs BEFORE any `Params::new` /
/// allocation, so a tampered `m_cost` fails on a cheap integer compare
/// instead of becoming a huge allocation. The strings name *stored* params
/// because the check also runs on `wrap`'s freshly generated params
/// (in-range by construction): a failure here is always about params that
/// were READ from somewhere an attacker can write.
fn check_cost_in_range(m_cost: u32, t_cost: u32, p_cost: u32) -> Result<()> {
    // Test builds only: fixtures wrap at TEST_FIXTURE_COST, which is below the
    // production floor — exempt exactly those params (and nothing else).
    // Production builds have no exemption and enforce the range for every
    // caller, which is what the floors tests pin.
    #[cfg(any(test, feature = "cheap-test-kdf"))]
    if (m_cost, t_cost, p_cost)
        == (
            TEST_FIXTURE_COST.m,
            TEST_FIXTURE_COST.t,
            TEST_FIXTURE_COST.p,
        )
    {
        return Ok(());
    }
    if m_cost < FLOOR_MIN.m || t_cost < FLOOR_MIN.t || p_cost < FLOOR_MIN.p {
        return Err(Error::Crypto(
            "stored argon2 params below the supported minimum".into(),
        ));
    }
    if m_cost > CEILING_MAX.m || t_cost > CEILING_MAX.t || p_cost > CEILING_MAX.p {
        return Err(Error::Crypto(
            "stored argon2 params above the supported maximum".into(),
        ));
    }
    Ok(())
}

/// Derive the Argon2id "local unwrap key" (LUK) used to wrap/unwrap the
/// `VaultKey`. Returns a `Zeroizing` buffer so the derived key material is
/// wiped on drop regardless of the caller's error-handling path.
///
/// The persisted-params range check ([`check_cost_in_range`]) runs here, at
/// the single chokepoint, so every password-derived key — the vault-key
/// wrap ([`VaultKey::unwrap`], [`VaultKey::wrap`]'s params are freshly
/// generated and in-range) and `crate::pair`'s password-based key that seals
/// device B's pending-join pairing state at rest (same Argon2id
/// construction, a different salt/AAD/domain — see
/// `pair::SealedPairingJoinState`'s docs) — validates its params before any
/// allocation, and no caller can drift into skipping it.
pub(crate) fn derive_luk(
    password: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    check_cost_in_range(m_cost, t_cost, p_cost)?;
    let params = Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|e| Error::Crypto(format!("argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; KEY_LEN];
    if let Err(e) = argon.hash_password_into(password, salt, &mut out) {
        out.zeroize();
        return Err(Error::Crypto(format!("argon2: {e}")));
    }
    Ok(Zeroizing::new(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrap_unwrap_roundtrip() {
        let vk = VaultKey::generate();
        // Fixture wrap (cheap in test builds); the params-specific real-cost
        // case is `wrap_persists_argon2_params_and_roundtrips` below.
        let w = vk.wrap_new_vault(b"correct horse").unwrap();
        let vk2 = VaultKey::unwrap(&w, b"correct horse").unwrap();
        assert_eq!(vk.as_bytes(), vk2.as_bytes());
    }
    #[test]
    fn wrong_password_fails() {
        let vk = VaultKey::generate();
        let w = vk.wrap_new_vault(b"correct horse").unwrap();
        assert!(matches!(
            VaultKey::unwrap(&w, b"wrong"),
            Err(crate::Error::BadPassword)
        ));
    }
    #[test]
    fn wrap_persists_argon2_params_and_roundtrips() {
        // Params test — deliberately the real-cost `wrap` (one t=FLOOR_CURRENT
        // derivation here, not the cheap fixture path).
        let vk = VaultKey::generate();
        let w = vk.wrap(b"correct horse").unwrap();
        assert_eq!(w.m_cost, FLOOR_CURRENT.m);
        assert_eq!(w.t_cost, FLOOR_CURRENT.t);
        assert_eq!(w.p_cost, FLOOR_CURRENT.p);
        let vk2 = VaultKey::unwrap(&w, b"correct horse").unwrap();
        assert_eq!(vk.as_bytes(), vk2.as_bytes());
    }

    /// Harry's pinned invariant (R9 spec §3.3): a `WrappedKey` blob written at
    /// the ORIGINAL floor (64 MiB/t=3/p=1 — what every existing vault has)
    /// still unwraps after `FLOOR_CURRENT` was raised. The unlock check
    /// compares against `FLOOR_MIN`, never `FLOOR_CURRENT`; if it ever
    /// compared against `FLOOR_CURRENT`, this blob would fail and every
    /// existing vault would brick on upgrade.
    #[test]
    fn original_floor_blob_still_unlocks_after_floor_current_raised() {
        let vk = VaultKey::generate();
        // Hand-build a blob at the original floor, bypassing `wrap` (which
        // now writes FLOOR_CURRENT).
        let mut salt = vec![0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let luk = derive_luk(
            b"correct horse",
            &salt,
            FLOOR_MIN.m,
            FLOOR_MIN.t,
            FLOOR_MIN.p,
        )
        .expect("derive at original floor");
        let cipher = Cipher::new(&luk);
        let nonce = generate_nonce();
        let ct = cipher.encrypt(&nonce, WRAP_AAD, vk.as_bytes()).unwrap();
        let legacy = WrappedKey {
            salt,
            nonce,
            ct,
            m_cost: FLOOR_MIN.m,
            t_cost: FLOOR_MIN.t,
            p_cost: FLOOR_MIN.p,
        };
        const {
            assert!(
                FLOOR_CURRENT.t > FLOOR_MIN.t || FLOOR_CURRENT.m > FLOOR_MIN.m,
                "precondition: FLOOR_CURRENT must actually be raised, or this test proves nothing"
            );
        }
        let vk2 = VaultKey::unwrap(&legacy, b"correct horse").unwrap();
        assert_eq!(vk.as_bytes(), vk2.as_bytes());
    }

    #[test]
    fn below_floor_params_fail_unlock() {
        let vk = VaultKey::generate();
        let mut w = vk.wrap_new_vault(b"correct horse").unwrap();
        // Cheap fixture wraps carry t=1/p=1 (below the production floor and
        // exempt as a FULL triple only) — pin the untouched params inside the
        // production range so ONLY the tampered dimension decides the outcome.
        w.m_cost = 32768; // 32 MiB — below the 64 MiB floor
        w.t_cost = FLOOR_MIN.t;
        w.p_cost = FLOOR_MIN.p;
        assert!(matches!(
            VaultKey::unwrap(&w, b"correct horse"),
            Err(crate::Error::Crypto(msg)) if msg == "stored argon2 params below the supported minimum"
        ));
    }

    /// Thomas's should-fix: a tampered m_cost (2^31) must fail on the cheap
    /// integer check BEFORE any allocation — assert the rejection is far
    /// faster than even one legitimate derivation would take.
    #[test]
    fn above_ceiling_params_fail_fast_without_allocating() {
        let vk = VaultKey::generate();
        let mut w = vk.wrap_new_vault(b"correct horse").unwrap();
        // As in `below_floor_params_fail_unlock`: pin t/p inside the
        // production range so only the tampered m decides.
        w.m_cost = 1 << 31;
        w.t_cost = FLOOR_MIN.t;
        w.p_cost = FLOOR_MIN.p;
        let start = std::time::Instant::now();
        let result = VaultKey::unwrap(&w, b"correct horse");
        let elapsed = start.elapsed();
        let outcome = match &result {
            Ok(_) => "Ok(..)".to_string(),
            Err(e) => e.to_string(),
        };
        assert!(
            matches!(
                result,
                Err(crate::Error::Crypto(msg)) if msg == "stored argon2 params above the supported maximum"
            ),
            "got {outcome}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "ceiling check must run before any Argon2 work (took {elapsed:?})"
        );
    }

    /// Per-parameter ordering pin: FLOOR_MIN <= FLOOR_CURRENT <= CEILING_MAX.
    /// Compile-time: a future re-pin that violates the ordering fails the build.
    #[test]
    fn floor_ordering_is_pinned() {
        const {
            assert!(FLOOR_MIN.m <= FLOOR_CURRENT.m && FLOOR_CURRENT.m <= CEILING_MAX.m);
            assert!(FLOOR_MIN.t <= FLOOR_CURRENT.t && FLOOR_CURRENT.t <= CEILING_MAX.t);
            assert!(FLOOR_MIN.p <= FLOOR_CURRENT.p && FLOOR_CURRENT.p <= CEILING_MAX.p);
        }
    }

    /// Thomas's extension-budget invariant: FLOOR_CURRENT's memory must stay
    /// within the app-extension budget (iOS AutoFill is limited to ~120 MB and
    /// keeps its master-password fallback), so the cost is raised in
    /// iterations, never memory. Compile-time: a future raise of
    /// FLOOR_CURRENT.m past the frozen floor memory fails the build.
    #[test]
    fn floor_current_memory_stays_within_extension_budget() {
        const {
            assert!(
                FLOOR_CURRENT.m <= FLOOR_MIN.m,
                "FLOOR_CURRENT.m must stay <= the frozen floor memory (64 MiB) — \
                 iOS AutoFill extensions are memory-limited and must keep the \
                 master-password fallback"
            );
        }
    }
}
