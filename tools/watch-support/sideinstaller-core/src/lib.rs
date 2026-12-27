//! Trimmed embed of SideInstaller by FrizzleM & Cyberfilo: only the Apple ID
//! sign-in FFI (`si_apple_signin`, `si_signing_account`,
//! `si_sign_session_free`, `si_string_free`) over the vendored isideload
//! engine. Module code copied verbatim from rust-core; see
//! ../../SIDEINSTALLER-NOTICE.md for attribution and changes.

mod account;
mod anisette_headers;
mod apple_session;
mod client_config;
mod error_text;
mod ffi_util;
mod team;

use std::ffi::{c_char, c_void};

pub use account::{SignSession, TeamCb, TwoFactorCb};

/// Free any char* returned by this library.
///
/// # Safety
/// `p` must be null or a pointer returned by this library.
#[no_mangle]
pub unsafe extern "C" fn si_string_free(p: *mut c_char) {
    if !p.is_null() {
        drop(std::ffi::CString::from_raw(p));
    }
}

/// Open a developer session + build the signer. BLOCKS — call off the main
/// thread. See `account::apple_signin`.
///
/// # Safety
/// See `account::apple_signin`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn si_apple_signin(
    apple_id: *const c_char,
    password: *const c_char,
    anisette_url: *const c_char,
    machine_name: *const c_char,
    storage_dir: *const c_char,
    remember_session: i32,
    team_id: *const c_char,
    twofa_cb: TwoFactorCb,
    team_cb: TeamCb,
    ctx: *mut c_void,
    out_session: *mut *mut SignSession,
    out_summary: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    account::apple_signin(
        apple_id, password, anisette_url, machine_name, storage_dir, remember_session, team_id,
        twofa_cb, team_cb, ctx, out_session, out_summary, out_error,
    )
}

/// The sign-in an app needs to renew its own provisioning profile, as JSON:
/// {team_id, adsid, token, token_expires, anisette_identifier,
/// anisette_adi_pb}. See `account::signing_account`.
///
/// # Safety
/// See `account::signing_account`.
#[no_mangle]
pub unsafe extern "C" fn si_signing_account(
    session: *mut SignSession,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    account::signing_account(session, out_json, out_error)
}

/// Free a sign session.
///
/// # Safety
/// `session` must be null or a pointer from `si_apple_signin`.
#[no_mangle]
pub unsafe extern "C" fn si_sign_session_free(session: *mut SignSession) {
    account::sign_session_free(session)
}

/// Anisette headers JSON via the embedded engine (bypasses AnisetteKit).
/// See `anisette_headers::anisette_headers`.
///
/// # Safety
/// See `anisette_headers::anisette_headers`.
#[no_mangle]
pub unsafe extern "C" fn si_anisette_headers(
    server: *const c_char,
    storage_dir: *const c_char,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    anisette_headers::anisette_headers(server, storage_dir, out_json, out_error)
}
