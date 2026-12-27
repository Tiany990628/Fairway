//! Apple ID sign-in and IPA signing via `isideload`. Only its signing path is
//! used; installing happens over the app's own RSD tunnel.
//!
//! `si_apple_signin` logs in, opens a developer session on the team the caller
//! names or picks (`team.rs`), and returns an opaque `SignSession`.
//! `si_sign_ipa` then signs an IPA with it, registering the App ID, profile and
//! certificate along the way.

use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{prelude::BASE64_STANDARD, Engine as _};
use isideload::{
    anisette::remote_v3::{state::AnisetteState, state_key_for},
    auth::apple_account::{TwoFactorCallbackParams, TwoFactorCallbackResponse},
    dev::{
        app_groups::AppGroupsApi,
        app_ids::{AppIdsApi, ListAppIdsResponse},
    },
    sideload::{
        builder::MaxCertsBehavior,
        cert_identity::CertificateIdentity,
        sideloader::{MemoryLimit, Sideloader},
        SideloaderBuilder, TeamSelection,
    },
    util::{fs_storage::FsStorage, storage::SideloadingStorage},
};

use rootcause::Report;
use serde::{Deserialize, Serialize};

use crate::apple_session;
use crate::error_text::report_text;
use crate::ffi_util::cstr;
use crate::team;

/// `int (*)(void *ctx, const char *teams_json, char *out_buf, size_t buf_len)`.
///
/// Asked when the account is on more than one developer team and the caller
/// named none of them. `teams_json` lists them in Apple's order, each a
/// [`team::Choice`]. Swift writes the picked team's ID, NUL-terminated, into
/// `out_buf` and returns 1, or returns 0 to stop the sign-in.
pub type TeamCb = Option<
    extern "C" fn(
        ctx: *mut c_void,
        teams_json: *const c_char,
        out_buf: *mut c_char,
        buf_len: usize,
    ) -> i32,
>;

/// `int (*)(void *ctx, const char *request_json, char *out_buf, size_t buf_len)`.
///
/// `request_json` is a [`TwoFactorRequest`]: what Apple is waiting for. Swift
/// writes a NUL-terminated [`TwoFactorAnswer`] as JSON into `out_buf` and
/// returns 1, or returns 0 if the user cancelled.
pub type TwoFactorCb = Option<
    extern "C" fn(
        ctx: *mut c_void,
        request_json: *const c_char,
        out_buf: *mut c_char,
        buf_len: usize,
    ) -> i32,
>;

/// What the 2FA prompt is being asked for.
#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TwoFactorRequest {
    /// Where the pending code went: `device`, `sms` or `voice`. `choose` when
    /// the last method failed and nothing is pending.
    method: &'static str,
    selected_number_id: Option<u32>,
    last_error: Option<String>,
    numbers: Vec<TwoFactorNumber>,
}

#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TwoFactorNumber {
    id: u32,
    /// Masked by Apple, as in `+39 ••• ••• ••89`.
    number: String,
    /// `sms` or `voice`, or empty when Apple doesn't say. A `voice` number
    /// can't take a text.
    push_mode: String,
}

impl From<&TwoFactorCallbackParams> for TwoFactorRequest {
    fn from(params: &TwoFactorCallbackParams) -> Self {
        let method = if params.unknown {
            "choose"
        } else if params.voice {
            "voice"
        } else if params.sms {
            "sms"
        } else {
            "device"
        };
        TwoFactorRequest {
            method,
            selected_number_id: params.selected_number_id,
            last_error: params.last_error.clone(),
            numbers: params
                .numbers
                .iter()
                .map(|n| TwoFactorNumber {
                    id: n.id,
                    number: n.number_with_dial_code.clone(),
                    push_mode: n.push_mode.clone(),
                })
                .collect(),
        }
    }
}

/// The user's reply, as Swift sends it.
#[derive(Deserialize, Debug, PartialEq)]
#[serde(tag = "action", rename_all = "lowercase")]
pub(crate) enum TwoFactorAnswer {
    Code { code: String },
    Sms { id: u32 },
    Voice { id: u32 },
    Devices,
    Resend,
}

impl From<TwoFactorAnswer> for TwoFactorCallbackResponse {
    fn from(answer: TwoFactorAnswer) -> Self {
        match answer {
            TwoFactorAnswer::Code { code } => Self::SubmitCode(code.trim().to_string()),
            TwoFactorAnswer::Sms { id } => Self::SendSms(id),
            TwoFactorAnswer::Voice { id } => Self::CallNumber(id),
            TwoFactorAnswer::Devices => Self::SendToDevices,
            TwoFactorAnswer::Resend => Self::ResendCode,
        }
    }
}

/// Opaque handle owning the tokio runtime and the built Sideloader.
pub struct SignSession {
    rt: tokio::runtime::Runtime,
    sideloader: Sideloader,
    /// Stored because `Sideloader` doesn't expose it; `account_config` needs it
    /// to look up the signing identity the same way `sign_app` does.
    storage_dir: PathBuf,
    /// The anisette server signed in through. Each server family keeps its
    /// own identity, and the hand-offs carry the one this session's token
    /// was issued to (`state_key_for`).
    anisette_url: String,
}

impl SignSession {
    /// The provisioned anisette identity this session signed in with.
    fn anisette_state(&self, storage: &FsStorage) -> Result<(AnisetteState, Vec<u8>), String> {
        let key = state_key_for(storage, &self.anisette_url);
        let raw = storage
            .retrieve_data(&key)
            .map_err(|e| format!("could not read the anisette state: {e}"))?
            .ok_or("no anisette state stored yet — sign in first")?;
        let state: AnisetteState = plist::from_bytes(&raw)
            .map_err(|e| format!("could not parse the anisette state: {e}"))?;
        let adi_pb = state
            .adi_pb
            .clone()
            .ok_or("this device hasn't been provisioned with the anisette server yet")?;
        Ok((state, adi_pb))
    }
}

// Used only through its own runtime, serialized by Swift on one queue.
unsafe impl Send for SignSession {}

/// Wraps the 2FA callback context so it can cross thread boundaries.
pub(crate) struct TwoFaCtx(pub(crate) *mut c_void);
unsafe impl Send for TwoFaCtx {}
unsafe impl Sync for TwoFaCtx {}

unsafe fn opt(p: *const c_char, default: &str) -> String {
    if p.is_null() {
        return default.to_string();
    }
    CStr::from_ptr(p).to_str().unwrap_or(default).to_string()
}

/// Build the 2FA closure that bridges to Swift, shared with `certs.rs`. The
/// callback blocks until the user answers, so the future is already resolved.
pub(crate) fn make_2fa(
    cb: TwoFactorCb,
    ctx: TwoFaCtx,
) -> impl Fn(TwoFactorCallbackParams) -> std::future::Ready<Result<TwoFactorCallbackResponse, Report>>
       + Send
       + Sync {
    move |params| std::future::ready(Ok(ask_swift(cb, &ctx, &params)))
}

fn ask_swift(
    cb: TwoFactorCb,
    ctx: &TwoFaCtx,
    params: &TwoFactorCallbackParams,
) -> TwoFactorCallbackResponse {
    let Some(cb) = cb else {
        return TwoFactorCallbackResponse::Abort;
    };
    let request = serde_json::to_string(&TwoFactorRequest::from(params))
        .ok()
        .and_then(|json| CString::new(json).ok());
    let Some(request) = request else {
        tracing::error!("2FA: couldn't encode the prompt for Swift; aborting");
        return TwoFactorCallbackResponse::Abort;
    };
    let mut buf = vec![0u8; 512];
    let rc = cb(ctx.0, request.as_ptr(), buf.as_mut_ptr() as *mut c_char, buf.len());
    if rc == 0 {
        return TwoFactorCallbackResponse::Abort;
    }
    // Read the NUL-terminated answer Swift wrote into the buffer.
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    parse_answer(&buf[..end])
}

fn parse_answer(bytes: &[u8]) -> TwoFactorCallbackResponse {
    match serde_json::from_slice::<TwoFactorAnswer>(bytes) {
        Ok(answer) => answer.into(),
        Err(e) => {
            tracing::error!("2FA: unreadable answer from Swift ({e}); aborting");
            TwoFactorCallbackResponse::Abort
        }
    }
}

/// Asks Swift which of `choices` signs, through `cb`, shared with `certs.rs`.
/// The callback blocks until the user answers. Returns the picked team's ID,
/// or None when they picked none. Without a callback, the first team signs,
/// as before teams could be picked.
pub(crate) fn ask_team(cb: TeamCb, ctx: &TwoFaCtx, choices: &[team::Choice]) -> Option<String> {
    let Some(cb) = cb else {
        return choices.first().map(|c| c.team_id.clone());
    };
    let request = serde_json::to_string(choices)
        .ok()
        .and_then(|json| CString::new(json).ok());
    let Some(request) = request else {
        tracing::error!("Teams: couldn't encode the question for Swift; stopping");
        return None;
    };
    let mut buf = vec![0u8; 64];
    let rc = cb(ctx.0, request.as_ptr(), buf.as_mut_ptr() as *mut c_char, buf.len());
    if rc == 0 {
        return None;
    }
    // Read the NUL-terminated team ID Swift wrote into the buffer.
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let answer = String::from_utf8_lossy(&buf[..end]).trim().to_string();
    (!answer.is_empty()).then_some(answer)
}

/// Log in, open a developer session, and build a Sideloader. Returns 0 on
/// success; free the session with `si_sign_session_free`.
///
/// `team_id` is the team to sign with, the one the caller remembers for this
/// Apple ID; NULL or empty for none. When the account isn't on it and is on
/// more than one team, `team_cb` is asked which (see [`team::pick`]).
///
/// # Safety
/// All `*const c_char` args must be null or valid C strings; the out pointers
/// must be valid and writable.
#[allow(clippy::too_many_arguments)]
pub unsafe fn apple_signin(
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
    let password = opt(password, "");
    let anisette_url = opt(anisette_url, "https://ani.sidestore.io");
    let machine_name = opt(machine_name, "SideInstaller");
    let storage_dir = opt(storage_dir, ".");
    let apple_id = apple_session::normalized(Path::new(&storage_dir), &opt(apple_id, ""));
    let wanted = opt(team_id, "").trim().to_string();
    let twofa = make_2fa(twofa_cb, TwoFaCtx(ctx));
    let team_ctx = TwoFaCtx(ctx);

    let result = catch_unwind(AssertUnwindSafe(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to start runtime: {e}"))?;

        let sideloader = rt.block_on(async {
            let (mut dev_session, teams) = apple_session::open(
                &apple_id,
                &password,
                &anisette_url,
                Path::new(&storage_dir),
                remember_session != 0,
                twofa,
                "Apple ID",
            )
            .await?;
            // `open` has just listed the teams, so the one that signs is
            // handed over rather than listed again.
            let team = team::pick(
                &mut dev_session,
                teams,
                Some(wanted.as_str()).filter(|id| !id.is_empty()),
                |choices| ask_team(team_cb, &team_ctx, choices),
                "Apple ID",
            )
            .await?;
            let summary = team::summary(&team);
            tracing::info!("Developer session OK; building sideloader ({summary})");

            let mut sideloader = SideloaderBuilder::new(dev_session, apple_id.clone())
                .team_selection(TeamSelection::First)
                .max_certs_behavior(MaxCertsBehavior::Error)
                .storage(Box::new(FsStorage::new(PathBuf::from(&storage_dir))))
                .machine_name(machine_name.clone())
                .build();
            sideloader.set_team(team);
            Ok::<_, String>((sideloader, summary))
        })?;

        Ok::<_, String>((rt, sideloader))
    }));

    match result {
        Ok(Ok((rt, (sideloader, summary)))) => {
            let session = Box::new(SignSession {
                rt,
                sideloader,
                storage_dir: PathBuf::from(&storage_dir),
                anisette_url,
            });
            *out_session = Box::into_raw(session);
            *out_summary = cstr(summary);
            0
        }
        Ok(Err(e)) => {
            *out_error = cstr(e);
            1
        }
        Err(_) => {
            *out_error = cstr("panic during Apple ID sign-in");
            2
        }
    }
}

/// The error text for a `sign_app` that failed. A failed device registration
/// is left without the `sign_app failed: ` prefix, since nothing was signed
/// and the app shows its own guide for it. The report prints each error after
/// a bullet, so the first line is read without it.
fn sign_failure_text(report: &Report) -> String {
    let message = report_text(report);
    if apple_session::first_line(&message).starts_with("device registration failed") {
        message
    } else {
        format!("sign_app failed: {message}")
    }
}

/// Sign the IPA at `ipa_path`, setting `*out_signed_path` to the `.app` bundle.
///
/// `udid` is registered with the team before the profile is requested, or Apple
/// rejects it with error 8220. A failure there contains `device registration
/// failed for UDID <udid>:`, which the app looks for anywhere in the text (the
/// line starts with the report's bullet). Empty `udid` skips this.
///
/// `pairing_file_path` is the pairing file used to reach that device. When the
/// IPA is AltStore, its RPPairing record goes into the bundle, as AltServer
/// does (see [`altstore_pairing_file`]). Empty or NULL bundles none.
///
/// `entitlements_path` is a plist of entitlements the user picked, signed in
/// on top of the profile's (isideload change 18). Empty or NULL adds none.
///
/// # Safety
/// `session` must be a valid pointer from `apple_signin`; out pointers valid.
#[allow(clippy::too_many_arguments)]
pub unsafe fn sign_ipa(
    session: *mut SignSession,
    ipa_path: *const c_char,
    udid: *const c_char,
    device_name: *const c_char,
    pairing_file_path: *const c_char,
    memory_limit: MemoryLimit,
    app_group: bool,
    entitlements_path: *const c_char,
    out_signed_path: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if session.is_null() {
        *out_error = cstr("null session");
        return 2;
    }
    let session = &mut *session;
    let ipa_path = opt(ipa_path, "");
    let udid = opt(udid, "");
    let device_name = opt(device_name, "");
    let pairing_file = altstore_pairing_file(&opt(pairing_file_path, ""));
    let entitlements_path = opt(entitlements_path, "");
    let extra_entitlements = if entitlements_path.is_empty() {
        None
    } else {
        match plist::Value::from_file(&entitlements_path).map(plist::Value::into_dictionary) {
            Ok(Some(dict)) => Some(dict),
            Ok(None) => {
                *out_error = cstr("the entitlements file isn't a dictionary of entitlements");
                return 1;
            }
            Err(e) => {
                *out_error = cstr(format!("couldn't read the entitlements file: {e}"));
                return 1;
            }
        }
    };

    let result = catch_unwind(AssertUnwindSafe(|| {
        session.rt.block_on(async {
            // The provisioning profile needs a registered device; `sign_app`
            // registers it alongside its other requests to Apple.
            let name = if device_name.is_empty() {
                "iPhone"
            } else {
                device_name.as_str()
            };
            let device = if udid.is_empty() {
                tracing::warn!(
                    "No device UDID provided; skipping registration — provisioning \
                     profile download may fail with developer error 8220."
                );
                None
            } else {
                tracing::info!("Registering device {udid} with the team while signing");
                Some((name, udid.as_str()))
            };

            tracing::info!("Signing IPA at {ipa_path}");
            let (signed, _special) = session
                .sideloader
                .sign_app(
                    PathBuf::from(&ipa_path),
                    None,
                    memory_limit,
                    app_group,
                    device,
                    pairing_file.as_deref(),
                    extra_entitlements.as_ref(),
                )
                .await
                .map_err(|e| sign_failure_text(&e))?;
            Ok::<_, String>(signed.to_string_lossy().to_string())
        })
    }));

    match result {
        Ok(Ok(path)) => {
            tracing::info!("Signed bundle at {path}");
            *out_signed_path = cstr(path);
            0
        }
        Ok(Err(e)) => {
            *out_error = cstr(e);
            1
        }
        Err(_) => {
            *out_error = cstr("panic during signing");
            2
        }
    }
}

/// The RPPairing record in the pairing file at `path`, re-serialized by idevice
/// as AltServer's `rp_pairing_file_to_bytes` writes it, for AltStore's bundle.
///
/// AltStore Classic 2.3 only connects with an RPPairing record (`OnDeviceClient`
/// refuses one without `private_key`) and takes a bundled file without checking
/// it, so a lockdown-only file, or a merged one as is, must not go in. None
/// when there is no usable record; AltStore then pairs on its own.
fn altstore_pairing_file(_path: &str) -> Option<Vec<u8>> {
    // Trimmed embed: no idevice crate (would duplicate minimuxer symbols);
    // pairing-file hand-off is not part of sign-in.
    None
}

/// Build the `Account.sideconf` JSON that SideStore imports on launch, setting
/// `*out_json` to it.
///
/// SideStore can only sign with a certificate whose private key it has; without
/// this file it revokes our certificate and re-signs itself on first sign-in.
/// `LaunchViewController.detectAndImportAccountFile` reads the file from
/// SideStore's Documents, imports the certificate and deletes the file. Swift
/// writes it there over the tunnel.
///
/// The Apple ID password is **not** included: SideStore asks for it anyway, and
/// the file sits as plaintext in a Files-visible folder until it's imported.
///
/// Only looks up an existing certificate (never creates or revokes one), so an
/// IPA must have been signed first.
///
/// # Safety
/// `session` must be a valid pointer from `apple_signin`; out pointers valid.
pub unsafe fn account_config(
    session: *mut SignSession,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if session.is_null() {
        *out_error = cstr("null session");
        return 2;
    }
    let session = &mut *session;

    let result = catch_unwind(AssertUnwindSafe(|| {
        let storage = FsStorage::new(session.storage_dir.clone());

        // SideStore wants the same two values isideload hands the anisette
        // server, encoded the same way: base64 of the 16 identifier bytes, and
        // base64 of the provisioned adi.pb. They're the identity this session
        // signed in with, which Apple has just seen pass its second factor.
        let (anisette_identifier, anisette_adi_blob) = {
            let (state, adi_pb) = session.anisette_state(&storage)?;
            (
                BASE64_STANDARD.encode(state.keychain_identifier),
                BASE64_STANDARD.encode(adi_pb),
            )
        };

        session.rt.block_on(async {
            let team = session
                .sideloader
                .get_team()
                .await
                .map_err(|e| format!("get_team: {}", report_text(&e)))?;
            let email = session.sideloader.get_email().to_string();

            tracing::info!("Looking up the signing certificate to hand over");
            let identity = CertificateIdentity::retrieve_existing(
                &email,
                session.sideloader.get_dev_session(),
                &team,
                &storage,
            )
            .await
            .map_err(|e| format!("certificate lookup failed: {}", report_text(&e)))?
            .ok_or_else(|| {
                "no certificate for SideInstaller's signing key on this Apple ID yet — \
                 install an app first, which is what creates it"
                    .to_string()
            })?;

            // The machine id is the password AltStore-family apps expect a
            // handed-over p12 to carry.
            let cert_password = identity.machine_id.clone();
            let p12 = identity
                .as_p12(&cert_password)
                .await
                .map_err(|e| format!("failed to build the PKCS#12 archive: {e}"))?;

            let payload = serde_json::json!({
                "version": "2.0",
                "email": email,
                "certificateData": BASE64_STANDARD.encode(&p12),
                "certType": "encrypted",
                "certificatePassword": cert_password,
                "anisetteIdentifier": anisette_identifier,
                "anisetteAdiBlob": anisette_adi_blob,
            });

            tracing::info!(
                "Built account config for certificate {} ({} byte p12)",
                identity.get_serial_number(),
                p12.len()
            );
            Ok::<_, String>(payload.to_string())
        })
    }));

    match result {
        Ok(Ok(json)) => {
            *out_json = cstr(json);
            0
        }
        Ok(Err(e)) => {
            *out_error = cstr(e);
            1
        }
        Err(_) => {
            *out_error = cstr("panic while building the account config");
            2
        }
    }
}

/// The sign-in an app needs to renew its own provisioning profile, as Swift
/// decodes it: the developer-portal token, the account it belongs to and the
/// anisette identity it was issued to. No password.
#[derive(Serialize)]
struct SigningAccount {
    team_id: String,
    adsid: String,
    token: String,
    /// Unix seconds of the token's expiry as Apple stated it; 0 if it gave none.
    token_expires: u64,
    /// The identity's 16 bytes and its provisioning (`adi.pb`), base64-encoded.
    anisette_identifier: String,
    anisette_adi_pb: String,
}

/// Set `*out_json` to the [`SigningAccount`] this session is signed in with,
/// for Madeira, which then asks Apple for its own profiles (the way SideStore
/// refreshes from a stored token). Reads what the session and the anisette
/// state already hold: nothing is asked of Apple.
///
/// # Safety
/// `session` must be a valid pointer from `apple_signin`; out pointers valid.
pub unsafe fn signing_account(
    session: *mut SignSession,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if session.is_null() {
        *out_error = cstr("null session");
        return 2;
    }
    let session = &mut *session;

    let result = catch_unwind(AssertUnwindSafe(|| {
        let storage = FsStorage::new(session.storage_dir.clone());
        let (state, adi_pb) = session.anisette_state(&storage)?;

        session.rt.block_on(async {
            let team = session
                .sideloader
                .get_team()
                .await
                .map_err(|e| format!("get_team: {}", report_text(&e)))?;
            let dev = session.sideloader.get_dev_session();
            let token = dev.token();
            serde_json::to_string(&SigningAccount {
                team_id: team.team_id,
                adsid: dev.adsid().to_string(),
                token: token.token.clone(),
                token_expires: apple_session::stated_expiry(token.expiry).unwrap_or(0),
                anisette_identifier: BASE64_STANDARD.encode(state.keychain_identifier),
                anisette_adi_pb: BASE64_STANDARD.encode(adi_pb),
            })
            .map_err(|e| format!("serialize the signing account: {e}"))
        })
    }));

    match result {
        Ok(Ok(json)) => {
            *out_json = cstr(json);
            0
        }
        Ok(Err(e)) => {
            *out_error = cstr(e);
            1
        }
        Err(_) => {
            *out_error = cstr("panic while reading the signing account");
            2
        }
    }
}

/// What signing an app would cost in App IDs, for the confirmation before it.
#[derive(Serialize, Debug, PartialEq)]
struct AppIdQuota {
    /// The identifiers `sign_app` would register: the main app's, unless the
    /// team has it already. Extensions don't get one.
    new_ids: Vec<String>,
    /// How many more Apple says the team can register now. None when Apple
    /// doesn't say or reports a negative number (`register_app_ids` skips its
    /// own check then too).
    available: Option<u64>,
    /// The team's limit, 10 for a free Apple ID; None when Apple doesn't say.
    max: Option<u64>,
    /// Unix seconds when the soonest of the team's App IDs expires, freeing
    /// its slot.
    next_expiry: Option<u64>,
}

/// The quota for signing an app whose main bundle ID is `bundle_id` (as the
/// IPA has it) against the team's App IDs as listed. `sign_app` registers one
/// App ID, the bundle ID suffixed by the team ID (`Application::update_bundle_id`);
/// extensions are signed with the main app's profile and get none.
fn app_id_quota(bundle_id: &str, team_id: &str, listing: &ListAppIdsResponse) -> AppIdQuota {
    let main_id = format!("{bundle_id}.{team_id}");
    let new_ids = if listing.app_ids.iter().any(|a| a.identifier == main_id) {
        Vec::new()
    } else {
        vec![main_id]
    };
    let next_expiry = listing
        .app_ids
        .iter()
        .filter_map(|a| a.expiration_date)
        .filter_map(|d| SystemTime::from(d).duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .min();
    AppIdQuota {
        new_ids,
        available: listing.available_quantity.and_then(|n| u64::try_from(n).ok()),
        max: listing.max_quantity,
        next_expiry,
    }
}

/// Set `*out_json` to the [`AppIdQuota`] for signing an app whose main bundle
/// ID is `bundle_id`. Lists the team's App IDs, as signing does first;
/// registers nothing.
///
/// # Safety
/// `session` must be a valid pointer from `apple_signin`; out pointers valid.
pub unsafe fn appid_quota(
    session: *mut SignSession,
    bundle_id: *const c_char,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if session.is_null() {
        *out_error = cstr("null session");
        return 2;
    }
    let session = &mut *session;
    let bundle_id = opt(bundle_id, "").trim().to_string();
    if bundle_id.is_empty() {
        *out_error = cstr("no bundle ID");
        return 2;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        session.rt.block_on(async {
            let team = session
                .sideloader
                .get_team()
                .await
                .map_err(|e| format!("get_team: {}", report_text(&e)))?;
            let listing = session
                .sideloader
                .get_dev_session()
                .list_app_ids(&team, None)
                .await
                .map_err(|e| format!("list app IDs failed: {}", report_text(&e)))?;
            let quota = app_id_quota(&bundle_id, &team.team_id, &listing);
            tracing::info!(
                "App IDs: {} new for this app, {:?} of {:?} available",
                quota.new_ids.len(),
                quota.available,
                quota.max
            );
            serde_json::to_string(&quota).map_err(|e| format!("serialize the App ID quota: {e}"))
        })
    }));

    match result {
        Ok(Ok(json)) => {
            *out_json = cstr(json);
            0
        }
        Ok(Err(e)) => {
            *out_error = cstr(e);
            1
        }
        Err(_) => {
            *out_error = cstr("panic while checking App IDs");
            2
        }
    }
}

/// Whether `app_id`, an installed app's bundle ID, is one `sign_app` registers
/// for the team `team_id`: the app's own bundle ID suffixed by the team ID.
fn is_team_app_id(app_id: &str, team_id: &str) -> bool {
    !team_id.is_empty()
        && app_id
            .strip_suffix(team_id)
            .and_then(|rest| rest.strip_suffix('.'))
            .is_some_and(|bundle_id| !bundle_id.is_empty())
}

/// The team's App ID whose identifier is `app_id`, if it's listed still.
fn listed_app_id(
    listing: &ListAppIdsResponse,
    app_id: &str,
) -> Option<isideload::dev::app_ids::AppId> {
    listing.app_ids.iter().find(|a| a.identifier == app_id).cloned()
}

/// Set `*out_profile` to a new provisioning profile, base64-encoded, for the
/// installed app whose bundle ID is `app_id` (team suffix included), so that
/// it can be refreshed without being signed again.
///
/// An App ID the team still has is used as it is, which leaves what the
/// profile grants as it was. One Apple has expired is registered again and
/// given what the app's profile granted before: the app group `app_group`,
/// when there is one, and Increased Memory Limit when `memory_limit` is set.
/// The caller compares the two profiles, so what Apple refuses here ends in
/// the app being signed again. Never asks for a certificate, so it can't
/// revoke one.
///
/// # Safety
/// `session` must be a valid pointer from `apple_signin`; string pointers null
/// or valid C strings; out pointers valid.
pub unsafe fn fetch_profile(
    session: *mut SignSession,
    app_id: *const c_char,
    app_name: *const c_char,
    app_group: *const c_char,
    memory_limit: bool,
    out_profile: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if session.is_null() {
        *out_error = cstr("null session");
        return 2;
    }
    let session = &mut *session;
    let app_id = opt(app_id, "").trim().to_string();
    if app_id.is_empty() {
        *out_error = cstr("no App ID");
        return 2;
    }
    let app_name = opt(app_name, "");
    let app_group = opt(app_group, "").trim().to_string();

    let result = catch_unwind(AssertUnwindSafe(|| {
        session.rt.block_on(async {
            let team = session
                .sideloader
                .get_team()
                .await
                .map_err(|e| format!("get_team: {}", report_text(&e)))?;
            if !is_team_app_id(&app_id, &team.team_id) {
                return Err(format!(
                    "{app_id} isn't an App ID of the team {}",
                    team.team_id
                ));
            }
            let dev = session.sideloader.get_dev_session();

            let listing = dev
                .list_app_ids(&team, None)
                .await
                .map_err(|e| format!("list app IDs failed: {}", report_text(&e)))?;
            let target = match listed_app_id(&listing, &app_id) {
                Some(found) => found,
                None => {
                    tracing::info!("App ID {app_id} has expired, registering it again");
                    dev.add_app_id(&team, &app_name, &app_id, None)
                        .await
                        .map_err(|e| format!("add app ID failed: {}", report_text(&e)))?;
                    let listing = dev
                        .list_app_ids(&team, None)
                        .await
                        .map_err(|e| format!("list app IDs failed: {}", report_text(&e)))?;
                    let mut added = listed_app_id(&listing, &app_id)
                        .ok_or_else(|| format!("App ID {app_id} not found after registering it"))?;
                    if !app_group.is_empty() {
                        let group = dev
                            .ensure_app_group(&team, &app_name, &app_group, None)
                            .await
                            .map_err(|e| format!("app group failed: {}", report_text(&e)))?;
                        added
                            .ensure_group_feature(dev, &team)
                            .await
                            .map_err(|e| format!("app group feature failed: {}", report_text(&e)))?;
                        dev.assign_app_group(&team, &group, &added, None)
                            .await
                            .map_err(|e| format!("assign app group failed: {}", report_text(&e)))?;
                    }
                    if memory_limit {
                        dev.add_increased_memory_limit(&team, &added)
                            .await
                            .map_err(|e| {
                                format!("Increased Memory Limit failed: {}", report_text(&e))
                            })?;
                    }
                    added
                }
            };

            let profile = dev
                .download_team_provisioning_profile(&team, &target, None)
                .await
                .map_err(|e| format!("download profile failed: {}", report_text(&e)))?;
            tracing::info!("Acquired provisioning profile for {app_id}");
            let bytes: &[u8] = profile.encoded_profile.as_ref();
            Ok::<_, String>(BASE64_STANDARD.encode(bytes))
        })
    }));

    match result {
        Ok(Ok(profile)) => {
            *out_profile = cstr(profile);
            0
        }
        Ok(Err(e)) => {
            *out_error = cstr(e);
            1
        }
        Err(_) => {
            *out_error = cstr("panic while fetching a provisioning profile");
            2
        }
    }
}

/// Free a `SignSession`.
///
/// # Safety
/// `session` must be null or a pointer from `apple_signin`.
pub unsafe fn sign_session_free(session: *mut SignSession) {
    if !session.is_null() {
        drop(Box::from_raw(session));
    }
}

