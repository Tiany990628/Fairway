//! Anisette headers through the embedded isideload engine, bypassing
//! SideStore's AnisetteKit (which Apple answers -45061 for the identity
//! this engine provisioned). Reuses the stored anisette state in
//! `storage_dir`, provisioning through the same path sign-in uses.

use std::ffi::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::Arc;

use isideload::{
    anisette::{remote_v3::RemoteV3AnisetteProvider, AnisetteDataGenerator, AnisetteProvider},
    auth::grandslam::GrandSlam,
    util::fs_storage::FsStorage,
};
use tokio::sync::RwLock;

use crate::client_config;
use crate::error_text::report_text;
use crate::ffi_util::{cstr, opt_str};

async fn fetch(server: &str, storage_dir: &Path) -> Result<String, String> {
    let provider = RemoteV3AnisetteProvider::new(
        server,
        Box::new(FsStorage::new(storage_dir.to_path_buf())),
        "0".to_string(),
    )
    .map_err(|e| format!("anisette provider: {}", report_text(&e)))?
    .set_client_config(client_config::current());
    let client_info = provider
        .get_client_info()
        .await
        .map_err(|e| format!("anisette client info: {}", report_text(&e)))?;
    let gs = GrandSlam::without_url_bag(client_info.clone(), false)
        .map_err(|e| format!("GrandSlam client: {}", report_text(&e)))?;
    let mut generator = AnisetteDataGenerator::new(Arc::new(RwLock::new(provider)));
    let data = generator
        .get_anisette_data(Arc::new(gs))
        .await
        .map_err(|e| format!("anisette headers: {}", report_text(&e)))?;
    Ok(serde_json::json!({
        "machineID": data.machine_id(),
        "oneTimePassword": data.one_time_password(),
        "localUserID": data.local_user_id(),
        "routingInfo": data.routing_info,
        "deviceID": data.device_id(),
        "serialNumber": "0",
        "clientInfo": client_info.client_info,
        "userAgent": client_info.user_agent,
        "clientTime": client_time(),
        "locale": "en_US",
        "timeZone": "UTC",
    })
    .to_string())
}

fn client_time() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// JSON anisette headers for `server`, reusing/provisioning the stored
/// identity in `storage_dir`. BLOCKS — call off the main thread.
///
/// # Safety
/// All `*const c_char` args must be null or valid C strings; the out
/// pointers must be valid and writable.
pub unsafe fn anisette_headers(
    server: *const c_char,
    storage_dir: *const c_char,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    let server = opt_str(server, "https://ani.iloader.app");
    let storage_dir = opt_str(storage_dir, ".");
    let result = catch_unwind(AssertUnwindSafe(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to start runtime: {e}"))?;
        rt.block_on(fetch(&server, Path::new(&storage_dir)))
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
            *out_error = cstr("panic fetching anisette headers");
            2
        }
    }
}
