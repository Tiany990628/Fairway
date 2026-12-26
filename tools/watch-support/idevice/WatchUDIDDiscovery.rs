//! Read-only Watch UDID discovery via the iPhone companion proxy registry.
//!
//! The registry lists the UDID of the Watch paired with this iPhone, so the
//! user does not need a computer to look it up. No pairing, install, or
//! credential operation occurs, and the UDID is only returned to the caller
//! on-device; it is never logged here.
use std::{ffi::{c_char, CString}, ptr::null_mut, time::Duration};
use idevice::{IdeviceError, RsdService, companion_proxy::CompanionProxy};
use crate::{core_device_proxy::AdapterHandle, rsd::RsdHandshakeHandle,
    IdeviceFfiError, ffi_err, run_sync_local};

const SERVICE: &str = "com.apple.companion_proxy.shim.remote";

fn normalize_udid(text: &str) -> Option<String> {
    let text = text.trim();
    let bytes = text.as_bytes();
    let valid = (bytes.len() == 40 && bytes.iter().all(u8::is_ascii_hexdigit))
        || (bytes.len() == 25 && bytes[8] == b'-'
            && bytes[..8].iter().chain(bytes[9..].iter()).all(u8::is_ascii_hexdigit));
    valid.then(|| text.to_ascii_lowercase())
}

/// Exactly one registered device, with a well-formed UDID, is unambiguous.
fn select_registry(registry: &[String]) -> Result<String, &'static str> {
    match registry {
        [] => Err("WUD_EMPTY"),
        [only] => normalize_udid(only).ok_or("WUD_FORMAT"),
        _ => Err("WUD_MULTIPLE"),
    }
}

/// Borrow both handles exclusively on their owning FFI thread for the entire
/// call. On success `out_udid` receives an owned string; release it with
/// idevice_string_free. On failure it stays null and the returned error
/// message is one static WUD_* code. All non-null pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fairway_watch_udid_discovery(
    adapter: *mut AdapterHandle, handshake: *mut RsdHandshakeHandle,
    out_udid: *mut *mut c_char,
) -> *mut IdeviceFfiError {
    if out_udid.is_null() {
        return ffi_err!(IdeviceError::InternalError("WUD_INPUT".into()));
    }
    unsafe { *out_udid = null_mut(); }
    if adapter.is_null() || handshake.is_null() {
        return ffi_err!(IdeviceError::InternalError("WUD_INPUT".into()));
    }
    let _quiet = tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::default());
    let result = run_sync_local(async {
        let adapter = unsafe { &mut (*adapter).0 };
        let handshake = unsafe { &mut (*handshake).0 };
        if !handshake.services.contains_key(SERVICE) {
            return Err("WUD_SERVICE");
        }
        let query = async {
            let mut proxy = CompanionProxy::connect_rsd(adapter, handshake)
                .await.map_err(|_| "WUD_REGISTRY")?;
            let devices = proxy.get_device_registry().await.map_err(|_| "WUD_REGISTRY")?;
            select_registry(&devices)
        };
        match tokio::time::timeout(Duration::from_secs(30), query).await {
            Ok(result) => result,
            Err(_) => Err("WUD_TIMEOUT"),
        }
    });
    match result {
        Ok(udid) => {
            // Normalized UDIDs are ASCII hex plus an optional hyphen: no NUL.
            unsafe { *out_udid = CString::new(udid).expect("normalized UDID has no NUL").into_raw(); }
            null_mut()
        }
        Err(code) => ffi_err!(IdeviceError::InternalError(code.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const UDID: &str = "01234567-0123456789abcdef";
    #[test] fn watch_udid_selects_single_registered_watch() {
        assert_eq!(select_registry(&[UDID.to_uppercase()]).as_deref(), Ok(UDID));
        assert_eq!(select_registry(&["a".repeat(40)]).map(|v| v.len()), Ok(40));
    }
    #[test] fn watch_udid_rejects_empty_multiple_and_malformed() {
        assert_eq!(select_registry(&[]), Err("WUD_EMPTY"));
        assert_eq!(select_registry(&[UDID.into(), UDID.into()]), Err("WUD_MULTIPLE"));
        assert_eq!(select_registry(&["not-a-udid".into()]), Err("WUD_FORMAT"));
        assert_eq!(select_registry(&["012345670123456789abcdef".into()]), Err("WUD_FORMAT"));
    }
}
