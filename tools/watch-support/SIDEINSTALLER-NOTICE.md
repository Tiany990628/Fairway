# SideInstaller attribution

SideInstaller by FrizzleM & Cyberfilo: https://github.com/FrizzleM/SideInstaller

Incorporated under the SideInstaller License (non-commercial use, source
distribution with this notice, changes indicated):

- Sign-in/anisette parameters and flow in `apply_auth_alignment.py`
  (server candidate order, MAX_IDENTITIES 20 per server, client-info/UA
  pairing, app-identity headers, request timeouts), ported from
  SideInstaller 2.7.1.
- The Apple ID sign-in engine in `sideinstaller-core/`: the rust-core
  modules `account.rs`, `apple_session.rs`, `team.rs`, `client_config.rs`,
  `error_text.rs`, `ffi_util.rs` and the vendored `isideload` /
  `apple-codesign-quick` crates, copied verbatim from SideInstaller, with
  these changes: pairing/install/wireguard/certificate modules and the
  idevice crates omitted (SideStore already links minimuxer's idevice;
  only sign-in is embedded), the AltStore pairing-file hand-off stubbed to
  return none, and a trimmed `lib.rs`/`Cargo.toml` exposing only
  `si_apple_signin`, `si_signing_account`, `si_sign_session_free`, and
  `si_string_free`. The Swift glue is in `apply_isideload_auth.py`.

No SideInstaller binary or official release is redistributed; the static
library is built from this source in CI for personal, non-commercial use.
