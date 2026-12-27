"""Replace GrandSlam sign-in with embedded SideInstaller isideload Rust core.

Run after apply_auth_alignment.py. The Swift/AnisetteKit path gets SPIM 503
for every identity; SideInstaller's Rust engine signs in on the same
servers. Attribution: SIDEINSTALLER-NOTICE.md. The static library is built
in CI from sideinstaller-core/ and linked via AltStore.xcconfig.
"""
from pathlib import Path
import re
import sys

from apply import replace

WRAPPER = r'''

// MARK: - Embedded SideInstaller isideload sign-in core
// SideInstaller by FrizzleM & Cyberfilo, incorporated under its license;
// see tools/watch-support/SIDEINSTALLER-NOTICE.md in the overlay repo.

private typealias SITwoFactorCb = @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int) -> Int32
private typealias SITeamCb = @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int) -> Int32

@_silgen_name("si_apple_signin")
private func si_apple_signin(_ appleID: UnsafePointer<CChar>, _ password: UnsafePointer<CChar>,
                             _ anisetteURL: UnsafePointer<CChar>, _ machineName: UnsafePointer<CChar>,
                             _ storageDir: UnsafePointer<CChar>, _ remember: Int32,
                             _ teamID: UnsafePointer<CChar>,
                             _ twofa: SITwoFactorCb?, _ team: SITeamCb?,
                             _ ctx: UnsafeMutableRawPointer?,
                             _ outSession: UnsafeMutablePointer<UnsafeMutableRawPointer?>,
                             _ outSummary: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>,
                             _ outError: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32

@_silgen_name("si_signing_account")
private func si_signing_account(_ session: UnsafeMutableRawPointer?,
                                _ outJSON: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>,
                                _ outError: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32

@_silgen_name("si_sign_session_free")
private func si_sign_session_free(_ session: UnsafeMutableRawPointer?)

@_silgen_name("si_string_free")
private func si_string_free(_ p: UnsafeMutablePointer<CChar>?)

private final class IsideloadBox {
    let handler: SignInHandler
    init(_ handler: SignInHandler) { self.handler = handler }
}

private func siWrite(_ text: String, _ buf: UnsafeMutablePointer<CChar>?, _ len: Int) -> Int32 {
    guard let buf, len > 0 else { return 0 }
    let bytes = Array(text.utf8)
    guard bytes.count < len else { return 0 }
    for (i, b) in bytes.enumerated() { buf[i] = CChar(bitPattern: b) }
    buf[bytes.count] = 0
    return 1
}

private func siTwoFactorCallback(_ ctx: UnsafeMutableRawPointer?, _ requestJSON: UnsafePointer<CChar>?,
                                 _ outBuf: UnsafeMutablePointer<CChar>?, _ bufLen: Int) -> Int32 {
    guard let ctx, let requestJSON else { return 0 }
    let box = Unmanaged<IsideloadBox>.fromOpaque(ctx).takeUnretainedValue()
    let json = String(cString: requestJSON)
    let obj = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any] ?? [:]
    let method = obj["method"] as? String ?? "device"
    let lastError = obj["lastError"] as? String
    let numbers = (obj["numbers"] as? [[String: Any]] ?? []).map {
        TrustedPhoneNumber(id: "\($0["id"] ?? "")", number: $0["number"] as? String ?? "")
    }
    let selected = (obj["selectedNumberId"] as? NSNumber).map { "\($0.intValue)" } ?? numbers.first?.id ?? ""
    let request: TwoFactorRequest
    switch method {
    case "sms": request = .sms(phoneNumbers: numbers, activeID: selected, error: lastError)
    case "voice": request = .voice(phoneNumbers: numbers, activeID: selected, error: lastError)
    case "choose": request = .selectDeliveryMethod(preferredMode: .sms, phoneNumbers: numbers)
    default: request = .trustedDevice(error: lastError)
    }
    let semaphore = DispatchSemaphore(value: 0)
    var answer: String?
    Task {
        defer { semaphore.signal() }
        guard let response = try? await box.handler.verificationCode(for: request) else { return }
        switch response {
        case .verificationCode(let code):
            answer = "{\"action\":\"code\",\"code\":\"\(code)\"}"
        case .requestSMS(let phoneID):
            answer = "{\"action\":\"sms\",\"id\":\(Int(phoneID) ?? 0)}"
        case .requestVoice(let phoneID):
            answer = "{\"action\":\"voice\",\"id\":\(Int(phoneID) ?? 0)}"
        case .requestTrustedDevice:
            answer = "{\"action\":\"devices\"}"
        case .cancel:
            answer = nil
        }
    }
    semaphore.wait()
    guard let answer else { return 0 }
    return siWrite(answer, outBuf, bufLen)
}

private func siTeamCallback(_ ctx: UnsafeMutableRawPointer?, _ teamsJSON: UnsafePointer<CChar>?,
                            _ outBuf: UnsafeMutablePointer<CChar>?, _ bufLen: Int) -> Int32 {
    guard let teamsJSON else { return 0 }
    let json = String(cString: teamsJSON)
    let teams = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [[String: Any]] ?? []
    // Prefer the free team; SideStore resolves/asks again after sign-in.
    let pick = teams.first(where: { ($0["kind"] as? String) == "free" }) ?? teams.first
    guard let teamID = pick?["teamId"] as? String else { return 0 }
    return siWrite(teamID, outBuf, bufLen)
}

private struct IsideloadAccount {
    let adsid: String
    let token: String
    let tokenExpires: Double
    let identifier: String
    let adiPB: String
}

private func isideloadSignIn(appleID: String, password: String, server: String,
                             handler: SignInHandler) throws -> IsideloadAccount {
    let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
    let storage = support.appendingPathComponent("SideInstallerCore", isDirectory: true)
    try? FileManager.default.createDirectory(at: storage, withIntermediateDirectories: true)
    let box = IsideloadBox(handler)
    let ctx = Unmanaged.passRetained(box).toOpaque()
    defer { Unmanaged<IsideloadBox>.fromOpaque(ctx).release() }
    var session: UnsafeMutableRawPointer?
    var summary: UnsafeMutablePointer<CChar>?
    var error: UnsafeMutablePointer<CChar>?
    let rc = si_apple_signin(appleID, password, server, "SideStore", storage.path, 1, "",
                             siTwoFactorCallback, siTeamCallback, ctx,
                             &session, &summary, &error)
    if let summary { si_string_free(summary) }
    guard rc == 0, let session else {
        let message = error.map { String(cString: $0) } ?? "sign-in failed (rc=\(rc))"
        if let error { si_string_free(error) }
        throw NSError(domain: "IsideloadSignIn", code: Int(rc),
                      userInfo: [NSLocalizedDescriptionKey: message])
    }
    defer { si_sign_session_free(session) }
    var jsonPtr: UnsafeMutablePointer<CChar>?
    var jsonError: UnsafeMutablePointer<CChar>?
    let rc2 = si_signing_account(session, &jsonPtr, &jsonError)
    guard rc2 == 0, let jsonPtr else {
        let message = jsonError.map { String(cString: $0) } ?? "signing account failed"
        if let jsonError { si_string_free(jsonError) }
        throw NSError(domain: "IsideloadSignIn", code: Int(rc2),
                      userInfo: [NSLocalizedDescriptionKey: message])
    }
    let json = String(cString: jsonPtr)
    si_string_free(jsonPtr)
    let obj = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any] ?? [:]
    guard let adsid = obj["adsid"] as? String, let token = obj["token"] as? String else {
        throw NSError(domain: "IsideloadSignIn", code: 3,
                      userInfo: [NSLocalizedDescriptionKey: "signing account missing adsid/token"])
    }
    return IsideloadAccount(
        adsid: adsid,
        token: token,
        tokenExpires: (obj["token_expires"] as? NSNumber)?.doubleValue ?? 0,
        identifier: obj["anisette_identifier"] as? String ?? "",
        adiPB: obj["anisette_adi_pb"] as? String ?? "")
}
'''

SIGNIN = r'''    private func signIn(appleID: String, password: String) async throws -> (ALTAccount, ALTAppleAPISession) {
        self.appleIDEmailAddress = appleID

        // Embedded SideInstaller isideload Rust core: one call per server,
        // the engine itself tries up to 20 identities per server.
        let candidateServers = ["https://ani.iloader.app", "https://new.ani.sidestore.io",
                                "https://ani3.stikstore.app", "https://ani2.stikstore.app",
                                "https://ani2.iloader.app", "https://mac-ani.jkcoxson.com",
                                "https://ani.jkcoxson.com", "https://win.ani.sidestore.io"]
        var lastError: Error?
        for server in candidateServers {
            let host = URL(string: server)?.host ?? server
            NotificationCenter.default.post(name: Notification.Name("SideStoreSignInProgress"), object: "登入中 \(host)")
            do {
                let handler = self.signInHandler
                let result = try await Task.detached(priority: .userInitiated) {
                    try isideloadSignIn(appleID: appleID, password: password, server: server, handler: handler)
                }.value
                // AnisetteKit bypassed entirely: AnisetteProvider fetches
                // headers through the embedded isideload core, which keeps
                // its own provisioned identity on disk.
                // Pin the winning server for all later operations
                // (refresh/install); the saved server may be dead.
                UserDefaults.standard.set(server, forKey: "anisetteServerOverride")
                // Persist account before any anisette fetch, so a headers
                // failure can never lose a successful sign-in.
                AuthManager.shared.adsid = result.adsid
                AuthManager.shared.xcodeToken = result.token
                AuthManager.shared.currentAppleID = appleID
                AuthManager.shared.password = password
                var fetchedData: ALTAnisetteData?
                for _ in 0..<3 {
                    if let fetched = try? await self.getAnisetteData() { fetchedData = fetched; break }
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                }
                let anisetteData: ALTAnisetteData
                if let fetchedData {
                    anisetteData = fetchedData
                } else {
                    anisetteData = ALTAnisetteData(machineID: "", oneTimePassword: "", localUserID: "",
                                                   routingInfo: "", deviceID: "", serialNumber: "",
                                                   clientInfo: "", userAgent: "", clientTime: "",
                                                   locale: "", timeZone: "")
                }
                let xcodeVersion = await AnisetteConfigManager.shared.resolvedXcodeVersion()
                let session = ALTAppleAPISession(
                    dsid: result.adsid,
                    authToken: result.token,
                    anisetteData: anisetteData,
                    xcodeVersion: xcodeVersion,
                    expirationDate: result.tokenExpires > 0 ? Date(timeIntervalSince1970: result.tokenExpires) : nil)
                let account = ALTAccount(appleID: appleID, identifier: result.adsid)
                AuthManager.shared.adsid = session.dsid
                AuthManager.shared.xcodeToken = session.authToken
                AuthManager.shared.currentAppleID = appleID
                AuthManager.shared.password = password
                return (account, session)
            } catch {
                let description = "\(error)"
                debugLog("[SignInOperation] isideload \(host) failed (\(description))")
                lastError = error
                if description.contains("-20101") || description.contains("-22406") {
                    throw error
                }
            }
        }
        throw lastError ?? NSError(domain: "IsideloadSignIn", code: 1,
                                   userInfo: [NSLocalizedDescriptionKey: "sign-in failed on all anisette servers"])
    }

'''


PROVIDER = r'''//
//  AnisetteProvider.swift
//  SideStore
//
//  Replaced by the Fairway overlay: anisette data comes from the embedded
//  SideInstaller isideload Rust core (si_anisette_headers), never from
//  AnisetteKit. See tools/watch-support/SIDEINSTALLER-NOTICE.md.
//

import Foundation
import SideSign

@_silgen_name("si_anisette_headers")
private func si_anisette_headers(_ server: UnsafePointer<CChar>, _ storageDir: UnsafePointer<CChar>,
                                 _ outJSON: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>,
                                 _ outError: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32

@_silgen_name("si_string_free")
private func si_string_free_provider(_ p: UnsafeMutablePointer<CChar>?)

enum AnisetteProvider {
    static func fetch(handler: AnisetteServerHandler? = nil) async throws -> ALTAnisetteData {
        var servers = ["https://ani.iloader.app", "https://new.ani.sidestore.io",
                       "https://ani3.stikstore.app", "https://ani2.stikstore.app",
                       "https://ani2.iloader.app", "https://mac-ani.jkcoxson.com",
                       "https://ani.jkcoxson.com", "https://win.ani.sidestore.io"]
        if let pinned = UserDefaults.standard.string(forKey: "anisetteServerOverride") {
            servers.removeAll { $0 == pinned }
            servers.insert(pinned, at: 0)
        }
        var lastError: Error?
        for server in servers {
            do {
                let data = try await Task.detached(priority: .userInitiated) {
                    try fetchViaCore(server: server)
                }.value
                UserDefaults.standard.set(server, forKey: "anisetteServerOverride")
                return data
            } catch {
                debugLog("[AnisetteProvider] isideload headers via \(server) failed: \(error)")
                lastError = error
            }
        }
        throw lastError ?? NSError(domain: "IsideloadAnisette", code: 1,
                                   userInfo: [NSLocalizedDescriptionKey: "anisette headers failed on all servers"])
    }

    private static func fetchViaCore(server: String) throws -> ALTAnisetteData {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let storage = support.appendingPathComponent("SideInstallerCore", isDirectory: true)
        try? FileManager.default.createDirectory(at: storage, withIntermediateDirectories: true)
        var jsonPtr: UnsafeMutablePointer<CChar>?
        var errorPtr: UnsafeMutablePointer<CChar>?
        let rc = si_anisette_headers(server, storage.path, &jsonPtr, &errorPtr)
        guard rc == 0, let jsonPtr else {
            let message = errorPtr.map { String(cString: $0) } ?? "anisette headers failed (rc=\(rc))"
            if let errorPtr { si_string_free_provider(errorPtr) }
            throw NSError(domain: "IsideloadAnisette", code: Int(rc),
                          userInfo: [NSLocalizedDescriptionKey: message])
        }
        let json = String(cString: jsonPtr)
        si_string_free_provider(jsonPtr)
        let obj = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any] ?? [:]
        func field(_ key: String) -> String { obj[key] as? String ?? "" }
        guard !field("machineID").isEmpty, !field("oneTimePassword").isEmpty else {
            throw NSError(domain: "IsideloadAnisette", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "anisette headers missing machineID/oneTimePassword"])
        }
        return ALTAnisetteData(
            machineID: field("machineID"),
            oneTimePassword: field("oneTimePassword"),
            localUserID: field("localUserID"),
            routingInfo: field("routingInfo"),
            deviceID: field("deviceID"),
            serialNumber: field("serialNumber"),
            clientInfo: field("clientInfo"),
            userAgent: field("userAgent"),
            clientTime: field("clientTime"),
            locale: field("locale"),
            timeZone: field("timeZone"))
    }
}
'''


def apply(store: Path):
    path = store / 'SideStore/Core/Operations/StandaloneOperations/SignInOperation.swift'
    text = path.read_text(encoding='utf-8')
    pattern = re.compile(
        r'    private func signIn\(appleID: String, password: String\) async throws -> \(ALTAccount, ALTAppleAPISession\) \{.*?\n    private func signInOnce',
        re.DOTALL)
    assert len(pattern.findall(text)) == 1, 'signIn anchor not found'
    text = pattern.sub(SIGNIN + '    private func signInOnce', text, count=1)
    if 'MARK: - Embedded SideInstaller' not in text:
        text += WRAPPER
    path.write_text(text, encoding='utf-8', newline='\n')

    # Bypass AnisetteKit entirely: every anisette request goes through
    # the embedded isideload core (AnisetteKit get_headers = -45061).
    provider = store / 'SideStore/Core/Anisette/AnisetteProvider.swift'
    provider.write_text(PROVIDER, encoding='utf-8', newline='\n')

    xcconfig = store / 'xcconfigs/AltStore.xcconfig'
    config = xcconfig.read_text(encoding='utf-8')
    if 'sideinstaller_ffi' not in config:
        config += ('\n// Embedded SideInstaller isideload sign-in core (staticlib built in CI)\n'
                   'OTHER_LDFLAGS = $(inherited) -force_load $(SRCROOT)/SideInstallerCore/libsideinstaller_ffi.a'
                   ' -lc++ -framework Security -framework SystemConfiguration -framework CoreFoundation\n')
        xcconfig.write_text(config, encoding='utf-8', newline='\n')


if __name__ == '__main__':
    apply(Path(sys.argv[1]).resolve())
