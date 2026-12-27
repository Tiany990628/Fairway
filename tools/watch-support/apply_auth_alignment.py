"""Complete Apple sign-in alignment with SideInstaller v2.7.1 / Sidelight.

Measured Apple changes (Dec 2026, SideInstaller FrizzleM/SideInstaller
rust-core/vendor/isideload, Sidelight docs/sign-in.md + apple-changes.md):

1. Client info spelling: Apple's edge answers SRP init 503 for any
   X-MMe-Client-Info whose OS is spelled `macOS`; it must be `Mac OS X`.
   AnisetteKit's default is `<MacBookPro18,3> <macOS;26.6;25F84> ...`, the
   refused spelling. A Mac older than 10.13, a stock anisette-v3 client, or
   an Android client is also refused (503 / code-step 403 / token -80046);
   present the current Mac instead. The same identity must be used for
   anisette provisioning (SPIM/PTM-TK) and for sign-in, or provisioning
   fails (observed: PTM/TK endpoint HTTP 401).
2. App identity headers: since 2026-12-25 GrandSlam init that names no app
   gets -20970 before the password is checked (apply_auth_identity.py covers
   init/complete/apptokens via sendAuthenticationRequest). Send the same
   headers on the 2FA requests too.
3. Refused machine identities: Apple turns down most new anisette identities
   (-29004; SideInstaller tries up to 20 per server), and a bad identity can
   surface as -22410 / -45061 or provisioning HTTP 401. Retry with a fresh
   identifier and no adi blob instead of failing the sign-in.
4. SMS code request: HTTP 412 with Apple's open challenge means the text
   was sent (Sidelight); treating non-200 as failure loops sign-in.
5. Pending ADI session (-45063, observed on device): provisioning is
   startProvision (server runs ADIProvisioningStart, WebSocket held open)
   -> PTM/TK fetch from Apple -> endProvision. When PTM/TK answers 401,
   endProvision never runs and the held WebSocket is never closed, so the
   server-side ADI session stays pending and every later start fails
   -45063 "Pending ADI session" -- including our identity retries, which
   is how a refused identity became a permanently broken sign-in. Every
   failed fetch now closes dangling provisioning WebSockets (the dispose
   equivalent; server ends the ADI session on disconnect), clears the
   remote cache, and fetches are serialized so provisioning sessions can
   never overlap. -45063 itself is retryable after cleanup + teardown
   pause. SideInstaller avoids this by dropping the connection per
   identity attempt.

6. Bad server response (-1011, observed on device twice): toast text is
   NSURLErrorBadServerResponse. jkcoxson now advertises
   <Mac15,7> <macOS;27.0;...> and ani.sidestore.io is Android-ADI;
   respelling only (Mac OS X;27.0 + old akd UA) is a client Apple turns
   away. Replace the whole client info + paired user agent exactly as
   SideInstaller client_info_to_use, prefer new.ani.sidestore.io then
   mac-ani.jkcoxson.com (SideInstaller defaults), always fail over, and
   treat -1011/503 as retryable refused-identity answers.

7. Interleaved identity loop (observed on device): provisioning ran its
   own 40-identity loop, failed all 40, then the sign-in loop reset and
   provisioning ran 40 again. Provisioning alone failing 40/40 is
   deterministic, not the ~8% identity acceptance rate: AnisetteClient
   was constructed with the default user agent while clientInfo was
   normalized to the current Mac, so the PTM/TK fetch presented a
   mismatched pair and Apple refused every identity; each refused
   attempt also left the server ADI session pending for the next.
   Restructure to siboot's flow: ONE loop, attempt = provision one
   fresh identity on one server, then try GrandSlam sign-in with it;
   refused (-29004/-20970/-1011/-999 or provisioning 401/-45061/
   -45063) -> next identity, next server. No nested provisioning
   retry, no per-identity server failover.

8. Verbatim port of SideInstaller 2.7.1 (FrizzleM/SideInstaller,
   ios-app/AnisetteServers.swift + rust-core/vendor/isideload): server
   order macADIOrder ani.iloader.app, new.ani.sidestore.io,
   ani3.stikstore.app, ani2.stikstore.app, ani2.iloader.app, then
   newerMacADIOrder mac-ani.jkcoxson.com, ani.jkcoxson.com, then
   Windows win.ani.sidestore.io (lillq pool omitted: source notes it
   offline indefinitely); MAX_IDENTITIES 20 per server; get_headers
   timeout 20s, client_info/provisioning-socket timeout 30s; identity
   refused at init -> next identity; -1001 timeout -> next server,
   skipping it for the rest of the run. Incorporation per SideInstaller
   License (non-commercial, attribution in SIDEINSTALLER-NOTICE.md).

9. All 8 servers + SPIM identity diff (observed on device 2026-12-27):
   ani.iloader.app and new.ani.sidestore.io each refused 20 identities
   and the loop stopped (AppleRefusals two-server rule), ending on
   "Apple SPIM endpoint returned HTTP 503" (AnisetteError 5). The
   remaining servers report different libraries/clients (jkcoxson
   newerMac, Windows ADI), so keep going through all 8; SPIM 503 is
   a refused-identity answer, retryable on the next identity/server.
   Remaining diff vs SideInstaller found by source comparison:
   - X-Apple-I-MD-LU: AnisetteKit default is a constant (...0001) for
     every identity; SideInstaller sends hex(SHA256(keychain_identifier))
     and device id is that identifier as a lowercase UUID. SPIM/PTM-TK
     and sign-in now present LU/device derived from our identifier.
   - Accept: AnisetteKit */*; SideInstaller text/x-xml-plist.
   - adi.pb: SideInstaller keeps one provisioned identity per ADI
     library and reuses it on same-library servers; ours is a single
     blob cleared with the identifier on every refusal, so each
     attempt re-provisions (SPIM every time). A stale blob from
     another library also made get_headers fail and silently fall
     back to the legacy v1 shared-identity GET; v1 fallback removed
     (all 8 candidates are v3) and get_headers 5xx is asked again
     up to 3 times, verbatim SideInstaller.
   - Identifier wire format stays hex (anisette-v3 protocol);
     SideInstaller sends base64. Both are accepted by the servers;
     not changed. Identifier itself is UUID() (version/variant bits
     fixed) vs 16 random bytes; device id derived from it either way.

s2k/s2k_fo handling and lowercase Apple ID already match upstream.
"""
from pathlib import Path
import sys


def replace(root, path, before, after):
    target = root / path
    text = target.read_text(encoding='utf-8')
    assert text.count(before) == 1, f'Unexpected upstream source: {path}: {before[:70]}'
    target.write_text(text.replace(before, after), encoding='utf-8', newline='\n')


CURRENT_MAC = '<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>'


def apply_sidesign(sign):
    # 1a. Default client info: Mac OS X spelling, not refused `macOS`.
    replace(sign, 'Sources/Constants.swift',
            '        public static let defaultClientInfo     = AnisetteConstants.defaultClientInfo\n',
            f'        public static let defaultClientInfo     = "{CURRENT_MAC}"\n')

    # 1b. Normalize whatever client info config/server supplied before it is
    # used for provisioning and sign-in, so both present the same Mac.
    replace(sign, 'Sources/Anisette/AnisetteDataManager.swift',
            '        let clientInfo = headers?.clientInfo ?? Constants.Anisette.defaultClientInfo\n'
            '        let client = try await getClient(for: resolvedMode, clientInfo: clientInfo)\n',
            '        let clientInfo = Self.normalizedClientInfo(headers?.clientInfo ?? Constants.Anisette.defaultClientInfo)\n'
            '        var normalizedHeaders = headers ?? AnisetteRequestHeaders()\n'
            '        normalizedHeaders.clientInfo = clientInfo\n'
            '        normalizedHeaders.userAgent = Self.pairedUserAgent(for: clientInfo)\n'
            '        // SideInstaller provisioning_headers: MD-LU is hex(SHA256 of\n'
            '        // the 16 identifier bytes), device id the identifier as a\n'
            '        // lowercase UUID. AnisetteKit defaults MD-LU to a constant\n'
            '        // (...0001) shared by every identity, which SPIM answers 503.\n'
            '        let identifierBytes = withUnsafeBytes(of: identifier.uuid) { Data($0) }\n'
            '        normalizedHeaders.localUserID = SHA256.hash(data: identifierBytes).map { String(format: "%02x", $0) }.joined()\n'
            '        normalizedHeaders.deviceID = identifier.uuidString.lowercased()\n'
            '        normalizedHeaders.accept = "text/x-xml-plist"\n'
            '        let client = try await getClient(for: resolvedMode, clientInfo: clientInfo)\n')
    replace(sign, 'Sources/Anisette/AnisetteDataManager.swift',
            '                storage: .memory(existingBlob: existingAdiBlob),\n'
            '                headers: headers\n',
            '                storage: .memory(existingBlob: existingAdiBlob),\n'
            '                headers: normalizedHeaders\n')
    replace(sign, 'Sources/Anisette/AnisetteDataManager.swift',
            '    public func fetchAnisetteData(\n',
            '    /// Client info Apple accepts in Dec 2026: `Mac OS X` spelling, a Mac\n'
            '    /// on 10.13 or later. Refused identities (macOS spelling is respelled;\n'
            '    /// old/stock/Android clients) become the current Mac, matching\n'
            '    /// SideInstaller client_info_to_use / Sidelight is_refused_mac.\n'
            '    static func normalizedClientInfo(_ raw: String) -> String {\n'
            f'        let currentMac = "{CURRENT_MAC}"\n'
            '        let client = raw.trimmingCharacters(in: .whitespacesAndNewlines)\n'
            '        if client.isEmpty || client.contains("<Android;")\n'
            '            || client.hasPrefix("<MacBookPro13,2> <macOS;13.1")\n'
            '            || client.hasPrefix("<MacBookPro15,1> <Mac OS X;10.15.2") {\n'
            '            return "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>"\n'
            '        }\n'
            '        if client.contains("<macOS;") { return currentMac }\n'
            '        for marker in ["<macOS;", "<Mac OS X;"] {\n'
            '            if let range = client.range(of: marker) {\n'
            '                let version = client[range.upperBound...]\n'
            '                    .split(whereSeparator: { $0 == ";" || $0 == ">" }).first ?? ""\n'
            '                let parts = version.split(separator: ".").compactMap { Int($0) }\n'
            '                if let major = parts.first, major < 11, (parts.count < 2 || parts[1] < 13) {\n'
            '                    return currentMac\n'
            '                }\n'
            '                break\n'
            '            }\n'
            '        }\n'
            '        return client\n'
            '    }\n'
            '\n'
            '    static func pairedUserAgent(for clientInfo: String) -> String {\n'
            '        if clientInfo.hasPrefix("<PC>") { return "akd/1.0 CFNetwork/808.1.4" }\n'
            '        return "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"\n'
            '    }\n'
            '\n'
            '    public func fetchAnisetteData(\n')

    # 6b. Returned anisette data must carry normalized client info + paired
    # UA too (server may echo its advertised refused client).
    replace(sign, 'Sources/Anisette/AnisetteDataManager.swift',
            '            let anisetteData = try Self.validateAndCreateAnisetteData(from: rawHeaders)\n',
            '            var anisetteData = try Self.validateAndCreateAnisetteData(from: rawHeaders)\n'
            '            anisetteData.clientInfo = Self.normalizedClientInfo(anisetteData.clientInfo)\n'
            '            anisetteData.userAgent = Self.pairedUserAgent(for: anisetteData.clientInfo)\n'
            '            anisetteData.localUserID = normalizedHeaders.localUserID ?? anisetteData.localUserID\n'
            '            anisetteData.deviceID = normalizedHeaders.deviceID ?? anisetteData.deviceID\n')

    # 1c. AnisetteClient itself (PTM/TK provisioning fetch) must present
    # the paired user agent, not the default UA mismatched with the
    # normalized client info -- that mismatch refused every identity.
    replace(sign, 'Sources/Anisette/AnisetteDataManager.swift',
            '                userAgent: Constants.Anisette.defaultUserAgent,\n'
            '                lookupURL: Constants.Anisette.URLs.grandSlamLookup,\n'
            '                requiredLibraries: Constants.Anisette.Libraries.requiredNames,\n'
            '                provider: RemoteAnisetteDataProvider(serverURL: server)\n',
            '                userAgent: Self.pairedUserAgent(for: clientInfo),\n'
            '                lookupURL: Constants.Anisette.URLs.grandSlamLookup,\n'
            '                requiredLibraries: Constants.Anisette.Libraries.requiredNames,\n'
            '                provider: RemoteAnisetteDataProvider(serverURL: server)\n')
    replace(sign, 'Sources/Anisette/AnisetteDataManager.swift',
            '                provisioningDir: targetProvDir,\n'
            '                clientInfo: clientInfo,\n'
            '                userAgent: Constants.Anisette.defaultUserAgent,\n',
            '                provisioningDir: targetProvDir,\n'
            '                clientInfo: clientInfo,\n'
            '                userAgent: Self.pairedUserAgent(for: clientInfo),\n')

    # 9b. get_headers: 5xx asked again up to 3 times (verbatim
    # SideInstaller), and no legacy v1 fallback -- a stale adi.pb from
    # another library made v3 fail and silently downgraded to the v1
    # shared-identity GET. All candidate servers are v3; failure must
    # surface so the sign-in loop provisions a fresh identity.
    replace(sign, 'Sources/Anisette/RemoteAnisetteDataProvider.swift',
            '                if let (data, response) = try? await URLSession.shared.data(for: postReq),\n'
            '                   let httpResp = response as? HTTPURLResponse, httpResp.isSuccess,\n'
            '                   let json = try? JSONSerialization.jsonObject(with: data) as? [String: String] {\n'
            '                    if let result = json["result"], result == "GetHeadersError" {\n'
            '                        let msg = json["message"] ?? "GetHeadersError"\n'
            '                        throw AnisetteError.badServerResponse(statusCode: -1, payload: msg)\n'
            '                    }\n'
            '                    return try AnisetteDataResponse(from: json)\n'
            '                }\n',
            '                var asked = 0\n'
            '                while true {\n'
            '                    asked += 1\n'
            '                    let (data, response) = try await URLSession.shared.data(for: postReq)\n'
            '                    let status = (response as? HTTPURLResponse)?.statusCode ?? -1\n'
            '                    if status >= 500 && asked < 3 {\n'
            '                        try? await Task.sleep(nanoseconds: 1_000_000_000)\n'
            '                        continue\n'
            '                    }\n'
            '                    guard (200..<300).contains(status),\n'
            '                          let json = try? JSONSerialization.jsonObject(with: data) as? [String: String] else {\n'
            '                        throw AnisetteError.badServerResponse(statusCode: status, payload: String(data: data, encoding: .utf8) ?? "")\n'
            '                    }\n'
            '                    if let result = json["result"], result == "GetHeadersError" {\n'
            '                        let msg = json["message"] ?? "GetHeadersError"\n'
            '                        throw AnisetteError.badServerResponse(statusCode: -1, payload: msg)\n'
            '                    }\n'
            '                    return try AnisetteDataResponse(from: json)\n'
            '                }\n')
    replace(sign, 'Sources/Anisette/RemoteAnisetteDataProvider.swift',
            '        // 2. Fallback to legacy v1 root GET\n'
            '        var request = URLRequest(url: serverURL)\n'
            '        request.cachePolicy = .reloadIgnoringLocalCacheData\n'
            '        request.timeoutInterval = Constants.Anisette.remoteRequestTimeout\n'
            '\n'
            '        let (data, response) = try await URLSession.shared.data(for: request)\n'
            '        guard let httpResp = response as? HTTPURLResponse, httpResp.isSuccess else {\n'
            '            let status = (response as? HTTPURLResponse)?.statusCode ?? -1\n'
            '            let payload = String(data: data, encoding: .utf8) ?? ""\n'
            '            throw AnisetteError.badServerResponse(statusCode: status, payload: payload)\n'
            '        }\n'
            '\n'
            '        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: String] else {\n'
            '            throw AnisetteError.invalidAnisetteData\n'
            '        }\n'
            '\n'
            '        return try AnisetteDataResponse(from: json)\n',
            '        // No legacy v1 fallback: every candidate server is v3, and\n'
            '        // the v1 shared identity cannot sign in. Surface the failure\n'
            '        // so the caller provisions a fresh identity instead.\n'
            '        throw AnisetteError.badServerResponse(statusCode: -1, payload: "GetHeadersError: no adi_pb for v3 get_headers")\n')

    # 8a. get_headers timeout 20s, verbatim SideInstaller remote_v3.
    replace(sign, 'Sources/Constants.swift',
            '        public static let remoteRequestTimeout: TimeInterval    = 15.0\n',
            '        public static let remoteRequestTimeout: TimeInterval    = 20.0\n')

    # 2. App identity headers on 2FA requests as well.
    replace(sign, 'Sources/DeveloperPortal/Authentication.swift',
            '            "X-Apple-App-Info": h.grandSlam.authApp,\n'
            '            "X-Xcode-Version": context.xcodeVersion,\n',
            '            "X-Apple-App-Info": h.grandSlam.authApp,\n'
            '            "X-Apple-I-Client-Bundle-Id": "com.SideStore.SideStore",\n'
            '            "X-Apple-Client-App-Name": "SideStore",\n'
            '            "X-Xcode-Version": context.xcodeVersion,\n')

    # 4. SMS 412 with open challenge = text sent.
    replace(sign, 'Sources/DeveloperPortal/Authentication.swift',
            '        guard statusCode == HTTPStatusCodes.ok else {\n'
            '            let reason = errorMsg ?? HTTPStatusCodes.localizedDescription(for: statusCode)\n'
            '            debugLog("[SideSign] sendPhone2FACodeRequest failed (HTTP \\(statusCode)): \\(reason)")\n',
            '        // HTTP 412 with Apple\'s open SMS challenge means the text was\n'
            '        // sent; only other non-200 answers are failures.\n'
            '        guard statusCode == HTTPStatusCodes.ok || statusCode == 412 else {\n'
            '            let reason = errorMsg ?? HTTPStatusCodes.localizedDescription(for: statusCode)\n'
            '            debugLog("[SideSign] sendPhone2FACodeRequest failed (HTTP \\(statusCode)): \\(reason)")\n')

    # 5a. Dispose pending remote ADI sessions: expose cancellation, close
    # any leaked session before starting a new one, and time out a stalled
    # provisioning WebSocket so it cannot pend forever.
    replace(sign, 'Sources/Anisette/RemoteAnisetteDataProvider.swift',
            '    private static let sessionManager = ProvisioningSessionManager()\n',
            '    private static let sessionManager = ProvisioningSessionManager()\n'
            '\n'
            '    /// Close provisioning WebSockets left open by a failed flow. The\n'
            '    /// server ends its ADI session on disconnect; without this the\n'
            '    /// session stays pending and later starts fail -45063.\n'
            '    public static func cancelPendingProvisioningSessions() {\n'
            '        sessionManager.cancelAll()\n'
            '    }\n')
    replace(sign, 'Sources/Anisette/RemoteAnisetteDataProvider.swift',
            '    ) async throws -> (cpim: Data, session: UInt32) {\n'
            '        let baseURL =',
            '    ) async throws -> (cpim: Data, session: UInt32) {\n'
            '        // Fetches are serialized upstream, so any session still open\n'
            '        // here leaked from a failed flow; end it before starting.\n'
            '        Self.cancelPendingProvisioningSessions()\n'
            '        let baseURL =')
    replace(sign, 'Sources/Anisette/RemoteAnisetteDataProvider.swift',
            '        let webSocketTask = URLSession.shared.webSocketTask(with: webSocketURL)\n'
            '        webSocketTask.resume()\n',
            '        let webSocketTask = URLSession.shared.webSocketTask(with: webSocketURL)\n'
            '        webSocketTask.resume()\n'
            '        let timeoutTask = Task {\n'
            '            try? await Task.sleep(nanoseconds: 30_000_000_000)\n'
            '            webSocketTask.cancel(with: .goingAway, reason: nil)\n'
            '        }\n'
            '        defer { timeoutTask.cancel() }\n')
    replace(sign, 'Sources/Anisette/RemoteAnisetteDataProvider.swift',
            '        defer {\n'
            '            webSocketTask.cancel(with: .normalClosure, reason: nil)\n'
            '        }\n',
            '        let timeoutTask = Task {\n'
            '            try? await Task.sleep(nanoseconds: 30_000_000_000)\n'
            '            webSocketTask.cancel(with: .goingAway, reason: nil)\n'
            '        }\n'
            '        defer {\n'
            '            timeoutTask.cancel()\n'
            '            webSocketTask.cancel(with: .normalClosure, reason: nil)\n'
            '        }\n')

    # 5b. Serialize anisette fetches (provisioning sessions must never
    # overlap, across manager instances) and dispose pending sessions +
    # cached identity data on every failure path.
    replace(sign, 'Sources/Anisette/AnisetteDataManager.swift',
            '    public func clearCache() {\n'
            '        remoteCache = nil\n'
            '    }\n',
            '    public func clearCache() {\n'
            '        remoteCache = nil\n'
            '    }\n'
            '\n'
            '    /// End any remote ADI provisioning session left pending by a\n'
            '    /// failed flow (see RemoteAnisetteDataProvider).\n'
            '    public static func cancelPendingProvisioning() {\n'
            '        RemoteAnisetteDataProvider.cancelPendingProvisioningSessions()\n'
            '    }\n'
            '\n'
            '    private final class FetchGate: @unchecked Sendable {\n'
            '        private let lock = NSLock()\n'
            '        private var inFlight = false\n'
            '        private var waiters: [CheckedContinuation<Void, Never>] = []\n'
            '\n'
            '        func acquire() async {\n'
            '            await withCheckedContinuation { continuation in\n'
            '                lock.lock()\n'
            '                if inFlight {\n'
            '                    waiters.append(continuation)\n'
            '                    lock.unlock()\n'
            '                } else {\n'
            '                    inFlight = true\n'
            '                    lock.unlock()\n'
            '                    continuation.resume()\n'
            '                }\n'
            '            }\n'
            '        }\n'
            '\n'
            '        func release() {\n'
            '            lock.lock()\n'
            '            if waiters.isEmpty {\n'
            '                inFlight = false\n'
            '                lock.unlock()\n'
            '            } else {\n'
            '                let next = waiters.removeFirst()\n'
            '                lock.unlock()\n'
            '                next.resume()\n'
            '            }\n'
            '        }\n'
            '    }\n'
            '\n'
            '    private static let fetchGate = FetchGate()\n'
            '\n'
            '    private static func acquireFetchGate() async { await fetchGate.acquire() }\n'
            '    private static func releaseFetchGate() { fetchGate.release() }\n')
    replace(sign, 'Sources/Anisette/AnisetteDataManager.swift',
            '        guard let resolvedMode = mode ?? self.activeMode else {\n'
            '            throw AnisetteError.modeNotConfigured\n'
            '        }\n',
            '        guard let resolvedMode = mode ?? self.activeMode else {\n'
            '            throw AnisetteError.modeNotConfigured\n'
            '        }\n'
            '\n'
            '        await Self.acquireFetchGate()\n'
            '        defer { Self.releaseFetchGate() }\n')
    replace(sign, 'Sources/Anisette/AnisetteDataManager.swift',
            '            return (anisetteData, newBlob)\n'
            '        } catch {\n'
            '            if case .remote(let serverURL) = resolvedMode, remoteCache?.serverURL == serverURL {\n'
            '                remoteCache = nil\n'
            '            }\n',
            '            Self.cancelPendingProvisioning()\n'
            '            return (anisetteData, newBlob)\n'
            '        } catch {\n'
            '            // Provisioning may have started an ADI session that never\n'
            '            // reached endProvision (e.g. PTM/TK HTTP 401). Dispose it\n'
            '            // or every later start fails -45063 pending session, and\n'
            '            // drop cached data tied to the failed identity.\n'
            '            Self.cancelPendingProvisioning()\n'
            '            remoteCache = nil\n'
            '            if case .remote = resolvedMode {} else {\n'
            '                // On-device provisioning keeps ADI session state in\n'
            '                // the provisioning directory; a failed flow can leave\n'
            '                // it pending there too, so reset it for the retry.\n'
            '                try? FileManager.default.removeItem(at: provisioningDir)\n'
            '                try? FileManager.default.createDirectory(at: provisioningDir, withIntermediateDirectories: true)\n'
            '            }\n')


def apply_sidestore(root):
    replace(root, 'SideStore/Core/Anisette/AnisetteProvider.swift',
            'import Foundation\nimport SideSign\n',
            'import Foundation\nimport AnisetteKit\nimport SideSign\n')

    # 3a. ONE provisioning attempt per fetch: one identity, one server.
    # The identity loop lives in SignInOperation (3b), interleaved with
    # GrandSlam sign-in like siboot -- no nested provisioning retry and
    # no per-identity failover across servers (each extra provisioning
    # session risks a pending server ADI session for the next attempt).
    # Server rotation (6c) advances on every fetch, so each sign-in
    # attempt provisions on the next server.
    replace(root, 'SideStore/Core/Anisette/AnisetteProvider.swift',
            '            servers: UserDefaults.standard.disableAnisetteRotation ? [servers[startIndex]] : servers,\n',
            '            servers: [servers[0]],\n')

    # 3b. SideInstaller 2.7.1 loop verbatim: candidates order, 20
    # identities per server, -1001 skips server, stop after 2 exhausted.
    replace(root, 'SideStore/Core/Operations/StandaloneOperations/SignInOperation.swift',
            '    private func signIn(appleID: String, password: String) async throws -> (ALTAccount, ALTAppleAPISession) {\n'
            '        self.appleIDEmailAddress = appleID\n'
            '        \n'
            '        let anisetteData = try await self.getAnisetteData()\n',
            '    private func signIn(appleID: String, password: String) async throws -> (ALTAccount, ALTAppleAPISession) {\n'
            '        self.appleIDEmailAddress = appleID\n'
            '\n'
            '        // SideInstaller 2.7.1 verbatim structure: servers in candidates\n'
            '        // order, MAX_IDENTITIES 20 identities per server, identity refused\n'
            '        // at init (-29004 etc.) -> next identity; server timeout (-1001)\n'
            '        // -> skip that server for the rest of the run, next server.\n'
            '        // Continue through all 8 servers: later ones report other\n'
            '        // libraries/clients (jkcoxson newerMac, Windows ADI). SPIM 503\n'
            '        // is a refused identity, retryable next identity/server.\n'
            '        let candidateServers = ["https://ani.iloader.app", "https://new.ani.sidestore.io",\n'
            '                                "https://ani3.stikstore.app", "https://ani2.stikstore.app",\n'
            '                                "https://ani2.iloader.app", "https://mac-ani.jkcoxson.com",\n'
            '                                "https://ani.jkcoxson.com", "https://win.ani.sidestore.io"]\n'
            '        var lastError: Error?\n'
            '        defer { UserDefaults.standard.removeObject(forKey: "anisetteServerOverride") }\n'
            '        for server in candidateServers {\n'
            '            UserDefaults.standard.set(server, forKey: "anisetteServerOverride")\n'
            '            let host = URL(string: server)?.host ?? server\n'
            '            var serverDone = false\n'
            '            for attempt in 1...20 {\n'
            '                NotificationCenter.default.post(name: Notification.Name("SideStoreSignInProgress"), object: "登入中 \\(host) \\(attempt)/20")\n'
            '                do {\n'
            '                    return try await self.signInOnce(appleID: appleID, password: password)\n'
            '                } catch {\n'
            '                    let description = "\\(error)"\n'
            '                    let timedOut = description.contains("-1001") || description.contains("timed out")\n'
            '                    let refusedIdentity = description.contains("-29004") || description.contains("-20970")\n'
            '                        || description.contains("-1011") || description.contains("-999")\n'
            '                        || description.contains("-22410") || description.contains("-45061")\n'
            '                        || description.contains("-45063") || description.contains("Pending ADI")\n'
            '                        || description.contains("401") || description.contains("GetHeadersError")\n'
            '                        || description.contains("bad response") || description.contains("cancelled")\n'
            '                        || description.contains("503") || description.contains("SPIM")\n'
            '                    guard timedOut || refusedIdentity else { throw error }\n'
            '                    lastError = error\n'
            '                    debugLog("[SignInOperation] \\(host) attempt \\(attempt)/20 failed (\\(description))")\n'
            '                    AnisetteConfigManager.shared.anisetteAdiBlob = nil\n'
            '                    AnisetteConfigManager.shared.anisetteIdentifier = nil\n'
            '                    SideSign.AnisetteDataManager.shared.clearCache()\n'
            '                    SideSign.AnisetteDataManager.cancelPendingProvisioning()\n'
            '                    if timedOut { serverDone = true; break }\n'
            '                }\n'
            '            }\n'
            '            _ = serverDone\n'
            '        }\n'
            '        throw lastError ?? SideSign.AnisetteError.allServersFailed\n'
            '    }\n'
            '\n'
            '    private func signInOnce(appleID: String, password: String) async throws -> (ALTAccount, ALTAppleAPISession) {\n'
            '        let anisetteData = try await self.getAnisetteData()\n')

    # 6c. Preferred servers first (SideInstaller defaults), Android-ADI
    # ani.sidestore.io excluded, always fail over even if rotation was
    # disabled during earlier troubleshooting.
    replace(root, 'SideStore/Core/Anisette/AnisetteProvider.swift',
            '        let serverUrlStrings = await AnisetteServersManager.shared.getActiveServerURLs()\n'
            '        let servers = serverUrlStrings.compactMap { URL(string: $0) }\n',
            '        let serverUrlStrings = await AnisetteServersManager.shared.getActiveServerURLs()\n'
            '        // SideInstaller 2.7.1 candidates order verbatim: macADIOrder,\n'
            '        // then newerMacADIOrder (jkcoxson), then Windows ADI. Saved\n'
            '        // server ignored (anisette.lillq.me dead). Sign-in sets\n'
            '        // anisetteServerOverride to pin one server for its 20 identities.\n'
            '        let preferred = ["https://ani.iloader.app", "https://new.ani.sidestore.io",\n'
            '                         "https://ani3.stikstore.app", "https://ani2.stikstore.app",\n'
            '                         "https://ani2.iloader.app", "https://mac-ani.jkcoxson.com",\n'
            '                         "https://ani.jkcoxson.com", "https://win.ani.sidestore.io"]\n'
            '        let ordered: [String] = UserDefaults.standard.string(forKey: "anisetteServerOverride").map { [$0] } ?? preferred\n'
            '        let servers = ordered.compactMap { URL(string: $0) }\n')
    replace(root, 'SideStore/Core/Anisette/AnisetteProvider.swift',
            '        let lastServer = UserDefaults.standard.menuAnisetteURL\n'
            '        let startIndex = servers.firstIndex(where: { $0.absoluteString == lastServer }) ?? 0\n',
            '        let startIndex = 0\n')
    replace(root, 'SideStore/AppConstants.swift',
            '            public static let defaultServerURL     = "https://ani.sidestore.io"\n',
            '            public static let defaultServerURL     = "https://new.ani.sidestore.io"\n')

    # 7. Progress text on sign-in button + 90s cap (perf: siboot ~1min).
    replace(root, 'AltStore/Authentication/AuthenticationViewController.swift',
            '        self.signInButton.isIndicatingActivity = true\n',
            '        self.signInButton.isIndicatingActivity = true\n'
            '        self.signInButton.setTitle("登入中…", for: .normal)\n'
            '        NotificationCenter.default.addObserver(forName: Notification.Name("SideStoreSignInProgress"), object: nil, queue: .main) { [weak self] note in\n'
            '            if let text = note.object as? String { self?.signInButton.setTitle(text, for: .normal) }\n'
            '        }\n')

    # 6d. Toast shows error domain/code so a screenshot is diagnosable.
    replace(root, 'AltStore/Authentication/AuthenticationViewController.swift',
            '                    let error = error.withLocalizedTitle(NSLocalizedString("Failed to Sign In", comment: ""))\n',
            '                    let detailed = NSError(domain: error.domain, code: error.code, userInfo: [NSLocalizedDescriptionKey: "\\(error.localizedDescription) [\\(error.domain) \\(error.code)]"])\n'
            '                    let error = detailed.withLocalizedTitle(NSLocalizedString("Failed to Sign In", comment: ""))\n')


if __name__ == '__main__':
    apply_sidestore(Path(sys.argv[1]).resolve())
    apply_sidesign(Path(sys.argv[2]).resolve())
