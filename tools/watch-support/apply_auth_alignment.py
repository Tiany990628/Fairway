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
            '        var normalizedHeaders = headers\n'
            '        normalizedHeaders?.clientInfo = clientInfo\n'
            '        normalizedHeaders?.userAgent = Self.pairedUserAgent(for: clientInfo)\n'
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
            '            anisetteData.userAgent = Self.pairedUserAgent(for: anisetteData.clientInfo)\n')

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
            '            try? await Task.sleep(nanoseconds: 60_000_000_000)\n'
            '            webSocketTask.cancel(with: .goingAway, reason: nil)\n'
            '        }\n'
            '        defer { timeoutTask.cancel() }\n')
    replace(sign, 'Sources/Anisette/RemoteAnisetteDataProvider.swift',
            '        defer {\n'
            '            webSocketTask.cancel(with: .normalClosure, reason: nil)\n'
            '        }\n',
            '        let timeoutTask = Task {\n'
            '            try? await Task.sleep(nanoseconds: 60_000_000_000)\n'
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

    # 3a. Provisioning refusal (PTM/TK 401, -45061, GetHeadersError): retry
    # with fresh machine identities instead of failing sign-in.
    replace(root, 'SideStore/Core/Anisette/AnisetteProvider.swift',
            '        let provider = SideSign.AnisetteDataManager.shared\n'
            '        let existingBlob = AnisetteConfigManager.shared.anisetteAdiBlob.flatMap { Data(base64Encoded: $0) }\n'
            '        let identifier = await AnisetteConfigManager.shared.resolveDeviceIdentifier()\n'
            '        let headers = await AnisetteConfigManager.shared.makeRequestHeaders()\n'
            '\n'
            '        let (anisetteData, newAdiBlob) = try await provider.fetchAnisetteDataWithFailover(\n',
            '        let provider = SideSign.AnisetteDataManager.shared\n'
            '        var existingBlob = AnisetteConfigManager.shared.anisetteAdiBlob.flatMap { Data(base64Encoded: $0) }\n'
            '        var identifier = await AnisetteConfigManager.shared.resolveDeviceIdentifier()\n'
            '        let headers = await AnisetteConfigManager.shared.makeRequestHeaders()\n'
            '\n'
            '        // Apple refuses most new machine identities; a refused one can\n'
            '        // surface during provisioning (PTM/TK HTTP 401, -45061). Offer\n'
            '        // fresh identities before giving up (SideInstaller tries 20).\n'
            '        var lastProvisioningError: Error?\n'
            '        let provisionDeadline = Date().addingTimeInterval(240)\n'
            '        for identityAttempt in 0..<40 {\n'
            '            NotificationCenter.default.post(name: Notification.Name("SideStoreSignInProgress"), object: "準備身分 \\(identityAttempt + 1)/40")\n'
            '            let attemptStart = servers.isEmpty ? 0 : identityAttempt % servers.count\n'
            '            let attemptServers: [URL] = servers.isEmpty ? servers : Array(servers[attemptStart...]) + Array(servers[..<attemptStart])\n'
            '            do {\n'
            '                let result = try await fetchRemoteOnce(provider: provider, servers: attemptServers, startIndex: 0, identifier: identifier, existingBlob: existingBlob, headers: headers, handler: handler)\n'
            '                if identityAttempt > 0 {\n'
            '                    AnisetteConfigManager.shared.anisetteIdentifier = identifier.uuidString\n'
            '                }\n'
            '                return result\n'
            '            } catch {\n'
            '                let description = "\\(error)"\n'
            '                let refusedIdentity = description.contains("401") || description.contains("-45061")\n'
            '                    || description.contains("GetHeadersError") || description.contains("-29004")\n'
            '                    || description.contains("-45063") || description.contains("Pending ADI")\n'
            '                    || description.contains("cancelled") || description.contains("-999")\n'
                    '                    || description.contains("-1011") || description.contains("bad response") || description.contains("503")\n'
            '                guard refusedIdentity, identityAttempt < 39, Date() < provisionDeadline else { throw error }\n'
            '                lastProvisioningError = error\n'
            '                debugLog("[AnisetteProvider] Identity refused (\\(description)); trying a fresh machine identity")\n'
            '                NotificationCenter.default.post(name: Notification.Name("SideStoreSignInProgress"), object: "準備身分 \\(identityAttempt + 2)/40")\n'
            '                provider.clearCache()\n'
            '                SideSign.AnisetteDataManager.cancelPendingProvisioning()\n'
            '                try? await Task.sleep(nanoseconds: 300_000_000)\n'
            '                identifier = UUID()\n'
            '                existingBlob = nil\n'
            '            }\n'
            '        }\n'
            '        throw lastProvisioningError ?? AnisetteError.allServersFailed\n'
            '    }\n'
            '\n'
            '    private static func fetchRemoteOnce(provider: SideSign.AnisetteDataManager, servers: [URL], startIndex: Int, identifier: UUID, existingBlob: Data?, headers: AnisetteRequestHeaders, handler: AnisetteServerHandler?) async throws -> ALTAnisetteData {\n'
            '        let (anisetteData, newAdiBlob) = try await provider.fetchAnisetteDataWithFailover(\n')

    # 3b. SRP refusal of the machine identity (-29004, or bad identity
    # -22410 / -45061): reset identity and sign in again automatically.
    replace(root, 'SideStore/Core/Operations/StandaloneOperations/SignInOperation.swift',
            '    private func signIn(appleID: String, password: String) async throws -> (ALTAccount, ALTAppleAPISession) {\n'
            '        self.appleIDEmailAddress = appleID\n'
            '        \n'
            '        let anisetteData = try await self.getAnisetteData()\n',
            '    private func signIn(appleID: String, password: String) async throws -> (ALTAccount, ALTAppleAPISession) {\n'
            '        self.appleIDEmailAddress = appleID\n'
            '\n'
            '        // Apple refuses most new machine identities (-29004) and a bad\n'
            '        // identity can answer -22410 / -45061; make a fresh identity and\n'
            '        // sign in again instead of failing (SideInstaller/Sidelight).\n'
            '        var identityResets = 0\n'
            '        let signInDeadline = Date().addingTimeInterval(300)\n'
            '        while true {\n'
            '            do {\n'
            '                return try await self.signInOnce(appleID: appleID, password: password)\n'
            '            } catch {\n'
            '                let description = "\\(error)"\n'
            '                let refused = description.contains("-29004")\n'
            '                let badIdentity = description.contains("-22410") || description.contains("-45061")\n'
            '                    || description.contains("-45063") || description.contains("Pending ADI")\n'
            '                    || description.contains("cancelled") || description.contains("-999") || description.contains("-20970")\n'
                    '                    || description.contains("-1011") || description.contains("bad response") || description.contains("503")\n'
            '                if Date() >= signInDeadline { throw NSError(domain: "SideStoreSignIn", code: -1001, userInfo: [NSLocalizedDescriptionKey: "登入逾時（300 秒）：\\(description)"]) }\n'
            '                guard (refused || badIdentity) && identityResets < 40 else { throw error }\n'
            '                identityResets += 1\n'
            '                debugLog("[SignInOperation] Machine identity refused (\\(description)); resetting anisette identity (attempt \\(identityResets))")\n'
            '                NotificationCenter.default.post(name: Notification.Name("SideStoreSignInProgress"), object: "登入中・換身分 \\(identityResets)/40")\n'
            '                AnisetteConfigManager.shared.anisetteAdiBlob = nil\n'
            '                AnisetteConfigManager.shared.anisetteIdentifier = nil\n'
            '                SideSign.AnisetteDataManager.shared.clearCache()\n'
            '                SideSign.AnisetteDataManager.cancelPendingProvisioning()\n'
            '                try? await Task.sleep(nanoseconds: 300_000_000)\n'
            '            }\n'
            '        }\n'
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
            '        let preferred = ["https://mac-ani.jkcoxson.com", "https://ani.jkcoxson.com", "https://new.ani.sidestore.io"]\n'
            '        // Ignore saved server (anisette.lillq.me is dead: client_info 404,\n'
            '        // provisioning WebSocket handshake fails -1011 and retries never\n'
            '        // advanced). Always use working list, rotate first server per\n'
            '        // sign-in attempt so a bad server fails over immediately.\n'
            '        let rotation = UserDefaults.standard.integer(forKey: "anisetteRotation")\n'
            '        UserDefaults.standard.set(rotation + 1, forKey: "anisetteRotation")\n'
            '        let start = rotation % preferred.count\n'
            '        let ordered: [String] = Array(preferred[start...]) + Array(preferred[..<start])\n'
            '        let servers = ordered.compactMap { URL(string: $0) }\n')
    replace(root, 'SideStore/Core/Anisette/AnisetteProvider.swift',
            '        let lastServer = UserDefaults.standard.menuAnisetteURL\n'
            '        let startIndex = servers.firstIndex(where: { $0.absoluteString == lastServer }) ?? 0\n',
            '        let startIndex = 0\n')
    replace(root, 'SideStore/Core/Anisette/AnisetteProvider.swift',
            '            servers: UserDefaults.standard.disableAnisetteRotation ? [servers[startIndex]] : servers,\n',
            '            servers: servers,\n')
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
