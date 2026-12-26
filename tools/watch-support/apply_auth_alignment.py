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
            '            return currentMac\n'
            '        }\n'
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
            '        return client.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")\n'
            '    }\n'
            '\n'
            '    public func fetchAnisetteData(\n')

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
            '        for identityAttempt in 0..<10 {\n'
            '            do {\n'
            '                let result = try await fetchRemoteOnce(provider: provider, servers: servers, startIndex: startIndex, identifier: identifier, existingBlob: existingBlob, headers: headers, handler: handler)\n'
            '                if identityAttempt > 0 {\n'
            '                    AnisetteConfigManager.shared.anisetteIdentifier = identifier.uuidString\n'
            '                }\n'
            '                return result\n'
            '            } catch {\n'
            '                let description = "\\(error)"\n'
            '                let refusedIdentity = description.contains("401") || description.contains("-45061")\n'
            '                    || description.contains("GetHeadersError") || description.contains("-29004")\n'
            '                guard refusedIdentity, identityAttempt < 9 else { throw error }\n'
            '                lastProvisioningError = error\n'
            '                debugLog("[AnisetteProvider] Identity refused (\\(description)); trying a fresh machine identity")\n'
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
            '        while true {\n'
            '            do {\n'
            '                return try await self.signInOnce(appleID: appleID, password: password)\n'
            '            } catch {\n'
            '                let description = "\\(error)"\n'
            '                let refused = description.contains("-29004")\n'
            '                let badIdentity = description.contains("-22410") || description.contains("-45061")\n'
            '                guard (refused && identityResets < 10) || (badIdentity && identityResets < 1) else { throw error }\n'
            '                identityResets += 1\n'
            '                debugLog("[SignInOperation] Machine identity refused (\\(description)); resetting anisette identity (attempt \\(identityResets))")\n'
            '                AnisetteConfigManager.shared.anisetteAdiBlob = nil\n'
            '                AnisetteConfigManager.shared.anisetteIdentifier = nil\n'
            '            }\n'
            '        }\n'
            '    }\n'
            '\n'
            '    private func signInOnce(appleID: String, password: String) async throws -> (ALTAccount, ALTAppleAPISession) {\n'
            '        let anisetteData = try await self.getAnisetteData()\n')


if __name__ == '__main__':
    apply_sidestore(Path(sys.argv[1]).resolve())
    apply_sidesign(Path(sys.argv[2]).resolve())
