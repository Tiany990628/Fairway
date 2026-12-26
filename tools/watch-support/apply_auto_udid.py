"""Add on-phone Watch UDID auto-discovery to the pinned probe overlay.

Run after apply_english.py: anchors match the already-localized source, and
the new UI text is Traditional Chinese for users without a computer. The
UDID comes from the iPhone companion proxy device registry (the same source
the connection probe checks), is validated, and is saved to the same
UserDefaults key the manual field uses. It never leaves the device.
"""
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
GATEWAY = 'Dependencies/minimuxer/DeviceGateway/'
SETTINGS = 'SideStore/Core/WatchSupportSettings.swift'


def apply(store: Path, native: Path):
    edits = {}

    def replace(path, before, after):
        text = edits[path] if path in edits else path.read_text(encoding='utf-8')
        if text.count(before) != 1:
            raise ValueError(f'Unexpected upstream source: {path}: {before[:60]}')
        edits[path] = text.replace(before, after)

    replace(native / 'ffi/src/lib.rs', 'pub mod watch_install;',
            'pub mod watch_install;\npub mod watch_udid_discovery;')

    api = store / (GATEWAY + 'DeviceGatewayAPI.swift')
    replace(api, '    func fetchUDID() async throws -> String',
            '''    func discoverWatchUDID() async throws -> String

    func fetchUDID() async throws -> String''')
    replace(api, 'public extension DeviceGatewayAPI {',
            '''public extension DeviceGatewayAPI {
    func discoverWatchUDID() async throws -> String {
        throw NSError(domain: "FairwayWatchUDID", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "自動讀取手錶 UDID 需要 IDevice / Remote Pairing 連線，或改用手動輸入。"
        ])
    }
''')

    settings = store / SETTINGS
    replace(settings,
            '''                TextField(fairwayText("WatchのUDID", "Watch UDID"), text: $udid)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()''',
            '''                TextField(fairwayText("WatchのUDID", "Watch UDID"), text: $udid)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                SwiftUI.Button("自動讀取手錶 UDID") { autoDiscoverUDID() }.disabled(busy)
                Text("不用電腦：直接從這支 iPhone 讀取已配對手錶的 UDID 並填入。讀不到時仍可手動輸入。")
                    .font(.footnote).foregroundColor(.secondary)''')
    replace(settings,
            'Text(fairwayText("WindowsのWatch情報ツールで表示されたWatchのUDIDを入力してください。値はこの端末だけに保存します。", "Enter the Watch UDID shown by the Windows Watch info tool. It is stored only on this device."))',
            'Text("先按「自動讀取手錶 UDID」，不用電腦就能填入；讀不到時再手動輸入。值只保存在這支 iPhone 上。")')
    replace(settings, '    private func register() {',
            '''    private func autoDiscoverUDID() {
        busy = true
        message = ""
        Task { @MainActor in
            defer { busy = false }
            do {
                try await ensureMinimuxerReady()
                let discovered = try await minimuxer.gateway.discoverWatchUDID()
                let normalized = try WatchBundleSupport.validateUDID(discovered)
                udid = normalized
                UserDefaults.standard.set(normalized, forKey: WatchSupportSettings.udidKey)
                message = "已自動讀取手錶 UDID 並填入。接著按下面的註冊確認按鈕。"
            } catch let error as NSError where error.domain == "FairwayWatchUDID" {
                message = error.localizedDescription
            } catch {
                message = "自動讀取失敗。請確認 iPhone 已解鎖、LocalDevVPN 已連線、手錶在附近，再試一次，或手動輸入 UDID。"
            }
        }
    }

    private func register() {''')

    native_destination = native / 'ffi/src/watch_udid_discovery.rs'
    if native_destination.exists():
        raise ValueError(f'Native overlay already exists: {native_destination}')
    native_source = HERE / 'idevice/WatchUDIDDiscovery.rs'
    if not native_source.is_file():
        raise FileNotFoundError(native_source)
    for path, text in edits.items():
        path.write_text(text, encoding='utf-8', newline='\n')
    shutil.copyfile(native_source, native_destination)
    with (store / (GATEWAY + 'idevice/IdeviceGateway.swift')).open('a', encoding='utf-8', newline='\n') as out:
        out.write('\n')
        out.write((HERE / 'idevice/WatchUDIDDiscovery.swift').read_text(encoding='utf-8'))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: apply_auto_udid.py SIDESTORE IDEVICE')
    apply(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
