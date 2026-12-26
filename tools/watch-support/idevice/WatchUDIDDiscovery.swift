
// Watch UDID auto-discovery overlay. Reads the paired Watch UDID from the
// iPhone companion proxy registry on-device; nothing is logged or sent
// anywhere. Native handles stay inside their originating IDevice library.
extension IdeviceGateway {
    public func discoverWatchUDID() async throws -> String {
        try await withFFIDispatch(on: Self.watchQueue) {
            try self.verifyInitialized()
            guard self.pairingFileType == .rppairing else {
                throw Self.watchUDIDError("目前不是 Remote Pairing 連線，無法自動讀取。請確認連線設定，或手動輸入手錶 UDID。")
            }
            guard let bytes = self.pairingFileData,
                  let content = String(data: bytes, encoding: .utf8),
                  let endpoint = self.deviceEndpointIp else {
                throw Self.watchUDIDError("Remote Pairing 資料讀不到，無法自動讀取。請重新載入配對檔案，或手動輸入手錶 UDID。")
            }
            // Same isolation as the connection probe: a separate tunnel, so
            // heartbeat/install traffic on the shared gateway is untouched.
            let isolated = IdeviceGateway()
            try isolated.syncStart(pairingFileContent: content, preferred: .rppairing)
            isolated.setDeviceEndpointIp(endpoint)
            isolated.setPort(self.getPort(for: .rppairing), for: .rppairing)
            defer {
                isolated.invalidateConnection()
                isolated.cleanup()
            }
            try isolated.ensureRPConnection()
            var discovered: UnsafeMutablePointer<CChar>?
            let error = fairway_watch_udid_discovery(isolated.adapter, isolated.handshake, &discovered)
            defer {
                if let discovered { idevice_string_free(discovered) }
                if let error { idevice_error_free(error) }
            }
            if let error {
                // Only the static WUD_* code is read; no device data is shown.
                let diagnostic = error.pointee.message.map { String(cString: $0) } ?? ""
                throw Self.watchUDIDError(Self.watchUDIDMessage(for: diagnostic))
            }
            guard let discovered else {
                throw Self.watchUDIDError("沒有讀到手錶 UDID。請確認手錶已配對並在附近，或手動輸入。")
            }
            return String(cString: discovered)
        }
    }

    private static func watchUDIDMessage(for diagnostic: String) -> String {
        if diagnostic.contains("WUD_EMPTY") {
            return "這支 iPhone 沒有登記到已配對的手錶。請確認手錶已配對、開機並在附近，再試一次，或手動輸入 UDID。"
        }
        if diagnostic.contains("WUD_MULTIPLE") {
            return "登記裡有不只一台裝置，無法自動判斷是哪一台手錶。請手動輸入手錶 UDID。"
        }
        if diagnostic.contains("WUD_FORMAT") {
            return "讀到的裝置編號格式不正確，沒有填入。請手動輸入手錶 UDID。"
        }
        if diagnostic.contains("WUD_TIMEOUT") {
            return "自動讀取逾時。請確認手錶在附近、iPhone 已解鎖、LocalDevVPN 已連線，再試一次，或手動輸入 UDID。"
        }
        return "自動讀取失敗。請確認 iPhone 已解鎖、LocalDevVPN 已連線、手錶在附近，再試一次，或手動輸入 UDID。"
    }

    private static func watchUDIDError(_ message: String) -> NSError {
        NSError(domain: "FairwayWatchUDID", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
