import Foundation
import Security

struct WidgetAccount: Codable, Identifiable, Hashable {
    let id: String
    let type: String
    let issuer: String
    let account: String
    let secret: String
    let algorithm: String
    let digits: Int
    let period: Int

    var label: String { issuer.isEmpty ? account : issuer }
}

/// Accounts the user chose for the widget, in a Keychain item shared between
/// the app and the widget extension through a keychain access group. Readable
/// after the first unlock following a reboot, and never synced to iCloud or
/// included in backups to other devices.
enum WidgetVault {
    private static let service = "com.usenalvo.signet.widget"
    private static let account = "accounts"

    /// "<TeamID>.com.usenalvo.signet.shared". Info.plist carries $(AppIdentifierPrefix) for both targets.
    private static var accessGroup: String? {
        guard let prefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String, !prefix.isEmpty else { return nil }
        return prefix + "com.usenalvo.signet.shared"
    }

    private static func baseQuery() -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let group = accessGroup { q[kSecAttrAccessGroup as String] = group }
        return q
    }

    static func save(json: String) {
        let accounts = parse(json)
        SecItemDelete(baseQuery() as CFDictionary)
        guard !accounts.isEmpty, let data = try? JSONEncoder().encode(accounts) else { return }
        var add = baseQuery()
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    static func load() -> [WidgetAccount] {
        var q = baseQuery()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return [] }
        return (try? JSONDecoder().decode([WidgetAccount].self, from: data)) ?? []
    }

    static func parse(_ json: String) -> [WidgetAccount] {
        guard let data = json.data(using: .utf8),
              let list = try? JSONDecoder().decode([WidgetAccount].self, from: data) else { return [] }
        return list.filter { $0.type == "totp" || $0.type == "steam" }
    }
}
