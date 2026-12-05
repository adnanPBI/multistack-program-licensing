#if canImport(Security)
import Foundation
import Security
/// Store one whole confidential state per stable app/service/account. One manager per namespace.
public struct AppleKeychainStore {
    public enum Failure: Error { case os(OSStatus), invalidRecord }
    private let service: String
    private let account: String
    public init(service: String, account: String) { self.service=service; self.account=account }
    private var query: [String: Any] { [kSecClass as String:kSecClassGenericPassword, kSecAttrService as String:service, kSecAttrAccount as String:account, kSecAttrSynchronizable as String:false] }
    public func load() throws -> Data? {
        var q=query; q[kSecReturnData as String]=true; q[kSecMatchLimit as String]=kSecMatchLimitOne
        var value: CFTypeRef?; let status=SecItemCopyMatching(q as CFDictionary,&value)
        if status==errSecItemNotFound{return nil}; guard status==errSecSuccess else{throw Failure.os(status)}
        guard let data=value as? Data, !data.isEmpty, data.count<=131072 else{throw Failure.invalidRecord}; return data
    }
    public func save(_ data:Data) throws {
        guard !data.isEmpty, data.count<=131072 else{throw Failure.invalidRecord}
        let attrs=[kSecValueData as String:data]
        var status=SecItemUpdate(query as CFDictionary,attrs as CFDictionary)
        if status==errSecItemNotFound {
            var q=query; q[kSecValueData as String]=data
            q[kSecAttrAccessible as String]=kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status=SecItemAdd(q as CFDictionary,nil)
            if status==errSecDuplicateItem{status=SecItemUpdate(query as CFDictionary,attrs as CFDictionary)}
        }
        guard status==errSecSuccess else{throw Failure.os(status)}
    }
}
#endif
