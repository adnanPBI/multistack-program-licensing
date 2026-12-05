import Foundation
import CLicenseKit
public enum LicenseStatus: Int32 {
    case valid=0, invalidInput=1, invalidToken=2, unknownKey=3, invalidSignature=4
    case wrongProduct=5, wrongDevice=6, notYetValid=7, expired=8, featureDenied=9
    case clockInvalid=10, clockRollback=11, unsupportedSchema=12, internalError=99
}
public struct TrustedKey: Encodable, Sendable {
    public let kid: String
    public let public_key: String
    public init(kid: String, publicKey: String) { self.kid=kid; self.public_key=publicKey }
}
public enum LicenseKit {
    private struct Request: Encodable {
        let token: String
        let trusted_keys: [TrustedKey]
        let product: String
        let device_id: String?
        let feature: String?
        let last_seen_unix: Int64?
        let lease_max_seconds: Int64?
    }
    public static func check(token: String, trustedKeys: [TrustedKey], product: String,
                             deviceID: String? = nil, feature: String? = nil,
                             lastSeenUnix: Int64? = nil, leaseMaxSeconds: Int64? = nil) -> LicenseStatus {
        guard lk_abi_version()==1 else { return .internalError }
        let r=Request(token: token, trusted_keys: trustedKeys, product: product,
                      device_id: deviceID, feature: feature, last_seen_unix: lastSeenUnix, lease_max_seconds: leaseMaxSeconds)
        guard let data=try? JSONEncoder().encode(r), data.count<=131072 else { return .invalidInput }
        let code=data.withUnsafeBytes { raw in lk_verify_json(raw.bindMemory(to: UInt8.self).baseAddress, raw.count) }
        return LicenseStatus(rawValue: code) ?? .internalError
    }
}
