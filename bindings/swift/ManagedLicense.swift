import Foundation
import CLicenseKit
/// Supply host effects (load/save, identity, post); one exclusive namespace owner.
public final class ManagedLicense {
    public typealias Effect = (Data) throws -> Data
    private final class Context { let effect: Effect; init(_ e: @escaping Effect){effect=e} }
    private let gate=NSLock()
    private let effect: Effect
    public init(effect: @escaping Effect){self.effect=effect}
    public func execute(_ request: Data) -> LicenseStatus {
        gate.lock(); defer{gate.unlock()}
        guard lk_managed_version()==1, request.count<=131072 else{return .internalError}
        let ctx=Unmanaged.passRetained(Context(effect));defer{ctx.release()}
        let cb: lk_exchange = { context, src, length, dest, capacity in
            guard let context=context, let src=src, let dest=dest, length<=262144 else{return 0}
            let c=Unmanaged<Context>.fromOpaque(context).takeUnretainedValue()
            guard let result=try? c.effect(Data(bytes:src,count:length)), result.count<=capacity else{return 0}
            result.copyBytes(to:dest,count:result.count);return result.count
        }
        let result=request.withUnsafeBytes{b in lk_managed_execute(b.bindMemory(to:UInt8.self).baseAddress,b.count,cb,ctx.toOpaque())}
        return LicenseStatus(rawValue:result) ?? .internalError
    }
}
