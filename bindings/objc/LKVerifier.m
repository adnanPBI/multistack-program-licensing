#import "LKVerifier.h"
@implementation LKVerifier
+ (int32_t)checkRequest:(NSDictionary<NSString *,id> *)request {
    if (lk_abi_version()!=1) return LK_INTERNAL;
    if (![NSJSONSerialization isValidJSONObject:request]) return LK_INVALID_INPUT;
    NSError *error=nil;
    NSData *data=[NSJSONSerialization dataWithJSONObject:request options:0 error:&error];
    if (!data || error || data.length>131072) return LK_INVALID_INPUT;
    int32_t code=lk_verify_json(data.bytes, data.length);
    return (code>=0 && code<=12) ? code : LK_INTERNAL;
}
@end
