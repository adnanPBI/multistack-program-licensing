#import <Foundation/Foundation.h>
#import "licensekit.h"
NS_ASSUME_NONNULL_BEGIN
@interface LKVerifier : NSObject
// The caller owns the trusted policy; never read its keys/product from the license.
+ (int32_t)checkRequest:(NSDictionary<NSString *, id> *)request;
@end
NS_ASSUME_NONNULL_END
