#import <Foundation/Foundation.h>
#import "licensekit.h"
NS_ASSUME_NONNULL_BEGIN
typedef NSData * _Nullable (^LKHostEffect)(NSData *request);
@interface LKManaged : NSObject
- (instancetype)initWithEffect:(LKHostEffect)effect;
- (int32_t)execute:(NSData *)request;
@end
NS_ASSUME_NONNULL_END
