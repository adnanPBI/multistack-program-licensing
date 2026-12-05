#import "LKManaged.h"
static size_t exchange(void *ctx,const uint8_t *req,size_t len,uint8_t *out,size_t cap){
    if(!ctx||!req||!out||len>262144)return 0;
    @autoreleasepool{@try{LKHostEffect block=(__bridge LKHostEffect)ctx;NSData *r=block([NSData dataWithBytes:req length:len]);if(!r||r.length>cap)return 0;memcpy(out,r.bytes,r.length);return r.length;}@catch(NSException *e){(void)e;return 0;}}
}
@implementation LKManaged { LKHostEffect _effect; NSLock *_gate; }
- (instancetype)initWithEffect:(LKHostEffect)effect{if((self=[super init])){_effect=[effect copy];_gate=[NSLock new];}return self;}
- (int32_t)execute:(NSData *)request{[_gate lock];@try{if(lk_managed_version()!=1)return LK_INTERNAL;return lk_managed_execute(request.bytes,request.length,exchange,(__bridge void *)_effect);}@finally{[_gate unlock];}}
@end
