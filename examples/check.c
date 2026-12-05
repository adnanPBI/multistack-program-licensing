#include <stdio.h>
#include "licensekit.h"
/* Example only: stdin must contain a request constructed by a trusted host.
   Do not let customers choose their own trusted_keys/product policy. */
int main(void) {
    uint8_t request[131073]; size_t n=fread(request,1,sizeof request,stdin);
    if(ferror(stdin)||n>131072||lk_abi_version()!=1) return 99;
    int32_t code=lk_verify_json(request,n); printf("%d\n",code); return code==LK_VALID?0:1;
}
