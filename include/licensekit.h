#ifndef LICENSEKIT_H
#define LICENSEKIT_H
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32) && !defined(LK_STATIC)
# define LK_API __declspec(dllimport)
#else
# define LK_API
#endif
#ifdef __cplusplus
extern "C" {
#endif
enum lk_status {
  LK_VALID=0, LK_INVALID_INPUT=1, LK_INVALID_TOKEN=2, LK_UNKNOWN_KEY=3,
  LK_INVALID_SIGNATURE=4, LK_WRONG_PRODUCT=5, LK_WRONG_DEVICE=6,
  LK_NOT_YET_VALID=7, LK_EXPIRED=8, LK_FEATURE_DENIED=9, LK_CLOCK_INVALID=10,
  LK_CLOCK_ROLLBACK=11, LK_UNSUPPORTED_SCHEMA=12, LK_INTERNAL=99
};
LK_API uint32_t lk_abi_version(void);
/* Thread-safe. UTF-8 JSON; no allocation crosses the ABI. Caller owns buffer.
 * Access is granted only for LK_VALID. All other/unknown values deny access. */
LK_API int32_t lk_verify_json(const uint8_t *data, size_t len);
/* Managed lifecycle v1. Call synchronously under one exclusive namespace lock. */
typedef size_t (*lk_exchange)(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_capacity);
LK_API uint32_t lk_managed_version(void);
LK_API int32_t lk_managed_execute(const uint8_t *data, size_t len, lk_exchange exchange, void *ctx);
#ifdef __cplusplus
}
#endif
#endif
