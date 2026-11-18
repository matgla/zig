/* Force-included (-include) by `zig -ftcc` ahead of the C the C backend wrote.
 *
 * zig.h picks its compiler flavour by macro: __GNUC__ wins over __TINYC__, and
 * tcc defines __GNUC__.  On the zig_gcc path zig.h asks __has_attribute(aligned)
 * and friends, which tcc answers "no" to, and alignment silently goes away.
 * Undefining __GNUC__ puts zig.h on its zig_tinyc path, which asserts the
 * attributes tcc really supports.
 *
 * The headers zig.h pulls in are included FIRST, while __GNUC__ is still
 * defined, so they keep their GNU spellings (__builtin_va_list and friends).
 * A freestanding compile (-nostdinc, ZIG_TCC_FREESTANDING) sees the headers in
 * lib/tcc/include only; a hosted one gets libc's math.h too, and of string.h
 * only what zig.h and the C backend call.  Not string.h itself: its char *
 * prototypes (strcpy, strlen...) clash with the C backend's own declarations
 * of the same functions, uint8_t * where a translate-c'd header made them
 * [*c]u8 ("incompatible types for redefinition of 'strcpy'").  The mem*
 * functions take void * on both sides.  math.h is fine: the C backend
 * mangles its names (reserved_idents). */
#include <stdarg.h>
#include <stddef.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <float.h>
#ifndef ZIG_TCC_FREESTANDING
void *memcpy(void *, const void *, size_t);
void *memmove(void *, const void *, size_t);
void *memset(void *, int, size_t);
int memcmp(const void *, const void *, size_t);
#include <math.h>
#endif

#undef __GNUC__
#undef __GNUC_MINOR__
#undef __GNUC_PATCHLEVEL__
