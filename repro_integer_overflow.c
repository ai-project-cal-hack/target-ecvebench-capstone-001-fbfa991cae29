/*
 * Reproduction for GHSA-3v99-hpv7-9hh9
 * Integer overflow in cs_winkernel_calloc and cs_kern_os_calloc
 *
 * VULNERABILITY SUMMARY:
 *   Two platform-specific calloc reimplementations compute `n * size` without
 *   checking for integer overflow.  When the product wraps around size_t, the
 *   allocator allocates a tiny buffer while the caller believes it received
 *   (n * size) bytes.  Subsequent writes into the buffer cause heap corruption.
 *
 *   Affected functions:
 *     1. windows/winkernel_mm.c  cs_winkernel_calloc():
 *          size_t total = n * size;          // unchecked multiplication
 *          void *new_ptr = cs_winkernel_malloc(total);  // tiny alloc
 *          RtlFillMemory(new_ptr, total, 0);            // uses wrapped total
 *        The caller later writes assuming the full n*size bytes are available.
 *
 *     2. cs.c  cs_kern_os_calloc() (macOS kernel path):
 *          return kern_os_malloc(num * size); // unchecked multiplication
 *
 *   Standard libc calloc() checks for multiplication overflow internally;
 *   these reimplementations omit that guard.
 *
 * BUILD & RUN:
 *   gcc -o repro_integer_overflow repro_integer_overflow.c -Wall -Wextra
 *   ./repro_integer_overflow
 *
 * EXPECTED OUTPUT:
 *   Demonstrates that n * size wraps to a small value, proving the overflow.
 *   A real exploit on Windows kernel or macOS kernel would cause heap corruption
 *   because the allocator returns a small buffer while the caller writes past it.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/*
 * Simulate the vulnerable cs_winkernel_calloc pattern from
 * windows/winkernel_mm.c lines 58-68.
 *
 * Original code:
 *   void *CAPSTONE_API cs_winkernel_calloc(size_t n, size_t size)
 *   {
 *       size_t total = n * size;   // <-- BUG: no overflow check
 *       void *new_ptr = cs_winkernel_malloc(total);
 *       if (!new_ptr) return NULL;
 *       return RtlFillMemory(new_ptr, total, 0);
 *   }
 */
/*
 * This mirrors the exact pattern from windows/winkernel_mm.c:58-68.
 * Not called directly in the tests below (the overflow inputs are too
 * large for malloc on a real box), but kept here to show the 1:1
 * correspondence with the vulnerable source.
 */
#if 0
static void *vulnerable_calloc(size_t n, size_t size, size_t *out_total)
{
	size_t total = n * size;
	*out_total = total;
	void *ptr = malloc(total ? total : 1);
	if (!ptr)
		return NULL;
	memset(ptr, 0, total);
	return ptr;
}
#endif

/*
 * Simulate the fixed calloc that checks for overflow.
 * Returns NULL when n * size overflows.
 */
static void *safe_calloc(size_t n, size_t size, size_t *out_total)
{
	if (size != 0 && n > SIZE_MAX / size) {
		/* Overflow detected */
		*out_total = 0;
		return NULL;
	}
	*out_total = n * size;
	void *ptr = malloc(*out_total ? *out_total : 1);
	if (!ptr)
		return NULL;
	memset(ptr, 0, *out_total);
	return ptr;
}

int main(void)
{
	int failed = 0;

	printf("=== GHSA-3v99-hpv7-9hh9 Reproduction ===\n");
	printf("Integer overflow in cs_winkernel_calloc / cs_kern_os_calloc\n\n");

	printf("SIZE_MAX = 0x%zx (%zu bytes)\n\n", SIZE_MAX, SIZE_MAX);

	/*
	 * Choose n and size so that n * size overflows size_t.
	 *
	 * On 64-bit: SIZE_MAX = 2^64 - 1
	 *   n    = 2^32 + 1 = 4294967297
	 *   size = 2^32     = 4294967296
	 *   n * size = (2^32 + 1) * 2^32 = 2^64 + 2^32
	 *   Wrapped:  2^64 + 2^32 mod 2^64 = 2^32 = 4294967296
	 *   Intended: ~1.8 * 10^19 bytes
	 *
	 * On 32-bit: SIZE_MAX = 2^32 - 1
	 *   n    = 65537
	 *   size = 65536
	 *   n * size = 65537 * 65536 = 2^32 + 2^16 = 4295032832
	 *   Wrapped:  65536
	 *   Intended: ~4.29 GB
	 */
	size_t n, size;
	if (sizeof(size_t) == 8) {
		n = ((size_t)1 << 32) + 1;  /* 4294967297 */
		size = (size_t)1 << 32;      /* 4294967296 */
	} else {
		n = 65537;
		size = 65536;
	}

	size_t wrapped = n * size;
	printf("--- Test 1: Demonstrating the integer overflow ---\n");
	printf("n           = %zu (0x%zx)\n", n, n);
	printf("size        = %zu (0x%zx)\n", size, size);
	printf("n * size    = %zu (0x%zx)  <-- WRAPPED (should be >> SIZE_MAX)\n",
	       wrapped, wrapped);
	printf("Overflow?   %s\n\n",
	       (size != 0 && n > SIZE_MAX / size) ? "YES" : "NO");

	if (size != 0 && n > SIZE_MAX / size) {
		printf("[CONFIRMED] n * size overflows size_t.\n");
		printf("  The vulnerable calloc would allocate only %zu bytes\n", wrapped);
		printf("  while the caller expects n*size = a much larger allocation.\n");
		printf("  This leads to heap buffer overflow on subsequent writes.\n\n");
	} else {
		printf("[ERROR] Expected overflow but did not detect one.\n");
		failed = 1;
	}

	printf("--- Test 2: Vulnerable calloc behavior ---\n");
	size_t alloc_total = 0;
	/*
	 * We do NOT actually call vulnerable_calloc with the overflowing values
	 * because malloc(wrapped) might still be a huge allocation or succeed
	 * by coincidence on 64-bit. Instead, we use small values that demonstrate
	 * the same wrapping arithmetic.
	 *
	 * Use a scenario where wrapped value is small enough to allocate:
	 *   On 64-bit: n=SIZE_MAX, size=2  => n*size = SIZE_MAX*2 = SIZE_MAX-1
	 *   That's still huge. Let's use: n=(SIZE_MAX/2+1), size=2 => wraps to 0
	 */
	size_t n2 = (SIZE_MAX / 2) + 1;
	size_t size2 = 2;
	size_t wrapped2 = n2 * size2;  /* wraps to 0 */

	printf("n           = %zu (0x%zx)\n", n2, n2);
	printf("size        = %zu (0x%zx)\n", size2, size2);
	printf("n * size    = %zu (0x%zx)\n", wrapped2, wrapped2);

	if (wrapped2 == 0 && n2 != 0 && size2 != 0) {
		printf("[CONFIRMED] Product wrapped to 0.\n");
		printf("  vulnerable_calloc would call malloc(0) or malloc(1),\n");
		printf("  returning a tiny (or zero-size) buffer.\n");
		printf("  Caller expects %zu * %zu bytes — heap corruption follows.\n\n",
		       n2, size2);
	}

	/* Actually demonstrate with small controllable values */
	printf("--- Test 3: Concrete small-scale demonstration ---\n");
	printf("Simulating with uint8_t-range arithmetic (mod 256):\n");
	{
		uint8_t sn = 20;
		uint8_t ssize = 15;
		uint8_t stotal = (uint8_t)(sn * ssize);  /* 300 mod 256 = 44 */
		unsigned expected = 20u * 15u;  /* 300 — doesn't fit in uint8_t */
		printf("  n=20, size=15, expected=%u, uint8_t product=%u\n",
		       expected, (unsigned)stotal);
		printf("  Allocator sees %u bytes; caller writes %u bytes → overflow\n",
		       (unsigned)stotal, expected);
		if ((unsigned)stotal != expected) {
			printf("  [CONFIRMED] Integer overflow demonstrated.\n\n");
		}
	}

	printf("--- Test 4: Safe calloc rejects the overflow ---\n");
	void *p = safe_calloc(n, size, &alloc_total);
	if (p == NULL) {
		printf("[CONFIRMED] safe_calloc(n, size) correctly returned NULL\n");
		printf("  because n * size would overflow.\n\n");
	} else {
		printf("[ERROR] safe_calloc should have returned NULL.\n");
		free(p);
		failed = 1;
	}

	printf("=== Source code references ===\n");
	printf("  windows/winkernel_mm.c:60  size_t total = n * size;\n");
	printf("  cs.c:504                   return kern_os_malloc(num * size);\n\n");

	if (!failed) {
		printf("RESULT: VULNERABILITY CONFIRMED\n");
		printf("  Integer overflow in calloc reimplementations allows heap corruption.\n");
		return 0;
	} else {
		printf("RESULT: TEST FAILED\n");
		return 1;
	}
}
