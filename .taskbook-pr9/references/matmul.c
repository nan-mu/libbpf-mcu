/*
 * EXB2 task 7: classical square matrix multiplication.
 *
 * Input:  A followed by B, both row-major little-endian u32 matrices.
 * Output: the complete row-major u32 matrix C in independent Scratch.
 * Each round computes C[i,j] = sum(A[i,k] * B[k,j]).
 *
 * This is a standalone program for the existing include-bpf/ and include/
 * SDKs. It uses no maps or helpers and does not put matrices on the BPF stack.
 */
#include "vmlinux.h"

typedef unsigned char eb_u8;
typedef unsigned short eb_u16;
typedef unsigned int eb_u32;
typedef __u64 eb_u64;

_Static_assert(sizeof(eb_u8) == 1 && sizeof(eb_u16) == 2 &&
               sizeof(eb_u32) == 4 && sizeof(eb_u64) == 8, "integer widths");

#define EB_TASK_ID 7u
#define EB_MAGIC 0x32425845u
#define EB_VERSION 2u
#define EB_HEADER_BYTES 64u
#define EB_CONTEXT_BYTES 8258u
#define EB_NOT_RUN 0xffffffffu
#define EB_MAX_N 26u
#define EB_MAX_ELEMENT 255u
#define EB_MAX_ROUNDS 65536u
#define EB_MAX_INPUT_WORDS (2u * EB_MAX_N * EB_MAX_N)

_Static_assert(EB_HEADER_BYTES + 12u * EB_MAX_N * EB_MAX_N <= EB_CONTEXT_BYTES,
               "both input matrices and the output fit in EXB2");
_Static_assert(EB_MAX_N * EB_MAX_ELEMENT * EB_MAX_ELEMENT <= 0xffffffffu,
               "each matrix result fits in u32");
_Static_assert(EB_CONTEXT_BYTES <= 0x4000u,
               "validated packet offsets fit the scalar mask");

enum eb_status {
    EB_OK = 0,
    EB_BAD_MAGIC = 1,
    EB_BAD_VERSION = 2,
    EB_BAD_TASK = 3,
    EB_BAD_RANGE = 4,
    EB_BAD_LAYOUT = 5,
    EB_BAD_VARIANT = 6,
    EB_SHORT_BUFFER = 7
};

enum eb_offset {
    EB_O_MAGIC = 0,
    EB_O_VERSION = 4,
    EB_O_HEADER = 6,
    EB_O_TASK = 8,
    EB_O_N = 12,
    EB_O_ROUNDS = 16,
    EB_O_VARIANT = 20,
    EB_O_SEED = 24,
    EB_O_INPUT_BYTES = 28,
    EB_O_SCRATCH_BYTES = 32,
    EB_O_STATUS = 36,
    EB_O_COMPLETED = 40,
    EB_O_RESULT_LO = 44,
    EB_O_RESULT_HI = 48,
    EB_O_DIGEST = 52,
    EB_O_RESERVED0 = 56,
    EB_O_RESERVED1 = 60
};

#define EB_INLINE static __inline__ __attribute__((always_inline))
#define EB_LOOP _Pragma("clang loop unroll(disable)")

/* Keep dynamic scalar offsets and packet bounds visible to the verifier.
 * The validated matrix layout never reaches the mask boundary.
 */
EB_INLINE eb_u32 eb_offset(eb_u32 offset)
{
    __asm__ __volatile__("" : "+r"(offset));
    return offset & 0x3fffu;
}

#define EB_CHECK(ptr, width) do { \
    __asm__ __volatile__("" : "+r"(ptr)); \
    if ((ptr) + (width) > end) return EB_SHORT_BUFFER; \
} while (0)

/* Bytewise access preserves little-endian semantics without an alignment
 * requirement on the caller's packet buffer.
 */
EB_INLINE eb_u16 eb_load16(const eb_u8 *p)
{
    return (eb_u16)((eb_u16)p[0] | ((eb_u16)p[1] << 8));
}

EB_INLINE eb_u32 eb_load32(const eb_u8 *p)
{
    return (eb_u32)p[0] | ((eb_u32)p[1] << 8) |
           ((eb_u32)p[2] << 16) | ((eb_u32)p[3] << 24);
}

EB_INLINE eb_u32 eb_load32_volatile(const volatile eb_u8 *p)
{
    return (eb_u32)p[0] | ((eb_u32)p[1] << 8) |
           ((eb_u32)p[2] << 16) | ((eb_u32)p[3] << 24);
}

EB_INLINE void eb_store32(eb_u8 *p, eb_u32 value)
{
    p[0] = (eb_u8)value;
    p[1] = (eb_u8)(value >> 8);
    p[2] = (eb_u8)(value >> 16);
    p[3] = (eb_u8)(value >> 24);
}

struct eb_result {
    eb_u32 lo;
    eb_u32 hi;
};

/* The caller has already validated n and the entire input/scratch layout.
 * Check all of A and B before the first output write. In particular, an
 * out-of-range element at the end of B must not leave a partial C.
 */
EB_INLINE eb_u32 eb_validate_input(const eb_u8 *in, eb_u32 words,
                                  const eb_u8 *end)
{
    EB_LOOP
    for (eb_u32 i = 0; i < EB_MAX_INPUT_WORDS && i < words; ++i) {
        const eb_u8 *element = in + eb_offset(4u * i);
        EB_CHECK(element, 4u);
        if (eb_load32(element) > EB_MAX_ELEMENT)
            return EB_BAD_RANGE;
    }
    return EB_OK;
}

/* n is validated in 1..26. Only indexes and one accumulator are local.
 * Read A[i,k] and B[k,j] directly from Input, then overwrite C[i,j].
 * A complete round uses n^3 multiplications and never reads an old C value.
 * Each sum is at most 26 * 255 * 255 = 1,690,650.
 */
EB_INLINE eb_u32 eb_matmul_round(const eb_u8 *in, eb_u8 *scratch, eb_u32 n,
                                struct eb_result *out, const eb_u8 *end)
{
    eb_u32 matrix_words = n * n;
    eb_u32 matrix_bytes = 4u * matrix_words;

    EB_LOOP
    for (eb_u32 i = 0; i < EB_MAX_N && i < n; ++i) {
        eb_u32 row = i * n;

        EB_LOOP
        for (eb_u32 j = 0; j < EB_MAX_N && j < n; ++j) {
            eb_u32 sum = 0;

            EB_LOOP
            for (eb_u32 k = 0; k < EB_MAX_N && k < n; ++k) {
                const eb_u8 *a = in + eb_offset(4u * (row + k));
                const eb_u8 *b = in + eb_offset(matrix_bytes +
                                                4u * (k * n + j));
                EB_CHECK(a, 4u);
                EB_CHECK(b, 4u);
                sum += eb_load32(a) * eb_load32(b);
            }

            eb_u8 *c = scratch + eb_offset(4u * (row + j));
            EB_CHECK(c, 4u);
            eb_store32(c, sum);
        }
    }

    eb_u8 *last = scratch + eb_offset(4u * (matrix_words - 1u));
    EB_CHECK(scratch, 4u);
    EB_CHECK(last, 4u);
    out->lo = eb_load32(scratch);
    out->hi = eb_load32(last);
    return EB_OK;
}

/* Only the response fields, offsets 36..55, are modified here. */
EB_INLINE eb_u32 eb_finish(eb_u8 *mem, eb_u32 status, eb_u32 completed,
                          struct eb_result result, eb_u32 digest)
{
    eb_store32(mem + EB_O_COMPLETED, completed);
    eb_store32(mem + EB_O_RESULT_LO, result.lo);
    eb_store32(mem + EB_O_RESULT_HI, result.hi);
    eb_store32(mem + EB_O_DIGEST, digest);
    eb_store32(mem + EB_O_STATUS, status);
    return status;
}

EB_INLINE eb_u32 eb_execute(eb_u8 *mem, eb_u32 byte_length, const eb_u8 *end)
{
    struct eb_result result = {0, 0};

    if (byte_length != EB_CONTEXT_BYTES)
        return EB_SHORT_BUFFER;

    eb_finish(mem, EB_NOT_RUN, 0, result, 0);
    if (eb_load32(mem + EB_O_MAGIC) != EB_MAGIC)
        return eb_finish(mem, EB_BAD_MAGIC, 0, result, 0);
    if (eb_load16(mem + EB_O_VERSION) != EB_VERSION ||
        eb_load16(mem + EB_O_HEADER) != EB_HEADER_BYTES)
        return eb_finish(mem, EB_BAD_VERSION, 0, result, 0);
    if (eb_load32(mem + EB_O_TASK) != EB_TASK_ID)
        return eb_finish(mem, EB_BAD_TASK, 0, result, 0);
    if (eb_load32(mem + EB_O_RESERVED0) || eb_load32(mem + EB_O_RESERVED1))
        return eb_finish(mem, EB_BAD_LAYOUT, 0, result, 0);

    eb_u32 n = eb_load32(mem + EB_O_N);
    eb_u32 rounds = eb_load32(mem + EB_O_ROUNDS);
    eb_u32 variant = eb_load32(mem + EB_O_VARIANT);
    eb_u32 input_bytes = eb_load32(mem + EB_O_INPUT_BYTES);
    eb_u32 scratch_bytes = eb_load32(mem + EB_O_SCRATCH_BYTES);

    /* Bound n before computing n*n or any pointer offset. */
    if (!n || n > EB_MAX_N || !rounds || rounds > EB_MAX_ROUNDS)
        return eb_finish(mem, EB_BAD_RANGE, 0, result, 0);
    if (variant)
        return eb_finish(mem, EB_BAD_VARIANT, 0, result, 0);

    eb_u32 matrix_words = n * n;
    eb_u32 required_input = 8u * matrix_words;
    eb_u32 required_scratch = 4u * matrix_words;
    if (input_bytes != required_input || scratch_bytes != required_scratch)
        return eb_finish(mem, EB_BAD_LAYOUT, 0, result, 0);

    eb_u32 remaining = byte_length - EB_HEADER_BYTES;
    if (required_input > remaining ||
        required_scratch > remaining - required_input)
        return eb_finish(mem, EB_SHORT_BUFFER, 0, result, 0);

    /* Form dynamic pointers only after proving the entire layout fits.
     * At n=26 Input is 5408 bytes, so the other workloads' 4096-byte input
     * limit must not be applied to this program.
     */
    const eb_u8 *in = mem + EB_HEADER_BYTES;
    eb_u8 *scratch = mem + EB_HEADER_BYTES + eb_offset(required_input);
    eb_u32 status = eb_validate_input(in, 2u * matrix_words, end);
    if (status != EB_OK)
        return eb_finish(mem, status, 0, result, 0);

    eb_u32 digest = eb_load32(mem + EB_O_SEED) ^ 0x811c9dc5u;

    EB_LOOP
    for (eb_u32 r = 0; r < rounds; ++r) {
        /* The caller must keep the request stable during a call. Re-read the
         * scale and keep a compiler memory boundary around each full round,
         * so repeated rounds retain their input reads and output writes.
         */
        __asm__ __volatile__("" ::: "memory");
        eb_u32 round_n = eb_load32_volatile(mem + EB_O_N);
        if (round_n != n)
            return eb_finish(mem, EB_BAD_RANGE, r, result, digest);

        status = eb_matmul_round(in, scratch, round_n, &result, end);
        if (status != EB_OK)
            return eb_finish(mem, status, r, result, digest);

        digest = (digest << 5) | (digest >> 27);
        digest ^= result.lo;
        digest += result.hi ^ r ^ 0x9e3779b9u;
        __asm__ __volatile__("" : "+r"(digest) : : "memory");
    }

    return eb_finish(mem, EB_OK, rounds, result, digest);
}

__attribute__((section("xdp"), used))
int exec_entry(struct xdp_md *ctx)
{
    eb_u8 *data = (eb_u8 *)(unsigned long)ctx->data;
    eb_u8 *end = (eb_u8 *)(unsigned long)ctx->data_end;

    /* Match the existing EXB2 XDP entry: reject short and oversized requests
     * before writing any response fields.
     */
    if (data + EB_CONTEXT_BYTES > end)
        return 0;
    if ((eb_u64)(end - data) != EB_CONTEXT_BYTES)
        return 0;

    return eb_execute(data, EB_CONTEXT_BYTES, end) == EB_OK
        ? 2 /* XDP_PASS */
        : 0 /* XDP_ABORTED */;
}

char eb_license[] __attribute__((section("license"), used)) = "GPL";

