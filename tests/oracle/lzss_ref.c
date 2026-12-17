/* Independent software reference model, NOT a hardware oracle.
 * Ring: 4096 zero bytes, initial cursor 0xfee. Flags: LSB first; 1=literal,
 * 0=(12-bit ring index, length nibble+3). Copy read/write is sequential.
 * A caller-specified output bound stops decoding without guessing padding.
 * A final match may be clipped; this is reported, not evidence of validity.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct yi_lzss_stats {
    size_t consumed, produced, literals, references, clipped_final_token;
};

/* Returns 0 on reaching the output bound, 1 on truncated compressed input.
 * Buffers must be distinct; dst has capacity expected_len. Trailing source
 * bytes are intentionally unexamined after the requested length is reached.
 */
int yi_lzss_decode(const uint8_t *src, size_t src_len, uint8_t *dst,
                   size_t expected_len, struct yi_lzss_stats *stats) {
    uint8_t ring[4096] = {0};
    size_t cursor = 0xfee;
    struct yi_lzss_stats s = {0, 0, 0, 0, 0};
    while (s.produced < expected_len) {
        unsigned int flags;
        if (s.consumed == src_len) goto truncated;
        flags = src[s.consumed++];
        for (unsigned int bit = 0; bit < 8 && s.produced < expected_len; ++bit) {
            if ((flags >> bit) & 1u) {
                uint8_t value;
                if (s.consumed == src_len) goto truncated;
                value = src[s.consumed++];
                dst[s.produced++] = value;
                ring[cursor] = value;
                cursor = (cursor + 1) & 4095;
                ++s.literals;
            } else {
                unsigned int index, length;
                if (src_len - s.consumed < 2) goto truncated;
                index = src[s.consumed] | ((src[s.consumed + 1] & 0xf0u) << 4);
                length = (src[s.consumed + 1] & 0x0fu) + 3;
                s.consumed += 2;
                ++s.references;
                if (length > expected_len - s.produced)
                    s.clipped_final_token = length - (expected_len - s.produced);
                for (unsigned int j = 0; j < length && s.produced < expected_len; ++j) {
                    uint8_t value = ring[(index + j) & 4095];
                    dst[s.produced++] = value;
                    ring[cursor] = value;
                    cursor = (cursor + 1) & 4095;
                }
            }
        }
    }
    *stats = s;
    return 0;
truncated:
    *stats = s;
    return 1;
}

#ifndef YI_LZSS_NO_MAIN
static int read_all(const char *name, uint8_t **data, size_t *length) {
    FILE *f = fopen(name, "rb");
    long end;
    if (!f) return 1;
    if (fseek(f, 0, SEEK_END) || (end = ftell(f)) < 0 || fseek(f, 0, SEEK_SET)) {
        fclose(f); return 1;
    }
    *length = (size_t)end;
    *data = malloc(*length ? *length : 1);
    if (!*data) { fclose(f); return 1; }
    if (fread(*data, 1, *length, f) != *length) {
        free(*data); fclose(f); return 1;
    }
    return fclose(f) != 0;
}

int main(int argc, char **argv) {
    uint8_t *src = NULL, *dst;
    size_t src_len;
    unsigned long long requested;
    char *end;
    struct yi_lzss_stats stats;
    FILE *out;
    int result;
    if (argc != 4) {
        fprintf(stderr, "usage: lzss_ref INPUT OUTPUT EXPECTED_LENGTH_DECIMAL\n");
        return 2;
    }
    errno = 0;
    requested = strtoull(argv[3], &end, 10);
    if (errno || *end || !*argv[3] || argv[3][0] == '-' || requested > SIZE_MAX) {
        fprintf(stderr, "invalid expected length\n"); return 2;
    }
    if (read_all(argv[1], &src, &src_len)) {
        fprintf(stderr, "cannot read input\n"); return 4;
    }
    dst = malloc(requested ? (size_t)requested : 1);
    if (!dst) { free(src); fprintf(stderr, "allocation failed\n"); return 4; }
    result = yi_lzss_decode(src, src_len, dst, (size_t)requested, &stats);
    printf("{\"status\":\"%s\",\"consumed\":%zu,\"produced\":%zu,"
           "\"literals\":%zu,\"references\":%zu,\"clipped_final_token\":%zu}\n",
           result ? "truncated_input" : "output_bound_reached", stats.consumed,
           stats.produced, stats.literals, stats.references, stats.clipped_final_token);
    if (result) { free(src); free(dst); return 3; }
    out = fopen(argv[2], "wb");
    if (!out) { free(src); free(dst); fprintf(stderr, "cannot open output\n"); return 4; }
    result = fwrite(dst, 1, (size_t)requested, out) != (size_t)requested;
    if (fclose(out)) result = 1;
    free(src); free(dst);
    return result ? 4 : 0;
}
#endif
