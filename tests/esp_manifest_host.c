/* SPDX-License-Identifier: MIT */
/*
 * Host ASan/UBSan check of esp_manifest_parse() (src/sptm_virt_esp_plan.c):
 * exact-sized manifest buffers without a trailing NUL or newline (as rust_load_image()
 * returns), u64 overflow in esp_num(), and trailing tokens on 8-token lines.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sptm_virt_esp_plan.h"

#define SHA0 "0000000000000000000000000000000000000000000000000000000000000000"

#define BASE_HEAD                                                                                  \
    "aura-macos-esp 2\n"                                                                           \
    "build 26A428\n"                                                                               \
    "file sptm sptm.bin 0x4000 " SHA0 "\n"                                                         \
    "file txm txm.bin 0x4000 " SHA0 "\n"                                                           \
    "file tc trustcache.bin 0x4000 " SHA0 "\n"                                                     \
    "file xnu kernelcache 0x4000 " SHA0 "\n"                                                       \
    "image sptm 0xfffffff000000000 0xfffffff000004000 0xfffffff000000000\n"                        \
    "seg sptm __TEXT 0xfffffff000000000 0x4000 0x0 0x4000\n"                                       \
    "image txm 0xfffffff000000000 0xfffffff000004000 0xfffffff000000000\n"                         \
    "seg txm __TEXT 0xfffffff000000000 0x4000 0x0 0x4000\n"                                        \
    "image xnu 0xfffffff007004000 0xfffffff007008000 0xfffffff007004000\n"                         \
    "seg xnu __TEXT 0xfffffff007004000 0x4000 0x0 0x4000\n"

static int parse_exact(const char *src, u64 len, struct esp_manifest *m, char *err, u64 errlen)
{
    /* Allocate exact length without a trailing NUL so ASan catches any OOB write at text[len]. */
    char *buf = len ? malloc(len) : NULL;
    assert(!len || buf);
    if (len)
        memcpy(buf, src, len);
    int rc = esp_manifest_parse(m, buf, len, err, errlen);
    free(buf);
    return rc;
}

static void expect_ok(const char *src, struct esp_manifest *m)
{
    char err[256] = {0};
    int rc = parse_exact(src, strlen(src), m, err, sizeof(err));
    if (rc != 0) {
        fprintf(stderr, "expected ok, got err=\"%s\"\n", err);
        assert(0);
    }
}

static void expect_err(const char *src, const char *needle)
{
    struct esp_manifest m;
    char err[256] = {0};
    int rc = parse_exact(src, strlen(src), &m, err, sizeof(err));
    if (rc != -1 || !strstr(err, needle)) {
        fprintf(stderr, "expected err containing \"%s\", got rc=%d err=\"%s\"\n", needle, rc, err);
        assert(0);
    }
}

int main(void)
{
    struct esp_manifest m;

    /* Normal newline-terminated manifest. */
    expect_ok(BASE_HEAD "end\n", &m);
    assert(!strcmp(m.build, "26A428"));

    /* Final 'end' line without trailing newline (exact-sized heap buffer). */
    expect_ok(BASE_HEAD "end", &m);
    expect_ok(BASE_HEAD "  end  ", &m);

    /* Unterminated non-end final lines must fail cleanly without writing text[len]. */
    expect_err("aura-macos-esp 2", "manifest:");
    expect_err("not-a-manifest", "not an aura-macos-esp 2 manifest");
    expect_err(BASE_HEAD "bootargs debug=0x8", "no end line");
    expect_err(BASE_HEAD "end extra", "no end line");
    expect_err(BASE_HEAD "# trailing comment", "no end line");
    expect_err("", "no end line");

    /* Embedded NUL on an unterminated final line. */
    {
        static const char nul_end[] = BASE_HEAD "end\0trailing";
        char err[256] = {0};
        assert(parse_exact(nul_end, sizeof(nul_end) - 1, &m, err, sizeof(err)) == 0);
    }

    /* u64 boundary and overflow checks in esp_num(). */
    expect_ok(BASE_HEAD "trace 0xffffffffffffffff\nend\n", &m);
    assert(m.trace == UINT64_MAX);
    expect_ok(BASE_HEAD "trace 18446744073709551615\nend\n", &m);
    assert(m.trace == UINT64_MAX);
    expect_err(BASE_HEAD "trace 0x10000000000000000\nend\n", "bad trace line");
    expect_err(BASE_HEAD "trace 18446744073709551616\nend\n", "bad trace line");

    /* 8-token gzip file line: trailing spaces are tolerated, a 9th token is rejected. */
    expect_ok(BASE_HEAD "file xnu kernelcache 0x4000 " SHA0 " gzip 0x2000 " SHA0 "   \nend\n", &m);
    assert(m.file[ESP_XNU].gzip && m.file[ESP_XNU].raw_size == 0x2000);
    expect_err(BASE_HEAD "file xnu kernelcache 0x4000 " SHA0 " gzip 0x2000 " SHA0 " extra\nend\n",
               "too many tokens");

    /* bootargs may still carry more than 8 space-separated words. */
    expect_ok(BASE_HEAD "bootargs a b c d e f g h i j k\nend\n", &m);
    assert(!strcmp(m.bootargs, "a b c d e f g h i j k"));

    /* errlen == 0 must not write out of bounds when formatting an error. */
    assert(parse_exact("bad", 3, &m, NULL, 0) == -1);

    printf("esp_manifest_host: ok\n");
    return 0;
}
