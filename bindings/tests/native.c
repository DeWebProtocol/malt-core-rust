#include "malt.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>

static void put(MaltContext *ctx, uint32_t slot, const char *s) {
    size_t n = strlen(s);
    uint8_t *dst = malt_input(ctx, slot, (uint32_t)n);
    assert(dst);
    memcpy(dst, s, n);
}

int main(void) {
    assert(malt_abi() == 1);
    MaltContext *ctx = malt_new(), *other = malt_new();
    assert(ctx && other);
    assert(malt_call(NULL, MALT_CLEAR) == -1);
    assert(!malt_input(ctx, 0, UINT32_MAX));
    assert(!malt_input(ctx, 2, 0));
    put(ctx, 0, "{\"descriptor\":{\"layout\":1,\"derivation_profile\":2,\"vc_profile\":2},\"entries\":[]}");
    assert(!malt_call(ctx, MALT_CREATE));
    assert(malt_size(ctx) > 20 && !memcmp(malt_output(ctx), "{\"handle\":\"1\",", sizeof("{\"handle\":\"1\",") - 1));
    put(other, 0, "1");
    assert(malt_call(other, MALT_EXPORT) == 1);
    put(ctx, 0, "1");
    assert(!malt_call(ctx, MALT_EXPORT));
    assert(malt_size(ctx) > 256);
    assert(!malt_call(ctx, MALT_CLEAR) && !malt_size(ctx));
    put(ctx, 0, "1");
    assert(malt_call(ctx, MALT_EXPORT) == 1);
    malt_free(ctx);
    malt_free(other);
    puts("Native ABI passed");
}
