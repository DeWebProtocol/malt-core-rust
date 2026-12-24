#ifndef MALT_H
#define MALT_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct MaltContext MaltContext;
enum MaltOperation {
    MALT_PREPARE = 1,      /* state -> candidate */
    MALT_UPDATE = 2,       /* candidate, state -> candidate */
    MALT_CREATE = 3,       /* state -> handle JSON */
    MALT_IMPORT = 4,       /* candidate -> handle JSON */
    MALT_APPLY = 5,        /* handle, delta -> handle JSON */
    MALT_EXPORT = 6,       /* handle -> candidate */
    MALT_DISCARD = 7,      /* handle */
    MALT_CLEAR = 8,        /* no arguments */
    MALT_BATCH = 9,        /* batch -> digest text */
    MALT_RECEIPT = 10,     /* batch, receipt -> root text */
    MALT_VERIFY = 11,      /* verification JSON -> verdict JSON (check valid!) */
    MALT_DERIVE = 12,      /* one binary profile byte, label bytes -> coordinate JSON */
    MALT_QUERY = 13,       /* handle, request -> response JSON */
    MALT_PROVE = 14,       /* handle, request -> ProofList bytes */
    MALT_VERIFY_PROOF = 15, /* caller-selected request, ProofList -> zero status if valid */
    /* WASM with wasm-kzg-precompute only. See bindings/README.md. */
    MALT_KZG_TABLE_INFO = 16, /* no arguments -> descriptor JSON */
    MALT_KZG_TABLE_INSTALL = 17 /* exact table bytes -> zero status when installed */
};

uint32_t malt_abi(void); /* must equal 1 */
MaltContext *malt_new(void);
#ifdef __wasm__
/* Requires wasm-kzg-precompute. Rejects non-KZG writer states. */
MaltContext *malt_new_kzg(void);
/* IPA only. 0 = Direct, 1 = Compact, 2 = Fast. Other values return NULL. */
MaltContext *malt_new_ipa(uint32_t profile);
#endif
/* Use one live context per session, serially. Handles are decimal UTF-8
 * without a terminator and belong only to their originating context.
 * Fill each slot (0, then 1 if needed) once with exactly len bytes.
 * A NULL result cancels pending inputs. Do not call with partial inputs.
 * In wasm32, reacquire memory.buffer after each allocation or call. */
uint8_t *malt_input(MaltContext *, uint32_t slot, uint32_t len);
/* Consumes inputs. 0 = operation completed, 1 = error text, -1 = NULL context. */
int32_t malt_call(MaltContext *, uint32_t operation);
/* Copy malt_size bytes before the next input, call or free. No terminator.
 * All buffers are owned by the context. Never free them separately. */
const uint8_t *malt_output(const MaltContext *);
uint32_t malt_size(const MaltContext *);
void malt_free(MaltContext *);
#ifdef __cplusplus
}
#endif
#endif
