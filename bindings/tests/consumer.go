// Linux integration example. Build malt-host in release mode before running.
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../include
#cgo LDFLAGS: -L${SRCDIR}/../../target/release -Wl,-rpath,${SRCDIR}/../../target/release -lmalt_host
#include <malt.h>
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"unsafe"
)

func call(ctx *C.MaltContext, op C.uint32_t, args ...[]byte) ([]byte, error) {
	for _, arg := range args {
		if uint64(len(arg)) > math.MaxUint32 {
			return nil, fmt.Errorf("argument too large")
		}
	}
	for i, arg := range args {
		dst := C.malt_input(ctx, C.uint32_t(i), C.uint32_t(len(arg)))
		if dst == nil {
			return nil, fmt.Errorf("input rejected")
		}
		copy(unsafe.Slice((*byte)(unsafe.Pointer(dst)), len(arg)), arg)
	}
	status := C.malt_call(ctx, op)
	size := uint64(C.malt_size(ctx))
	if size > math.MaxInt {
		return nil, fmt.Errorf("output too large")
	}
	out := bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(C.malt_output(ctx))), int(size)))
	if status != 0 {
		return nil, fmt.Errorf("operation %d failed: %s", op, out)
	}
	return out, nil
}

func main() {
	if C.malt_abi() != 1 {
		panic("unexpected ABI")
	}
	writer, verifier := C.malt_new(), C.malt_new()
	defer C.malt_free(writer)
	defer C.malt_free(verifier)
	for _, profile := range []int{1, 2} {
		state := []byte(fmt.Sprintf(`{"descriptor":{"layout":1,"derivation_profile":2,"vc_profile":%d},"entries":[{"label":"eA==","target":{"/":"bafkqaaa"}}]}`, profile))
		raw, err := call(writer, C.MALT_CREATE, state)
		if err != nil {
			panic(err)
		}
		var local struct{ Handle, Root string }
		if err = json.Unmarshal(raw, &local); err != nil {
			panic(err)
		}
		// Select the Root locally before passing the proof to a separate verifier.
		request := []byte(fmt.Sprintf(`{"profile":"malt.authentication/5","operation":"binding","root":%q,"steps":[],"label":"eA=="}`, local.Root))
		proof, err := call(writer, C.MALT_PROVE, []byte(local.Handle), request)
		if err != nil {
			panic(err)
		}
		if _, err = call(verifier, C.MALT_VERIFY_PROOF, request, proof); err != nil {
			panic(err)
		}
		proof[len(proof)-1] ^= 1
		if _, err = call(verifier, C.MALT_VERIFY_PROOF, request, proof); err == nil {
			panic("changed evidence accepted")
		}
		fmt.Println("Go caller verified compact evidence for profile", profile)
	}
}
