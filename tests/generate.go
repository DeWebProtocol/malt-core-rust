// Run with GOWORK=off from the pinned Go Core checkout.
package main

import (
	"context"
	"encoding/json"
	"github.com/dewebprotocol/malt-core/auth/arcset/materializer/memory"
	"github.com/dewebprotocol/malt-core/auth/commitment"
	"github.com/dewebprotocol/malt-core/auth/commitment/ipa"
	"github.com/dewebprotocol/malt-core/auth/commitment/kzg"
	"github.com/dewebprotocol/malt-core/auth/coordinate"
	"github.com/dewebprotocol/malt-core/auth/tree"
	"github.com/dewebprotocol/malt-core/engine"
	"github.com/dewebprotocol/malt-core/maltcid"
	"github.com/dewebprotocol/malt-core/protocol"
	"github.com/dewebprotocol/malt-core/sdk/authentication"
	cid "github.com/ipfs/go-cid"
	"os"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func main() {
	var out []any
	for _, p := range []maltcid.ProfileID{1, 2} {
		var scheme interface {
			commitment.Backend
			engine.Profile
		}
		if p == 1 {
			scheme = must(kzg.NewScheme())
		} else {
			scheme = must(ipa.NewCommitterScheme(ipa.ProfileDirect))
		}
		r := engine.NewRegistry()
		if err := r.Register(scheme); err != nil {
			panic(err)
		}
		e := engine.New(r)
		cells := []commitment.Cell{[]byte("abc"), nil, []byte("xyz")}
		root := must(scheme.Commit(cells))
		_, proof, err := scheme.BatchProve(root, cells, []uint64{2, 1, 0, 2})
		if err != nil {
			panic(err)
		}
		state := engine.State{Descriptor: maltcid.RootDescriptor{Layout: 1, DerivationProfile: 2, Profile: p}, Entries: []engine.Entry{{Label: []byte("abc"), Target: cid.MustParse("bafkqaaa")}}}
		w := must(authentication.BuildWriter(context.Background(), e, state))
		b := protocol.AuthenticationBatch{Profile: protocol.AuthenticationBatchProfile, TransactionID: "test-1", Base: w.Root().String(), Root: w.Root().String(), Candidates: []protocol.AuthenticationCandidate{w.Candidate()}}
		nodes := memory.NewNodes()
		list := engine.State{Descriptor: maltcid.RootDescriptor{Layout: 2, DerivationProfile: 1, Profile: p}}
		for _, i := range []uint64{0, 2, 2 * uint64(scheme.MaxValues())} {
			list.Entries = append(list.Entries, engine.Entry{Label: coordinate.EncodeIndex(i), Target: cid.MustParse("bafkqaaa")})
		}
		lr := must(e.Build(context.Background(), list, nodes))
		start, end := uint64(1), uint64(4)
		q := protocol.AuthenticationRequest{Profile: protocol.AuthenticationPathProfile, Root: lr.String(), Operation: "range", Start: &start, End: &end}
		var hybrid [][]byte
		for _, policy := range []tree.RangePolicy{{}, {CanCommit: true, MaxExtraPositions: 10000, CommitAt: 1}, {CanCommit: true, MaxExtraPositions: 10000, WholeList: true}, {ReusePage: true}} {
			hybrid = append(hybrid, must(protocol.ProveHybridRange(context.Background(), e, q, nodes, policy)))
		}
		digest := must(b.Digest())
		// A receipt can bind a structurally valid batch even when its materialization is stale.
		b.Candidates[0].State.Entries[0].Target = lr
		out = append(out, map[string]any{"hybrid": hybrid, "root": must(root.CommitmentBytes(p)), "proof": proof, "batch_digest": digest, "stale_digest": must(b.Digest()), "stale_target": lr.String()})
	}
	var corpus struct {
		Vectors []struct {
			Valid        bool
			Verification protocol.AuthenticationVerification
		}
	}
	if err := json.Unmarshal(must(os.ReadFile("conformance/authentication-v1.json")), &corpus); err != nil {
		panic(err)
	}
	wires := [][]byte{}
	for _, v := range corpus.Vectors {
		if v.Valid {
			wires = append(wires, must(protocol.EncodeProofList(v.Verification.Request, v.Verification.Result)))
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"batches": out, "prooflists": wires}); err != nil {
		panic(err)
	}
}
