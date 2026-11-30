// Reference cross-check for mithridate-transparency, built on Go's golang.org/x/mod/sumdb/tlog and
// golang.org/x/mod/sumdb/note (the code behind the Go checksum database). Independent of the
// TypeScript implementation: different language, different author path, different crypto library.
//
//	go run . vectors            writes test vectors (roots, proofs, tiles, signed checkpoints) as JSON
//	go run . check < in.json    checks proofs and signed notes produced by the TypeScript side
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func leafData(i int) []byte { return []byte(fmt.Sprintf("mithridate-test-leaf-%d", i)) }

type store struct{ hashes []tlog.Hash }

func (s *store) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		out[i] = s.hashes[x]
	}
	return out, nil
}

func build(n int) *store {
	s := &store{}
	for i := 0; i < n; i++ {
		hs, err := tlog.StoredHashes(int64(i), leafData(i), s)
		must(err)
		s.hashes = append(s.hashes, hs...)
	}
	return s
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func b64(h tlog.Hash) string { return base64.StdEncoding.EncodeToString(h[:]) }
func b64s(p []tlog.Hash) []string {
	out := make([]string, len(p))
	for i, h := range p {
		out[i] = b64(h)
	}
	return out
}

type incl struct {
	Index int64    `json:"index"`
	Size  int64    `json:"size"`
	Proof []string `json:"proof"`
}
type cons struct {
	From  int64    `json:"from"`
	To    int64    `json:"to"`
	Proof []string `json:"proof"`
}
type tileVec struct {
	Path   string `json:"path"`
	Sha256 string `json:"sha256"`
	Data   string `json:"data,omitempty"`
}
type tileSet struct {
	Size  int64     `json:"size"`
	Tiles []tileVec `json:"tiles"`
}
type noteVec struct {
	Origin       string `json:"origin"`
	Size         int64  `json:"size"`
	Root         string `json:"root"`
	Text         string `json:"text"`
	Note         string `json:"note"`
	Vkey         string `json:"vkey"`
	SeedHex      string `json:"seedHex"`
	CosigVkey    string `json:"cosigVkey"`
	CosigSeedHex string `json:"cosigSeedHex"`
	CosigTime    int64  `json:"cosigTime"`
	CosigLine    string `json:"cosigLine"`
}

func seedBytes(tag byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = tag + byte(i)
	}
	return s
}

func vectors() {
	const maxN = 70000
	s := build(maxN)
	roots := map[string]string{}
	rootAt := func(n int64) tlog.Hash { h, err := tlog.TreeHash(n, s); must(err); return h }

	var sizes []int64
	for n := int64(1); n <= 70; n++ {
		sizes = append(sizes, n)
	}
	sizes = append(sizes, 100, 127, 128, 129, 255, 256, 257, 300, 511, 512, 513, 1000, 1023, 1024, 1025, 4097, 65535, 65536, 65537, 70000)
	for _, n := range sizes {
		roots[fmt.Sprint(n)] = b64(rootAt(n))
	}

	var inc []incl
	addInc := func(i, n int64) {
		p, err := tlog.ProveRecord(n, i, s)
		must(err)
		rh := tlog.RecordHash(leafData(int(i)))
		must(tlog.CheckRecord(p, n, rootAt(n), i, rh))
		inc = append(inc, incl{i, n, b64s(p)})
	}
	for n := int64(1); n <= 40; n++ {
		for i := int64(0); i < n; i++ {
			addInc(i, n)
		}
	}
	for _, n := range sizes[40:] {
		for _, i := range []int64{0, 1, n / 3, n / 2, n - 2, n - 1} {
			if i >= 0 && i < n {
				addInc(i, n)
			}
		}
	}

	var cs []cons
	addCons := func(m, n int64) {
		p, err := tlog.ProveTree(n, m, s)
		must(err)
		must(tlog.CheckTree(p, n, rootAt(n), m, rootAt(m)))
		cs = append(cs, cons{m, n, b64s(p)})
	}
	for n := int64(1); n <= 40; n++ {
		for m := int64(1); m <= n; m++ {
			addCons(m, n)
		}
	}
	big := []int64{100, 127, 128, 129, 255, 256, 257, 300, 513, 1000, 1024, 1025, 4097, 65536, 65537, 70000}
	for _, n := range big {
		for _, m := range []int64{1, 2, 3, 63, 64, 100, 128, 129, 255, 257, 1000, 1024, 4096, 65536} {
			if m <= n {
				addCons(m, n)
			}
		}
	}

	var tiles []tileSet
	for _, n := range []int64{1, 2, 255, 256, 257, 513, 70000} {
		ts := tileSet{Size: n}
		for _, t := range tlog.NewTiles(8, 0, n) {
			data, err := tlog.ReadTileData(t, s)
			must(err)
			// Go's path is tile/<H>/<L>/<N>; C2SP tlog-tiles omits the height (fixed at 8).
			path := strings.Replace(t.Path(), "tile/8/", "tile/", 1)
			sum := sha256.Sum256(data)
			v := tileVec{Path: path, Sha256: hex.EncodeToString(sum[:])}
			if n <= 513 {
				v.Data = base64.StdEncoding.EncodeToString(data)
			}
			ts.Tiles = append(ts.Tiles, v)
		}
		tiles = append(tiles, ts)
	}

	// Signed checkpoints: Ed25519 is deterministic, so the TypeScript side must reproduce these bytes.
	var notes []noteVec
	seed := seedBytes(1)
	cseed := seedBytes(100)
	skey, vkey, err := note.GenerateKey(bytes.NewReader(seed), "mithridate.example/log")
	must(err)
	signer, err := note.NewSigner(skey)
	must(err)
	cpub := ed25519.NewKeyFromSeed(cseed).Public().(ed25519.PublicKey)
	const cname = "mithridate.example/witness-1"
	const ctime = 1_700_000_000
	for _, n := range []int64{1, 2, 7, 64, 100, 1000} {
		origin := "mithridate.example/log"
		root := rootAt(n)
		text := fmt.Sprintf("%s\n%d\n%s\n", origin, n, b64(root))
		out, err := note.Sign(&note.Note{Text: text}, signer)
		must(err)
		// tlog-cosignature (type 0x04): sign "cosignature/v1\ntime T\n" || text.
		msg := fmt.Sprintf("cosignature/v1\ntime %d\n%s", ctime, text)
		sig := ed25519.Sign(ed25519.NewKeyFromSeed(cseed), []byte(msg))
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], ctime)
		kh := sha256.Sum256(append(append([]byte(cname+"\n"), 0x04), cpub...))
		line := "— " + cname + " " + base64.StdEncoding.EncodeToString(append(append(kh[:4:4], ts[:]...), sig...)) + "\n"
		cvkey := fmt.Sprintf("%s+%s+%s", cname, hex.EncodeToString(kh[:4]), base64.StdEncoding.EncodeToString(append([]byte{0x04}, cpub...)))
		notes = append(notes, noteVec{origin, n, b64(root), text, string(out), vkey, hex.EncodeToString(seed), cvkey, hex.EncodeToString(cseed), ctime, line})
	}
	// The same bytes through Go's own FormatTree (origin "go.sum database tree").
	goTree := string(tlog.FormatTree(tlog.Tree{N: 1000, Hash: rootAt(1000)}))

	out := map[string]any{
		"generator": "golang.org/x/mod v0.43.0 sumdb/tlog + sumdb/note",
		"leaf":      "mithridate-test-leaf-<i>",
		"roots":     roots, "inclusion": inc, "consistency": cs, "tiles": tiles, "notes": notes,
		"goFormatTree1000": goTree,
	}
	enc := json.NewEncoder(os.Stdout)
	must(enc.Encode(out))
}

type checkIn struct {
	Records []struct {
		Size     int64    `json:"size"`
		Index    int64    `json:"index"`
		LeafHash string   `json:"leafHash"`
		Root     string   `json:"root"`
		Proof    []string `json:"proof"`
	} `json:"records"`
	Trees []struct {
		From     int64    `json:"from"`
		To       int64    `json:"to"`
		FromRoot string   `json:"fromRoot"`
		ToRoot   string   `json:"toRoot"`
		Proof    []string `json:"proof"`
	} `json:"trees"`
	Notes []struct {
		Vkey string `json:"vkey"`
		Note string `json:"note"`
	} `json:"notes"`
	Cosigs []struct {
		Text   string `json:"text"`
		Line   string `json:"line"`
		PubHex string `json:"pubHex"`
		Name   string `json:"name"`
	} `json:"cosigs"`
}

func parseHashes(in []string) []tlog.Hash {
	out := make([]tlog.Hash, len(in))
	for i, s := range in {
		h, err := tlog.ParseHash(s)
		must(err)
		out[i] = h
	}
	return out
}

func check() {
	var in checkIn
	must(json.NewDecoder(os.Stdin).Decode(&in))
	bad := 0
	for i, r := range in.Records {
		lh, err1 := tlog.ParseHash(r.LeafHash)
		root, err2 := tlog.ParseHash(r.Root)
		must(err1)
		must(err2)
		if err := tlog.CheckRecord(parseHashes(r.Proof), r.Size, root, r.Index, lh); err != nil {
			fmt.Printf("FAIL record %d (index %d size %d): %v\n", i, r.Index, r.Size, err)
			bad++
		}
	}
	for i, t := range in.Trees {
		fr, err1 := tlog.ParseHash(t.FromRoot)
		tr, err2 := tlog.ParseHash(t.ToRoot)
		must(err1)
		must(err2)
		if err := tlog.CheckTree(parseHashes(t.Proof), t.To, tr, t.From, fr); err != nil {
			fmt.Printf("FAIL tree %d (%d->%d): %v\n", i, t.From, t.To, err)
			bad++
		}
	}
	for i, n := range in.Notes {
		v, err := note.NewVerifier(n.Vkey)
		must(err)
		opened, err := note.Open([]byte(n.Note), note.VerifierList(v))
		if err != nil || len(opened.Sigs) != 1 {
			// Extra cosignature lines (type 0x04) are unknown to Go's note package; Open reports them as unverified.
			if err != nil {
				fmt.Printf("FAIL note %d: %v\n", i, err)
				bad++
			}
		}
	}
	for i, c := range in.Cosigs {
		// Independent check of tlog-cosignature/v1 with the Go standard library only.
		pub, err := hex.DecodeString(c.PubHex)
		must(err)
		rest := strings.TrimPrefix(c.Line, "— "+c.Name+" ")
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
		must(err)
		kh := sha256.Sum256(append(append([]byte(c.Name+"\n"), 0x04), pub...))
		ts := binary.BigEndian.Uint64(raw[4:12])
		msg := fmt.Sprintf("cosignature/v1\ntime %d\n%s", ts, c.Text)
		if !bytes.Equal(raw[:4], kh[:4]) || len(raw) != 4+8+64 || !ed25519.Verify(pub, []byte(msg), raw[12:]) {
			fmt.Printf("FAIL cosignature %d\n", i)
			bad++
		}
	}
	fmt.Printf("checked records=%d trees=%d notes=%d cosigs=%d failures=%d\n", len(in.Records), len(in.Trees), len(in.Notes), len(in.Cosigs), bad)
	if bad > 0 {
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: vectors | check")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "vectors":
		vectors()
	case "check":
		check()
	default:
		os.Exit(2)
	}
}
