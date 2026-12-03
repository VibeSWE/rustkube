package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
)

// Hand-assembled protobuf inputs exercising decode paths Go's own encoder never emits:
// nanos in Timestamps, unknown fields of every wire type (incl. groups), out-of-order and
// repeated singular fields (merge), packed repeated scalars, partial map entries.
// The expected outputs are still whatever upstream decodes them to.

func pbVarint(v uint64) []byte { return binary.AppendUvarint(nil, v) }

func pbKey(field, wt int) []byte { return pbVarint(uint64(field<<3 | wt)) }

func pbV(field int, v uint64) []byte { return append(pbKey(field, 0), pbVarint(v)...) }

func pbB(field int, b []byte) []byte {
	out := append(pbKey(field, 2), pbVarint(uint64(len(b)))...)
	return append(out, b...)
}

func pbS(field int, s string) []byte { return pbB(field, []byte(s)) }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func envelope(kind string, raw []byte) []byte {
	unk := cat(pbB(1, cat(pbS(1, "v1"), pbS(2, kind))), pbB(2, raw), pbS(3, ""), pbS(4, ""))
	return append([]byte("k8s\x00"), unk...)
}

func genCrafted(dir string) error {
	ts := func(secs int64, nanos int32) []byte { return cat(pbV(1, uint64(secs)), pbV(2, uint64(int64(nanos)))) }
	fixed64 := append(pbKey(101, 1), 1, 2, 3, 4, 5, 6, 7, 8)
	fixed32 := append(pbKey(102, 5), 1, 2, 3, 4)
	group := cat(pbKey(103, 3), pbV(1, 9), pbKey(2, 3), pbS(1, "nested"), pbKey(2, 4), pbKey(103, 4))
	meta1 := cat(
		pbV(7, 42),              // generation before name (out of order)
		pbS(1, "crafted"),       // name
		pbV(99, 7),              // unknown varint
		pbS(100, "zzz"),         // unknown bytes
		fixed64, fixed32, group, // unknown fixed64 / fixed32 / group
		pbB(8, ts(1_700_000_000, 123_456_789)),   // creationTimestamp with nanos
		pbB(9, ts(-62_135_596_800, 5)),           // deletionTimestamp: zero instant + 5ns (not IsZero)
		pbB(11, pbS(1, "key-only")),              // labels entry without value
		pbB(11, pbS(2, "value-only")),            // labels entry without key
		pbB(11, cat(pbS(2, "v"), pbS(1, "rev"))), // value before key
		pbS(1, "crafted-renamed"),                // singular field repeated: last wins
	)
	meta2 := cat(pbS(3, "ns"), pbB(11, cat(pbS(1, "b"), pbS(2, "2"))))          // second metadata occurrence merges
	psc := cat(pbB(4, cat(pbVarint(1), pbVarint(2), pbVarint(300))), pbV(4, 5)) // packed + unpacked supplementalGroups
	spec := cat(
		pbB(2, cat(pbS(1, "a"), pbS(2, "img-a"))),
		pbB(14, psc),
		pbB(2, cat(pbS(1, "b"))),
		pbB(32, pbS(1, "cpu")), // overhead entry without value -> zero Quantity
	)
	pod := cat(pbB(1, meta1), pbB(2, spec), pbB(1, meta2), pbB(3, nil))
	if err := os.WriteFile(filepath.Join(dir, "crafted-decode-leniency.in.pb"), envelope("Pod", pod), 0o644); err != nil {
		return err
	}
	// Envelope with an empty raw body and extra Unknown fields.
	if err := os.WriteFile(filepath.Join(dir, "crafted-empty-body.in.pb"), envelope("Pod", []byte{}), 0o644); err != nil {
		return err
	}
	// A 10-byte varint whose last byte is > 1 (metadata.generation): the generated
	// unmarshalers only reject an 11th byte, and drop the bits beyond 64.
	overflow := append(pbKey(7, 0), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02)
	if err := os.WriteFile(filepath.Join(dir, "crafted-varint-overflow.in.pb"),
		envelope("Pod", pbB(1, cat(pbS(1, "varint"), overflow))), 0o644); err != nil {
		return err
	}
	// Quantity messages as gogo sees them: an empty message (zero), non-canonical strings
	// (re-canonicalised on encode), a repeated string field (last wins), an unknown field,
	// and an empty sizeLimit message on a *Quantity.
	qty := func(name string, msg []byte) []byte { return pbB(32, cat(pbS(1, name), pbB(2, msg))) }
	quantities := cat(
		pbB(2, cat(pbS(1, "c"), pbS(2, "img"))), // containers[0]
		qty("empty", nil),
		qty("half", pbS(1, "0.5")),
		qty("milli", pbS(1, "1000m")),
		qty("bin", pbS(1, "1.5Gi")),
		qty("plus", pbS(1, "+1")),
		qty("lead", pbS(1, "010")),
		qty("big", pbS(1, "1e400")),
		qty("tiny", pbS(1, "0.1n")),
		qty("twice", cat(pbS(1, "1"), pbS(1, "2Ki"))),
		qty("unknown", cat(pbV(9, 1), pbS(1, "3k"))),
		pbB(1, cat(pbS(1, "v"), pbB(2, pbB(2, pbB(2, nil))))), // volumes[0].volumeSource.emptyDir{sizeLimit: {}}
	)
	return os.WriteFile(filepath.Join(dir, "crafted-quantities.in.pb"),
		envelope("Pod", cat(pbB(1, pbS(1, "quantities")), pbB(2, quantities))), 0o644)
}
