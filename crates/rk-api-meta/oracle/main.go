// Command oracle emits the rk-api-meta well-known differential golden file
// from the real k8s.io/apimachinery v0.38.0 codecs.
//
//	go run . > ../testdata/wellknown-v0.38.0.tsv
//
// The corpus is generated from a fixed seed, so the output is byte-for-byte
// deterministic; `tests/go_differential.rs` replays every line against the
// Rust codecs. Each line is `kind<TAB>input...<TAB>output...` where a field
// is a decimal integer, `x<hex>` (bytes), `!` (upstream error) or `-` (n/a).
//
// JSON inputs are single JSON values without surrounding whitespace, decoded
// exactly like the apiserver does (sigs.k8s.io/json
// UnmarshalCaseSensitivePreserveInts into a struct field) and re-encoded with
// encoding/json.Marshal. Inputs that are not valid JSON are emitted with a
// bare `!`: the Rust side asserts its own validator rejects them too.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"time"

	inf "gopkg.in/inf.v0"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	cbor "k8s.io/apimachinery/pkg/runtime/serializer/cbor/direct"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation/field"
	kjson "sigs.k8s.io/json"
)

var (
	out = bufio.NewWriterSize(os.Stdout, 1<<20)
	rng = rand.New(rand.NewPCG(0x5eed_0037_0003, 0x726b_6170_696d))
)

func main() {
	defer out.Flush()
	genQuantity()
	genTime()
	genMicroTime()
	genDuration()
	genIntOrString()
	genAny()
	genRaw()
	genRegressions()
}

// ---- output helpers ---------------------------------------------------------

func x(b []byte) string { return "x" + hex.EncodeToString(b) }

func line(fields ...string) {
	out.WriteString(strings.Join(fields, "\t"))
	out.WriteByte('\n')
}

func d[T ~int | ~int32 | ~int64](v T) string { return strconv.FormatInt(int64(v), 10) }

// decode runs the apiserver JSON decode path on `{"v":raw}` into a struct
// with one non-pointer field of type T (so a `null` reaches UnmarshalJSON,
// exactly as for e.g. `Timeout metav1.Duration`); it reports false (and
// decodes nothing) when raw is not a single valid JSON value.
func decode[T any](raw []byte, v *T) (ok bool, err error) {
	if !json.Valid(raw) {
		return false, nil
	}
	var w struct {
		V T `json:"v"`
	}
	doc := append(append([]byte(`{"v":`), raw...), '}')
	err = kjson.UnmarshalCaseSensitivePreserveInts(doc, &w)
	*v = w.V
	return true, err
}

// encode is json.Marshal of a struct field holding v, unwrapped.
func encode[T any](v T) ([]byte, error) {
	b, err := json.Marshal(struct {
		V T `json:"v"`
	}{v})
	if err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(bytes.TrimPrefix(b, []byte(`{"v":`)), []byte("}")), nil
}

func encOr[T any](v T) string {
	b, err := encode(v)
	if err != nil {
		return "!"
	}
	return x(b)
}

type marshaler interface{ Marshal() ([]byte, error) }

func pbOr(m marshaler) string {
	b, err := m.Marshal()
	if err != nil {
		return "!"
	}
	return x(b)
}

func jsonStr(s string) []byte {
	b, _ := json.Marshal(s)
	return b
}

// ---- protobuf crafting --------------------------------------------------------

func pbVarint(v uint64) []byte { return appendVarint(nil, v) }

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func pbKey(field, wt int) []byte     { return pbVarint(uint64(field<<3 | wt)) }
func pbV(field int, v uint64) []byte { return append(pbKey(field, 0), pbVarint(v)...) }
func pbB(field int, b []byte) []byte {
	return append(append(pbKey(field, 2), pbVarint(uint64(len(b)))...), b...)
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// noise returns an unknown field or a malformed tail.
func noise() []byte {
	switch rng.IntN(10) {
	case 0:
		return pbV(7, rng.Uint64())
	case 1:
		return pbB(9, []byte("junk"))
	case 2:
		return append(pbKey(5, 5), 1, 2, 3, 4)
	case 3:
		return append(pbKey(6, 1), 1, 2, 3, 4, 5, 6, 7, 8)
	case 4:
		return cat(pbKey(11, 3), pbV(1, 5), pbKey(11, 4))
	case 5:
		return []byte{0x80} // truncated varint key
	case 6:
		return pbKey(12, 4) // stray end-group
	case 7:
		return []byte{0x00} // field 0
	case 8:
		return append(pbKey(3, 2), 0x05, 'a') // truncated bytes
	default:
		return randBytes(rng.IntN(6))
	}
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.IntN(256))
	}
	return b
}

func pick[T any](xs []T) T { return xs[rng.IntN(len(xs))] }

// mutate applies one random edit to s.
func mutate(s string, alphabet string) string {
	b := []byte(s)
	switch rng.IntN(6) {
	case 0:
		if len(b) > 0 {
			i := rng.IntN(len(b))
			b = append(b[:i], b[i+1:]...)
		}
	case 1:
		i := rng.IntN(len(b) + 1)
		c := alphabet[rng.IntN(len(alphabet))]
		b = append(b[:i], append([]byte{c}, b[i:]...)...)
	case 2:
		if len(b) > 0 {
			b[rng.IntN(len(b))] = alphabet[rng.IntN(len(alphabet))]
		}
	case 3:
		if len(b) > 0 {
			b = b[:rng.IntN(len(b))]
		}
	case 4:
		b = append(b, b...)
	default:
		if len(b) > 0 {
			b[rng.IntN(len(b))] = byte(rng.IntN(256))
		}
	}
	return string(b)
}

func digits(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteByte(byte('0' + rng.IntN(10)))
	}
	return sb.String()
}

// ---- resource.Quantity ----------------------------------------------------------

var qtyFixed = []string{
	"0", "-0", "+0", "00", "0.0", "0m", "0Ki", "0e3", "1", "-1", "+1", "1.", ".1", "-.1", "1.0", "1.50",
	"100m", "1000m", "1500m", "0.5", "0.001", "0.0001", "1n", "1u", "1m", "1k", "1M", "1G", "1T", "1P", "1E",
	"1Ki", "1Mi", "1Gi", "1Ti", "1Pi", "1Ei", "1024", "1024Ki", "1023Ki", "1536Mi", "0.5Gi", "1.5Gi", "1.1Ki",
	"0.1Ki", "1e3", "1E3", "1e-3", "1e+3", "1e0", "12e9", "1e18", "1e19", "9e18", "1e100", "1e-100", "1e400",
	"9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809",
	"18446744073709551616", "8Ei", "9Ei", "7.99999Ei", "123456789123456789123456789", "0.000000001", "0.0000000001",
	"1.000000001", "100Mi", "128974848", "129e6", "129M", "123Mi", "5Gi", "20G", "2.5", "250m", "1.25", "750m",
	"", " ", " 1", "1 ", "1k ", "Ki", "k", "m", "e3", "1e", "1e+", "1ee3", "1.2.3", "1,5", "--1", "+-1", "1K",
	"1ki", "1mi", "1KiB", "1b", "0x10", "1_000", "∞", "NaN", "inf", "1e9999999999", "1e-999", "1e999", "1Ei1",
	"100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
	".", "-", "+", "1.e3", ".5e1", "5.e-1", "1.0Ki", "1.5Ki", "-1.5Ki", "-0.5", "-1n", "-1u", "1.1n", "1.9n",
	"-1.1n", "0.9n", "123.456789012345", "0.1m", "0.01m", "1e-7", "1e-9", "1e-10",
}

var qtySuffix = []string{"", "", "", "n", "u", "m", "k", "M", "G", "T", "P", "E", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei",
	"e0", "e3", "E6", "e-3", "e-9", "e12", "e18", "e+2", "E-1", "e40", "e-40"}

func randQty() string {
	var sb strings.Builder
	switch rng.IntN(4) {
	case 0:
		sb.WriteByte('-')
	case 1:
		if rng.IntN(4) == 0 {
			sb.WriteByte('+')
		}
	}
	sb.WriteString(digits(rng.IntN(22)))
	if rng.IntN(3) == 0 {
		sb.WriteByte('.')
		sb.WriteString(digits(rng.IntN(14)))
	}
	sb.WriteString(pick(qtySuffix))
	s := sb.String()
	if rng.IntN(8) == 0 {
		s = mutate(s, "0123456789.-+eEkKmMiGn ")
	}
	if !tameExp(s) {
		return randQty()
	}
	return s
}

// tameExp rejects inputs with exponents beyond 3 digits: Value() and
// MilliValue() materialise 10^exp with math/big (genRegressions covers the
// large exponents).
func tameExp(s string) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == 'e' || c == 'E':
			run = 0
			if i+1 < len(s) && (s[i+1] == '+' || s[i+1] == '-') {
				i++
			}
			for i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
				i++
				run++
				if run > 3 {
					return false
				}
			}
		}
	}
	return true
}

func fits(q resource.Quantity, scale inf.Scale) string {
	dec := q.AsDec()
	switch exp := -int64(dec.Scale()); {
	case dec.Sign() == 0:
		return "0"
	case exp > 40:
		return "-" // |value| >= 1e40
	case exp < -60:
		return d(int64(dec.Sign())) // 0 < |value| < 1e-60: rounds away to +-1
	}
	r := new(inf.Dec).Round(dec, scale, inf.RoundUp)
	if !r.UnscaledBig().IsInt64() {
		return "-"
	}
	return d(r.UnscaledBig().Int64())
}

// tame reports whether q's exponent is small enough for upstream arithmetic
// to finish quickly (inf.Dec materialises 10^exp).
func tame(q resource.Quantity) bool {
	sc := int64(q.AsDec().Scale())
	return sc > -200 && sc < 200
}

func qtyFormat(f resource.Format) string {
	switch f {
	case resource.DecimalExponent:
		return "0"
	case resource.BinarySI:
		return "1"
	case resource.DecimalSI:
		return "2"
	}
	return "-"
}

func emitQty(s string) {
	q, err := resource.ParseQuantity(s)
	if err != nil {
		line("qty", x([]byte(s)), "!")
		return
	}
	// Value()/MilliValue() wrap or misround silently near the int64 bounds
	// upstream (e.g. "-9223372036854775807".Value() == 1); emit the exact
	// away-from-zero result ("-" when it does not fit) next to Go's raw value.
	milli, val := fits(q, 3), fits(q, 0)
	goMilli, goVal := "-", "-"
	if tame(q) {
		goMilli, goVal = d(q.MilliValue()), d(q.Value())
	}
	zero := "0"
	if q.IsZero() {
		zero = "1"
	}
	// Whether String() reparses to the same value ("0" up to v1.37 for a
	// dropped exponent; "-" when comparing would be too slow).
	stable := "0"
	if tame(q) {
		if back, err := resource.ParseQuantity(q.String()); err == nil && back.Cmp(q) == 0 {
			stable = "1"
		}
	} else {
		stable = "-"
	}
	line("qty", x([]byte(s)), x([]byte(q.String())), qtyFormat(q.Format), zero, encOr(q), pbOr(&q), milli, goMilli, val, goVal, stable)
}

func genQuantity() {
	var corpus []string
	corpus = append(corpus, qtyFixed...)
	for i := 0; i < 1200; i++ {
		corpus = append(corpus, randQty())
	}
	for _, s := range corpus {
		emitQty(s)
	}
	// JSON decode: quoted, bare numbers, escapes, null, junk.
	for i, s := range corpus {
		var raw []byte
		switch i % 6 {
		case 0, 1, 2:
			raw = jsonStr(s)
		case 3:
			raw = []byte(s) // bare token (Quantity accepts unquoted numbers)
		case 4:
			raw = []byte(`"` + strings.ReplaceAll(s, "1", `\u0031`) + `"`)
		default:
			raw = []byte(pick([]string{"null", "true", "{}", "[]", `" 1 "`, `"\t2Gi"`, "1.5", "-0", "1e3", `""`, `"null"`}))
		}
		var q resource.Quantity
		ok, err := decode(raw, &q)
		switch {
		case !ok:
			line("qtyjson", x(raw), "!")
		case err != nil:
			line("qtyjson", x(raw), "!")
		default:
			line("qtyjson", x(raw), x([]byte(q.String())), encOr(q))
		}
	}
	// Protobuf decode.
	for i, s := range corpus[:700] {
		body := pbB(1, []byte(s))
		switch i % 5 {
		case 1:
			body = cat(pbB(1, []byte("999")), body)
		case 2:
			body = cat(body, noise())
		case 3:
			body = cat(noise(), body)
		case 4:
			body = randBytes(rng.IntN(8))
		}
		var q resource.Quantity
		if err := q.Unmarshal(body); err != nil {
			line("qtyproto", x(body), "!")
			continue
		}
		line("qtyproto", x(body), x([]byte(q.String())), encOr(q), pbOr(&q))
	}
	// Arithmetic and ordering over valid values, as read back from their
	// canonical text (Add and Sub round by the operands' internal scales, which
	// writing a quantity out may change: "10e40" is "100e39").
	var valid []resource.Quantity
	var validS []string
	for _, s := range corpus {
		if q, err := resource.ParseQuantity(s); err == nil && len(s) < 40 && tame(q) {
			valid = append(valid, resource.MustParse(q.String()))
			validS = append(validS, s)
		}
	}
	for i := 0; i < 600; i++ {
		a, b := rng.IntN(len(valid)), rng.IntN(len(valid))
		qa, qb := valid[a].DeepCopy(), valid[b].DeepCopy()
		sum := qa.DeepCopy()
		sum.Add(qb)
		diff := qa.DeepCopy()
		diff.Sub(qb)
		line("qtyarith", x([]byte(validS[a])), x([]byte(validS[b])),
			x([]byte(sum.String())), qtyFormat(sum.Format), x([]byte(diff.String())), qtyFormat(diff.Format), d(qa.Cmp(qb)))
	}
}

// ---- metav1.Time / MicroTime -------------------------------------------------------

func randRFC3339(micro bool) string {
	var sb strings.Builder
	year := pick([]int{1, 1969, 1970, 2000, 2024, 9999, 0, 1600, 2038, 2262, 2263})
	if rng.IntN(2) == 0 {
		year = rng.IntN(10000)
	}
	fmt.Fprintf(&sb, "%04d-%02d-%02dT%02d:%02d:%02d", year, 1+rng.IntN(12), 1+rng.IntN(31), rng.IntN(24), rng.IntN(60), rng.IntN(60))
	if rng.IntN(7) == 0 {
		sb.Reset()
		fmt.Fprintf(&sb, "%04d-%02d-%02dT%02d:%02d:%02d", year, rng.IntN(14), rng.IntN(33), rng.IntN(26), rng.IntN(62), rng.IntN(62))
	}
	n := rng.IntN(11)
	if micro && rng.IntN(4) != 0 {
		n = 6
	}
	if n > 0 || rng.IntN(5) == 0 {
		sb.WriteString(pick([]string{".", ".", ".", ","}))
		sb.WriteString(digits(n))
	}
	switch rng.IntN(5) {
	case 0, 1:
		sb.WriteString(pick([]string{"Z", "Z", "z"}))
	default:
		fmt.Fprintf(&sb, "%s%02d:%02d", pick([]string{"+", "-"}), rng.IntN(25), rng.IntN(61))
	}
	s := sb.String()
	if rng.IntN(6) == 0 {
		s = mutate(s, "0123456789-:.TZ+z ,")
	}
	return s
}

var timeFixed = []string{
	"2024-01-01T00:00:00Z", "2024-01-01T00:00:00.123456Z", "2024-01-01T00:00:00.123456789Z", "0001-01-01T00:00:00Z",
	"1970-01-01T00:00:00Z", "1969-12-31T23:59:59.999999Z", "2024-02-29T12:00:00+05:30", "2023-02-29T12:00:00Z",
	"2024-01-01T24:00:00Z", "2024-01-01T00:00:60Z", "2024-01-01 00:00:00Z", "2024-01-01T00:00:00", "2024-01-01",
	"2024-01-01T00:00:00+0000", "2024-01-01T00:00:00+00", "2024-01-01T00:00:00-00:00", "9999-12-31T23:59:59.999999Z",
	"0000-01-01T00:00:00Z", "2024-01-01T00:00:00.Z", "2024-01-01T00:00:00,5Z", "2024-01-01T00:00:00.+12345Z",
	"2024-01-01T00:00:00.-00000Z", "2024-01-01T00:00:00.-12345Z", "2024-1-01T00:00:00Z", "2024-01-01T00:00:00+24:00",
	"2024-01-01T00:00:00+23:59", "2024-01-01T00:00:00.000000Z", "2024-01-01T00:00:00.000000+01:00", "",
	"2024-01-01t00:00:00z", "2024-01-01T00:00:00.1234567Z", "2024-01-01T00:00:00.12345Z",
}

func timeFields[T interface {
	Unix() int64
	Nanosecond() int
}](t T) (string, string) {
	return d(t.Unix()), d(t.Nanosecond())
}

func emitTimeJSON(kind string, raw []byte, micro bool) {
	if micro {
		var t metav1.MicroTime
		ok, err := decode(raw, &t)
		if !ok || err != nil {
			line(kind, x(raw), "!")
			return
		}
		s, n := timeFields(t.Time)
		line(kind, x(raw), s, n, encOr(t), pbOr(&t))
		return
	}
	var t metav1.Time
	ok, err := decode(raw, &t)
	if !ok || err != nil {
		line(kind, x(raw), "!")
		return
	}
	s, n := timeFields(t.Time)
	line(kind, x(raw), s, n, encOr(t), pbOr(&t))
}

func timeJSONRaws(micro bool) [][]byte {
	var raws [][]byte
	for _, s := range timeFixed {
		raws = append(raws, jsonStr(s))
	}
	for i := 0; i < 400; i++ {
		s := randRFC3339(micro)
		switch i % 10 {
		case 0:
			raws = append(raws, []byte(`"`+strings.ReplaceAll(s, "0", `\u0030`)+`"`))
		case 1:
			raws = append(raws, []byte(pick([]string{"null", "0", "1", "true", "{}", "[]", `""`, `"null"`, "-1.5"})))
		default:
			raws = append(raws, jsonStr(s))
		}
	}
	return raws
}

func randUnix() (int64, int64) {
	secs := pick([]int64{0, -1, 1, -62135596800, -62135596801, 253402300799, 253402300800, -62167219200, 1704067200,
		math.MaxInt32, math.MinInt32, 1 << 34, -(1 << 34)})
	switch rng.IntN(3) {
	case 0:
		secs = rng.Int64N(1<<40) - (1 << 39)
	case 1:
		secs = rng.Int64N(253402300800+62135596800) - 62135596800
	}
	nanos := pick([]int64{0, 1, 999, 1000, 999_999_999, 1_000_000_000, -1, -1000, -999_999_999, 123_456_789})
	if rng.IntN(2) == 0 {
		nanos = rng.Int64N(1_000_000_000)
	}
	return secs, nanos
}

func timeProtoBody(i int) []byte {
	secs, nanos := randUnix()
	body := cat(pbV(1, uint64(secs)), pbV(2, uint64(nanos)))
	switch i % 8 {
	case 1:
		body = pbV(1, uint64(secs))
	case 2:
		body = pbV(2, uint64(nanos))
	case 3:
		body = cat(pbV(2, uint64(nanos)), pbV(1, uint64(secs)), pbV(1, uint64(secs+1)))
	case 4:
		body = cat(body, noise())
	case 5:
		body = cat(noise(), body)
	case 6:
		body = randBytes(rng.IntN(10))
	case 7:
		body = cat(pbV(1, uint64(secs)), pbV(2, rng.Uint64())) // int32 truncation
	}
	return body
}

func genTime() {
	for _, raw := range timeJSONRaws(false) {
		emitTimeJSON("timejson", raw, false)
	}
	for i := 0; i < 400; i++ {
		secs, nanos := randUnix()
		t := metav1.Unix(secs, nanos)
		s, n := timeFields(t.Time)
		line("timeunix", d(secs), d(nanos), s, n, encOr(t), pbOr(&t))
	}
	for i := 0; i < 400; i++ {
		body := timeProtoBody(i)
		var t metav1.Time
		if err := t.Unmarshal(body); err != nil {
			line("timeproto", x(body), "!")
			continue
		}
		s, n := timeFields(t.Time)
		line("timeproto", x(body), s, n, encOr(t), pbOr(&t))
	}
}

func genMicroTime() {
	for _, raw := range timeJSONRaws(true) {
		emitTimeJSON("microjson", raw, true)
	}
	for i := 0; i < 400; i++ {
		secs, nanos := randUnix()
		t := metav1.NewMicroTime(time.Unix(secs, nanos))
		s, n := timeFields(t.Time)
		line("microunix", d(secs), d(nanos), s, n, encOr(t), pbOr(&t))
	}
	for i := 0; i < 400; i++ {
		body := timeProtoBody(i)
		var t metav1.MicroTime
		if err := t.Unmarshal(body); err != nil {
			line("microproto", x(body), "!")
			continue
		}
		s, n := timeFields(t.Time)
		line("microproto", x(body), s, n, encOr(t), pbOr(&t))
	}
}

// ---- metav1.Duration -----------------------------------------------------------------

var durFixed = []string{
	"0", "0s", "1s", "-1s", "+1s", "1.5h", "1h30m", "1h-30m", "300ms", "-1.5h", "2h45m", "1µs", "1μs", "1us", "1ns",
	"0.5ns", ".5s", "5.s", ".s", "1", "s", "", "1d", "1hh", "9223372036854775807ns", "9223372036854775808ns",
	"-9223372036854775808ns", "-9223372036854775809ns", "2562047h47m16.854775807s", "2562047h47m16.854775808s",
	"-2562047h47m16.854775808s", "0.000000001s", "0.0000000001s", "1.0000000001s", "100000000000000000000ns",
	"1e3s", "1h 30m", "--1s", "-0", "+0", "0.1h", "1m1s1ms1us1ns", "3.999999999999999999999s", "1.1µs",
}

var durUnits = []string{"ns", "us", "µs", "μs", "ms", "s", "m", "h"}

func randDur() string {
	var sb strings.Builder
	switch rng.IntN(5) {
	case 0:
		sb.WriteByte('-')
	case 1:
		sb.WriteByte('+')
	}
	for k := 1 + rng.IntN(4); k > 0; k-- {
		sb.WriteString(digits(rng.IntN(12)))
		if rng.IntN(3) == 0 {
			sb.WriteByte('.')
			sb.WriteString(digits(rng.IntN(12)))
		}
		sb.WriteString(pick(durUnits))
	}
	s := sb.String()
	if rng.IntN(8) == 0 {
		s = mutate(s, "0123456789.-+hmsun")
	}
	return s
}

func genDuration() {
	var raws [][]byte
	for _, s := range durFixed {
		raws = append(raws, jsonStr(s))
	}
	for i := 0; i < 600; i++ {
		switch i % 12 {
		case 0:
			raws = append(raws, []byte(pick([]string{"null", "1", "true", "{}", `""`, "1.5"})))
		case 1:
			raws = append(raws, []byte(`"`+strings.ReplaceAll(randDur(), "s", `\u0073`)+`"`))
		default:
			raws = append(raws, jsonStr(randDur()))
		}
	}
	for _, raw := range raws {
		var v metav1.Duration
		ok, err := decode(raw, &v)
		if !ok || err != nil {
			line("durjson", x(raw), "!")
			continue
		}
		line("durjson", x(raw), d(int64(v.Duration)), encOr(v), pbOr(&v))
	}
	for i := 0; i < 400; i++ {
		ns := pick([]int64{0, 1, -1, 999, 1000, 1_000_000, 1_000_000_000, 60_000_000_000, 3_600_000_000_000,
			math.MaxInt64, math.MinInt64, math.MinInt64 + 1, 1_500_000_000, -1_500_000_000})
		switch rng.IntN(4) {
		case 0:
			ns = int64(rng.Uint64())
		case 1:
			ns = rng.Int64N(1_000_000_000_000) - 500_000_000_000
		case 2:
			ns = rng.Int64N(10_000) * pick([]int64{1, 1000, 1_000_000, 1_000_000_000, 60_000_000_000})
		}
		v := metav1.Duration{Duration: time.Duration(ns)}
		line("durns", d(ns), encOr(v), pbOr(&v))
	}
	for i := 0; i < 500; i++ {
		ns := int64(rng.Uint64())
		if i%2 == 0 {
			ns = rng.Int64N(10_000_000_000)
		}
		body := pbV(1, uint64(ns))
		switch i % 6 {
		case 1:
			body = cat(pbV(1, 5), body)
		case 2:
			body = cat(body, noise())
		case 3:
			body = randBytes(rng.IntN(10))
		case 4:
			body = nil
		case 5:
			body = pbB(1, []byte{1})
		}
		var v metav1.Duration
		if err := v.Unmarshal(body); err != nil {
			line("durproto", x(body), "!")
			continue
		}
		line("durproto", x(body), d(int64(v.Duration)), encOr(v), pbOr(&v))
	}
}

// ---- intstr.IntOrString ------------------------------------------------------------------

func randStrValue() string {
	return pick([]string{"", "http", "8080", "50%", "-1", " 1", "a<b>&c", " ", "héllo", "\x00\x1f", "\"q\"",
		"\\", "\xff\xfe", strings.Repeat("x", 40), digits(rng.IntN(12)), mutate("abc", "xyz0<>&\"\\")})
}

func genIntOrString() {
	var raws [][]byte
	for _, s := range []string{"0", "1", "-1", "2147483647", "2147483648", "-2147483648", "-2147483649", "1.0", "1e3",
		"-0", "00", "null", "true", "{}", "[]", `""`, `"\ud800"`, `"😀"`, `"é"`, `"a\/b"`} {
		raws = append(raws, []byte(s))
	}
	for i := 0; i < 600; i++ {
		switch i % 4 {
		case 0:
			raws = append(raws, []byte(d(int64(int32(rng.Uint32())))))
		case 1:
			raws = append(raws, []byte(d(int64(rng.Uint64()))))
		default:
			raws = append(raws, jsonStr(randStrValue()))
		}
	}
	for _, raw := range raws {
		var v intstr.IntOrString
		ok, err := decode(raw, &v)
		if !ok || err != nil {
			line("intstrjson", x(raw), "!")
			continue
		}
		line("intstrjson", x(raw), d(int64(v.Type)), d(v.IntVal), x([]byte(v.StrVal)), encOr(v), pbOr(&v))
	}
	for i := 0; i < 400; i++ {
		var body []byte
		ty := uint64(rng.IntN(2))
		if rng.IntN(10) == 0 {
			ty = uint64(rng.IntN(5))
		}
		iv := uint64(int64(int32(rng.Uint32())))
		if rng.IntN(5) == 0 {
			iv = rng.Uint64()
		}
		sv := []byte(randStrValue())
		switch i % 6 {
		case 0:
			body = cat(pbV(1, ty), pbV(2, iv), pbB(3, sv))
		case 1:
			if ty == 0 {
				body = cat(pbV(1, 0), pbV(2, iv))
			} else {
				body = cat(pbV(1, 1), pbB(3, sv))
			}
		case 2:
			body = cat(pbV(1, ty), pbV(2, iv), pbB(3, sv), noise())
		case 3:
			body = randBytes(rng.IntN(10))
		case 4:
			body = cat(pbB(3, sv), pbV(1, 1))
		default:
			body = cat(pbV(2, iv), pbV(1, 0), pbV(2, iv+1))
		}
		var v intstr.IntOrString
		if err := v.Unmarshal(body); err != nil {
			line("intstrproto", x(body), "!")
			continue
		}
		line("intstrproto", x(body), d(int64(v.Type)), d(v.IntVal), x([]byte(v.StrVal)), encOr(v), pbOr(&v))
	}
}

// ---- interface{} (TableRow cells) ----------------------------------------------------------

func randNumber() string {
	switch rng.IntN(10) {
	case 0:
		return d(int64(rng.Uint64()))
	case 1:
		return "1" + digits(18+rng.IntN(10)) // beyond int64
	case 2:
		return pick([]string{"-", ""}) + digits(1+rng.IntN(3)) + "." + digits(1+rng.IntN(20))
	case 3:
		return pick([]string{"1", "2.5", "-3", "9.999"}) + pick([]string{"e", "E"}) + pick([]string{"", "+", "-"}) + d(rng.IntN(330))
	case 4:
		return pick([]string{"0", "-0", "0.0", "-0.0", "1e-7", "1e-6", "1e20", "1e21", "123456789012345678901234567890",
			"0.000001", "0.0000001", "1.7976931348623157e308", "5e-324", "1e-400", "9007199254740993", "-9223372036854775808",
			"9223372036854775807", "9223372036854775808", "100", "1.0", "1.50"})
	default:
		return d(rng.Int64N(2000) - 1000)
	}
}

func randJSONString() string {
	var sb strings.Builder
	sb.WriteByte('"')
	for k := rng.IntN(8); k > 0; k-- {
		sb.WriteString(pick([]string{"a", "Z", "<", ">", "&", " ", " ", "é", "😀", `\n`, `\t`, `\"`, `\\`, `\/`,
			`A`, `é`, `😀`, `\ud800`, `\udc00x`, ` `, "\x7f", "\xff", "\xc3", "\xed\xa0\x80", " "}))
	}
	sb.WriteByte('"')
	return sb.String()
}

func randJSON(depth int) string {
	k := rng.IntN(10)
	if depth > 3 {
		k = rng.IntN(5)
	}
	switch k {
	case 0:
		return "null"
	case 1:
		return pick([]string{"true", "false"})
	case 2, 3:
		return randNumber()
	case 4:
		return randJSONString()
	case 5, 6:
		var parts []string
		for n := rng.IntN(4); n > 0; n-- {
			parts = append(parts, randJSON(depth+1))
		}
		return "[" + strings.Join(parts, pick([]string{",", " , ", ",\n"})) + "]"
	default:
		var parts []string
		keys := []string{`"a"`, `"b"`, `"A"`, `"f:spec"`, `"k<"`, `"a"`, `""`, `"é"`, `"z"`}
		for n := rng.IntN(5); n > 0; n-- {
			parts = append(parts, pick(keys)+pick([]string{":", " : "})+randJSON(depth+1))
		}
		return "{" + strings.Join(parts, pick([]string{",", ", "})) + "}"
	}
}

func genAny() {
	for i := 0; i < 1200; i++ {
		raw := []byte(randJSON(0))
		if i%15 == 0 {
			raw = []byte(mutate(string(raw), `{}[],:"0.e-tn \`))
		}
		raw = bytes.Trim(raw, " \t\r\n")
		var v interface{}
		ok, err := decode(raw, &v)
		if !ok || err != nil {
			line("any", x(raw), "!")
			continue
		}
		line("any", x(raw), encOr(v))
	}
	// Deep nesting around encoding/json's 10000 limit, as `anydepth N`
	// (N nested arrays) to keep the golden small.
	for _, n := range []int{9998, 9999, 10000, 10001} {
		raw := []byte(strings.Repeat("[", n) + strings.Repeat("]", n))
		var v interface{}
		ok, err := decode(raw, &v)
		switch {
		case !ok || err != nil:
			line("anydepth", d(n), "!")
		default:
			b, err := encode(v)
			if err != nil || !bytes.Equal(b, raw) {
				line("anydepth", d(n), "!")
			} else {
				line("anydepth", d(n), "=")
			}
		}
	}
}

// ---- metav1.FieldsV1 / runtime.RawExtension -----------------------------------------------

func genRaw() {
	var raws [][]byte
	for _, s := range []string{"{}", "null", `{"f:metadata":{"f:labels":{".":{},"f:a<b":{}}}}`, "[]", "1", `"s"`, "true",
		"{ \"a\" :\n 1 }", `{"a":"<"}`} {
		raws = append(raws, []byte(s))
	}
	for i := 0; i < 350; i++ {
		raw := []byte(randJSON(0))
		if i%15 == 0 {
			raw = []byte(mutate(string(raw), `{}[],:"0.e-tn \`))
		}
		raws = append(raws, bytes.Trim(raw, " \t\r\n"))
	}
	for _, raw := range raws {
		var f metav1.FieldsV1
		if ok, err := decode(raw, &f); !ok || err != nil {
			line("fieldsjson", x(raw), "!")
		} else {
			line("fieldsjson", x(raw), encOr(f), pbOr(&f))
		}
		var r runtime.RawExtension
		if ok, err := decode(raw, &r); !ok || err != nil {
			line("rawextjson", x(raw), "!")
		} else {
			line("rawextjson", x(raw), encOr(r), pbOr(&r))
		}
	}
	for i := 0; i < 350; i++ {
		payload := []byte(randJSON(0))
		switch i % 7 {
		case 0:
			payload = nil
		case 1:
			payload = []byte(" " + string(payload) + "\n")
		case 2:
			payload = randBytes(rng.IntN(6))
		case 3:
			payload = []byte(mutate(string(payload), `{}[],:"0.e-tn \`))
		}
		body := pbB(1, payload)
		switch i % 5 {
		case 1:
			body = cat(pbB(1, []byte("{}")), body)
		case 2:
			body = cat(body, noise())
		case 3:
			body = randBytes(rng.IntN(8))
		}
		var f metav1.FieldsV1
		if err := f.Unmarshal(body); err != nil {
			line("fieldsproto", x(body), "!")
		} else {
			// CBOR field sets are transcoded by MarshalJSON (and replayed).
			line("fieldsproto", x(body), encOr(f), pbOr(&f))
		}
		var r runtime.RawExtension
		if err := r.Unmarshal(body); err != nil {
			line("rawextproto", x(body), "!")
		} else {
			line("rawextproto", x(body), encOr(r), pbOr(&r))
		}
	}
}

// emitRawProto records FieldsV1 and RawExtension (self-described prefix
// added) decoding `bytes raw = 1` holding payload.
func emitRawProto(payload []byte) {
	body := pbB(1, payload)
	var f metav1.FieldsV1
	if err := f.Unmarshal(body); err != nil {
		line("fieldsproto", x(body), "!")
	} else {
		line("fieldsproto", x(body), encOr(f), pbOr(&f))
	}
	body = pbB(1, append([]byte{0xd9, 0xd9, 0xf7}, payload...))
	var r runtime.RawExtension
	if err := r.Unmarshal(body); err != nil {
		line("rawextproto", x(body), "!")
	} else {
		line("rawextproto", x(body), encOr(r), pbOr(&r))
	}
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// decodeInto runs the apiserver JSON decode path on `{"v":raw}` into a
// struct whose field already holds *v (a reused receiver).
func decodeInto[T any](raw []byte, v *T) error {
	if !json.Valid(raw) {
		return fmt.Errorf("invalid JSON")
	}
	w := struct {
		V T `json:"v"`
	}{*v}
	doc := append(append([]byte(`{"v":`), raw...), '}')
	err := kjson.UnmarshalCaseSensitivePreserveInts(doc, &w)
	*v = w.V
	return err
}

// ---- targeted regressions (audit findings) ----------------------------------------------

func genRegressions() {
	// Quantity: magnitudes without an SI suffix, the int64 fast path at 19
	// digits, 29/70 significant digits, saturated and rejected exponents.
	for _, s := range []string{"1000E", "1e21", "100000E", "3000000000000000000000000000000E", "-1000E", "1e4095",
		"999999999999999999", "1000000000000000000", "1234567890123456789", "9223372036854775807", "9223372036854775808",
		"-9223372036854775807", "-9223372036854775808", "-9223372036854775809", "1.234567890123456789", "12345678901234567890",
		"99999999999999999999999999999", "999999999999999999999999999991", "123456789012345678901234567890123",
		"-123456789012345678901234567890123", "0.123456789012345678901234567890123", "12345678901234567890.1234567891",
		"9007199254740992.00000000001Ki", "9223372036854775807.9", "0.00000000000000000000000000000000000000000000000000000000000000000000000000000001Ei",
		"1e2147483647", "10e2147483647", "1.25e2147483648", "1.25e-2147483648", "1.2345678901234567891e2147483648", "1e2147483648",
		"1e-2147483648", "1e4294967297", "1e-4294967297", "1e99999999999", "1e9223372036854775807", "1e9223372036854775808",
		"0e4294967297", "0e2147483648", "0.0e2147483648"} {
		emitQty(s)
	}
	for _, p := range [][2]string{{"1000E", "1"}, {"1", "1000E"}, {"1000E", "1000E"}, {"1000E", "1e21"},
		{"1e4095", "1"}, {"1e4095", "-1"}, {"-1e4095", "1"}, {"1e4095", "1e4095"}, {"100000E", "-1"},
		{"1e20", "1n"}, {"1e21", "1n"}, {"1e29", "1n"}, {"1n", "1e29"}, {"1e28", "1"}, {"1e29", "1"}, {"1e30", "1"}, {"1", "-1e30"},
		{"1e1000000", "1n"}, {"-1", "1e4096"}, {"1e2147483647", "1e2147483647"}, {"9e2147483647", "1e2147483647"}, {"1Ei", "1e30"}, {"8Ei", "8Ei"},
		{"12345678901234567890123456789", "1n"}, {"9223372036854775807", "9223372036854775807"}, {"-9223372036854775808", "-1"}} {
		qa, qb := resource.MustParse(p[0]), resource.MustParse(p[1])
		qa, qb = resource.MustParse(qa.String()), resource.MustParse(qb.String())
		sum := qa.DeepCopy()
		sum.Add(qb)
		diff := qa.DeepCopy()
		diff.Sub(qb)
		line("qtyarith", x([]byte(p[0])), x([]byte(p[1])),
			x([]byte(sum.String())), qtyFormat(sum.Format), x([]byte(diff.String())), qtyFormat(diff.Format), d(qa.Cmp(qb)))
	}
	// Quantity: JSON null decoded over a parsed value.
	for _, s := range []string{"1m", "0.5", "1000E", "100m", "+1", "1Gi", "1024Mi", "0", "1.5Gi", "12e6", "-1"} {
		q := resource.MustParse(s)
		if err := decodeInto([]byte("null"), &q); err != nil {
			panic(err)
		}
		zero := "0"
		if q.IsZero() {
			zero = "1"
		}
		line("qtynull", x([]byte(s)), x([]byte(q.String())), qtyFormat(q.Format), zero, d(q.MilliValue()), encOr(q), pbOr(&q))
	}

	// Duration: the uint64 accumulator wraps on two 2^63ns terms upstream.
	for _, s := range []string{"9223372036854775808ns9223372036854775808ns",
		"-9223372036854775808ns9223372036854775808ns", "-2562047h47m16.854775808s2562047h47m16.854775808s", "4611686018427387904ns4611686018427387904ns",
		"-4611686018427387904ns4611686018427387904ns"} {
		raw := jsonStr(s)
		var v metav1.Duration
		if ok, err := decode(raw, &v); !ok || err != nil {
			line("durjson", x(raw), "!")
			continue
		}
		line("durjson", x(raw), d(int64(v.Duration)), encOr(v), pbOr(&v))
	}

	// IntOrString: a receiver reused across several JSON decodes.
	for _, seq := range [][]string{{"7", `"http"`, "null"}, {`"http"`, "7"}, {"7", `"http"`}, {"7", "1.5"},
		{`"x"`, "true"}, {`"x"`, "null"}, {"-3", `"\ud800"`, "2147483648"}} {
		var v intstr.IntOrString
		var hexes, errs []string
		for _, raw := range seq {
			hexes = append(hexes, x([]byte(raw)))
			if err := decodeInto([]byte(raw), &v); err != nil {
				errs = append(errs, "1")
			} else {
				errs = append(errs, "0")
			}
		}
		line("intstrseq", strings.Join(hexes, ","), strings.Join(errs, ","), d(int64(v.Type)), d(v.IntVal),
			x([]byte(v.StrVal)), encOr(v), pbOr(&v))
	}
	// IntOrString: protobuf relay of inactive fields, raw bytes and odd types.
	for _, body := range [][]byte{
		cat(pbV(1, 0), pbV(2, 7), pbB(3, []byte("http"))),
		cat(pbV(1, 1), pbV(2, 7), pbB(3, []byte("http"))),
		cat(pbV(1, 1), pbV(2, 0), pbB(3, []byte{'a', 0xff, 'b', 0xc3})),
		cat(pbV(1, 2), pbV(2, 5), pbB(3, []byte("x"))),
		cat(pbV(1, uint64(1<<63)), pbV(2, 1)),
		cat(pbV(1, ^uint64(0)), pbB(3, []byte("y"))),
		cat(pbV(2, 1<<40|9), pbV(1, 0)),
	} {
		var v intstr.IntOrString
		if err := v.Unmarshal(body); err != nil {
			line("intstrproto", x(body), "!")
			continue
		}
		line("intstrproto", x(body), d(int64(v.Type)), d(v.IntVal), x([]byte(v.StrVal)), encOr(v), pbOr(&v))
	}

	// interface{} floats: Go breaks exact shortest-digit ties to even.
	for _, s := range []string{"1000000000000000.25", "1000000000000000.75", "-1000000000000000.25",
		"123456789012345.625", "4503599627370497.5", "1e23", "8.41e21", "5e-324", "2.5e-7", "0.1", "1.5",
		"[1000000000000000.25,{\"a\":1000000000000000.25}]"} {
		raw := []byte(s)
		var v interface{}
		if ok, err := decode(raw, &v); !ok || err != nil {
			line("any", x(raw), "!")
		} else {
			line("any", x(raw), encOr(v))
		}
	}

	// CBOR FieldsV1 / RawExtension payloads: upstream's own encoder ...
	for _, v := range []interface{}{
		map[string]interface{}{},
		map[string]interface{}{"f:metadata": map[string]interface{}{"f:labels": map[string]interface{}{".": map[string]interface{}{}, "f:app": map[string]interface{}{}}}, "f:spec": map[string]interface{}{"f:replicas": map[string]interface{}{}}},
		map[string]interface{}{"b": []interface{}{int64(1), int64(-2), true, false, nil, 1.5, 0.1, -0.0, 1e300, 65504.0, "s<&>", ""}, "a": map[string]interface{}{"z": "é😀\u2028"}},
		map[string]interface{}{"n": int64(math.MinInt64), "m": int64(math.MaxInt64), "f": float32(0.1), "h": 1000000000000000.25},
		[]interface{}{"x", int64(1)},
		"str", int64(7), nil,
	} {
		b, err := cbor.Marshal(v)
		if err != nil {
			panic(err)
		}
		emitRawProto(b)
	}
	// ... and hand-built items (indefinite lengths, byte strings, tags, rejects).
	for _, h := range []string{
		"a0", "d9d9f7a0", "f6", "d9d9f7f6", "c6a0", "d5a0", "d82aa0", "a16161a0",
		"bf616101ff", "bf7f61616162ff9f0102ffff", "a1416101", "a142ff0001", "a1615840", "a1615842ffe0",
		"a16161d54301ff02", "a16161d64301ff02", "a16161d74301ff02", "a16161d8204201ff", "a16161d5d6420102",
		"a16161d5820102", "a1d6416101", "a2616101416102",
		"a1616101a1616102", "a2616101616102", "a2616101616101", "a26161014161 02",
		"a161613b7fffffffffffffff", "a161613b8000000000000000", "a161611b7fffffffffffffff", "a161611b8000000000000000",
		"a16161f93c00", "a16161f90001", "a16161f97bff", "a16161f97c00", "a16161f97e00", "a16161fa3dcccccd",
		"a16161fb3fb999999999999a", "a16161f7", "a16161f0", "a16161f820", "a16161f818", "a16161fc",
		"a1616161ff", "a16161c24101", "a16161c34101", "a16161c074323032342d30312d30315430303a30303a30305a",
		"a16161c11a65920080", "a16161c1fb41d9648200000000",
		"a0a0", "a1", "a16161", "a1616101ff", "bf6161ff", "bf61610100ff", "a1006161", "a1f56161", "a1806161",
		"a3616101616202616303", "9f01ff", "80", "d9d9f780", "5f4101ff", "7f6161ff", "7f6161416162ff",
		"a1616c9f9f9f9fa0ffffffff", "a1616c" + strings.Repeat("81", 40) + "a0",
		"a161611c", "a1616159", "a16161dd01",
	} {
		emitRawProto(unhex(h))
	}

	// metav1.Status builders (apierrors) incl. strconv.Quote edge runes.
	names := []string{"web", "", "a\u200bb", "\ufeffx", "\ue000\u0378\u00a0\u3000", "\U000f0000\U000e0001",
		"\a\x1b\x7f\u0085", "é中😀 ~", "q\"b\\", "tab\tnl\n", "\u2028\u2029\u00ad"}
	grs := []schema.GroupResource{{Group: "", Resource: "pods"}, {Group: "apps", Resource: "deployments"}, {}}
	for _, name := range names {
		for _, gr := range grs {
			emitStatus("notfound", gr.Group, gr.Resource, name, "", apierrors.NewNotFound(gr, name))
			emitStatus("alreadyexists", gr.Group, gr.Resource, name, "", apierrors.NewAlreadyExists(gr, name))
			emitStatus("conflict", gr.Group, gr.Resource, name, "boom", apierrors.NewConflict(gr, name, fmt.Errorf("boom")))
			emitStatus("forbidden", gr.Group, gr.Resource, name, "no", apierrors.NewForbidden(gr, name, fmt.Errorf("no")))
			emitStatus("methodnotallowed", gr.Group, gr.Resource, "", name, apierrors.NewMethodNotSupported(gr, name))
		}
		gk := schema.GroupKind{Group: "apps", Kind: "Deployment"}
		for _, errs := range []field.ErrorList{
			nil,
			{field.Invalid(field.NewPath("spec", "replicas"), -1, "must be >= 0")},
			{field.Required(field.NewPath("a"), ""), field.Invalid(field.NewPath("b"), "x", "y"), field.Required(field.NewPath("a"), "")},
			{field.Required(field.NewPath("a"), ""), field.Required(field.NewPath("a"), "")},
		} {
			st := apierrors.NewInvalid(gk, name, errs).ErrStatus
			fields := []string{"invalid", x([]byte(gk.Group)), x([]byte(gk.Kind)), x([]byte(name)), d(len(st.Details.Causes))}
			for _, c := range st.Details.Causes {
				fields = append(fields, x([]byte(c.Field)), x([]byte(c.Type)), x([]byte(c.Message)))
			}
			fields = append(fields, d(st.Code), x([]byte(st.Reason)), x([]byte(st.Message)))
			line(fields...)
		}
	}

	// TypeMeta apiVersion parsing.
	for _, gv := range []string{"v1", "apps/v1", "apps/v1/extra", "a/b/c/d", "/", "", "//", "apps/", "/v1", "a//b"} {
		p, _ := schema.ParseGroupVersion(gv)
		line("groupversion", x([]byte(gv)), x([]byte(p.Group)), x([]byte(p.Version)))
	}

	// Every rune strconv.IsPrint rejects, as inclusive ranges (surrogates
	// excluded: they are not Rust chars).
	lo := -1
	for r := rune(0); r <= 0x10ffff+1; r++ {
		np := r <= 0x10ffff && !(r >= 0xd800 && r < 0xe000) && !strconv.IsPrint(r)
		switch {
		case np && lo < 0:
			lo = int(r)
		case !np && lo >= 0 && !(r >= 0xd800 && r < 0xe000):
			line("noprint", d(int64(lo)), d(int64(r-1)))
			lo = -1
		}
	}
}

func emitStatus(kind, group, resource, name, arg string, e *apierrors.StatusError) {
	st := e.ErrStatus
	var dg, dk, dn string
	if st.Details != nil {
		dg, dk, dn = st.Details.Group, st.Details.Kind, st.Details.Name
	}
	line("status", kind, x([]byte(group)), x([]byte(resource)), x([]byte(name)), x([]byte(arg)),
		d(st.Code), x([]byte(st.Reason)), x([]byte(st.Message)), x([]byte(dg)), x([]byte(dk)), x([]byte(dn)))
}
