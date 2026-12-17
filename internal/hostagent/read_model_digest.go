package hostagent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"donghuang/internal/workload"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Exact keys preserve every declared field, sequence, timezone and nil/empty
// distinction. They are intentionally at least as precise as transport JSON:
// omitempty never hides a field from a cache key. Canonical digests are ONLY for
// persisted correlation bases, never for reusing byte-exact display templates.
func readModelExactDigest(value any) (string, error) {
	return readModelDigest(value, false)
}

func readModelCanonicalDigest(value any) (string, error) {
	return readModelDigest(value, true)
}

func readModelDigest(value any, canonical bool) (string, error) {
	return readModelDigestContext(context.Background(), value, canonical)
}

func readModelDigestContext(ctx context.Context, value any, canonical bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	h := sha256.New()
	if err := writeReadModelDigestHashInput(workload.ContextWriter{Context: ctx, Writer: h}, value, canonical); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), ctx.Err()
}

// The buffer belongs to this one hash operation, including its protocol header.
// Generic value writers remain synchronous and never leave caller bytes pending.
func writeReadModelDigestHashInput(out io.Writer, value any, canonical bool) error {
	buffer := bufio.NewWriterSize(out, 4096)
	w := readModelDigestWriter{writer: buffer}
	if canonical {
		w.token("donghuang-read-basis/v1\n")
	} else {
		w.token("donghuang-read-exact/v1\n")
	}
	if w.err != nil {
		return w.err
	}
	if err := writeReadModelDigestValue(buffer, value, canonical); err != nil {
		return err
	}
	return buffer.Flush()
}

var (
	digestTimeType = reflect.TypeOf(time.Time{})
	digestJSONType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	digestTextType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	digestSchemas  sync.Map // only compiled Go types; never keyed by host data
)

type digestSchemaResult struct {
	err error
	id  string
}

func validateReadModelDigestType(t reflect.Type) error {
	if t == nil {
		return nil
	}
	if previous, ok := digestSchemas.Load(t); ok {
		return previous.(digestSchemaResult).err
	}
	err := checkReadModelDigestType(t, map[reflect.Type]bool{}, 0)
	result := digestSchemaResult{err: err}
	if err == nil {
		h := sha256.New()
		writer := readModelDigestWriter{writer: h}
		writer.schema(t)
		result.err = writer.err
		result.id = hex.EncodeToString(h.Sum(nil))
	}
	digestSchemas.Store(t, result)
	return result.err
}

func checkReadModelDigestType(t reflect.Type, visiting map[reflect.Type]bool, depth int) error {
	if depth > 64 {
		return errors.New("read model digest schema is too deeply nested")
	}
	if t == digestTimeType {
		return nil // the only explicitly registered custom JSON representation
	}
	if visiting[t] {
		return fmt.Errorf("recursive read model digest type %s is unsupported", t)
	}
	visiting[t] = true
	defer delete(visiting, t)
	if t.Kind() == reflect.Ptr {
		return checkReadModelDigestType(t.Elem(), visiting, depth+1)
	}
	if t.Implements(digestJSONType) || reflect.PointerTo(t).Implements(digestJSONType) ||
		t.Implements(digestTextType) || reflect.PointerTo(t).Implements(digestTextType) {
		return fmt.Errorf("unregistered custom marshaler in read model digest type %s", t)
	}
	switch t.Kind() {
	case reflect.Bool, reflect.String, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return nil
	case reflect.Slice, reflect.Array:
		return checkReadModelDigestType(t.Elem(), visiting, depth+1)
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return fmt.Errorf("non-string map key in read model digest type %s", t)
		}
		if err := checkReadModelDigestType(t.Key(), visiting, depth+1); err != nil {
			return err
		}
		return checkReadModelDigestType(t.Elem(), visiting, depth+1)
	case reflect.Struct:
		names := map[string]bool{}
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if field.PkgPath != "" || field.Anonymous || name == "-" {
				return fmt.Errorf("unregistered hidden or embedded read model digest field %s.%s", t, field.Name)
			}
			if name == "" {
				name = field.Name
			}
			if names[name] {
				return fmt.Errorf("duplicate JSON field in read model digest type %s", t)
			}
			names[name] = true
			if err := checkReadModelDigestType(field.Type, visiting, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported read model digest type %s", t)
	}
}

func writeReadModelDigestValue(w io.Writer, value any, canonical bool) error {
	t := reflect.TypeOf(value)
	if err := validateReadModelDigestType(t); err != nil {
		return err
	}
	writer := readModelDigestWriter{writer: w, canonical: canonical}
	// Schema changes, including JSON tags that affect transport bytes, cannot
	// silently reuse a previous value digest. This is tiny and cached by type.
	if t != nil {
		result, _ := digestSchemas.Load(t)
		writer.token(result.(digestSchemaResult).id)
		writer.token("\n")
	}
	writer.value(reflect.ValueOf(value))
	return writer.err
}

func (w *readModelDigestWriter) schema(t reflect.Type) {
	if t == digestTimeType {
		w.text("registered-time.Time")
		return
	}
	w.token("[")
	w.text(t.Kind().String())
	w.token(",")
	w.text(t.PkgPath())
	w.token(",")
	w.text(t.Name())
	switch t.Kind() {
	case reflect.Ptr, reflect.Slice, reflect.Array, reflect.Map:
		if t.Kind() == reflect.Array {
			w.token("," + strconv.Itoa(t.Len()))
		}
		if t.Kind() == reflect.Map {
			w.token(",")
			w.schema(t.Key())
		}
		w.token(",")
		w.schema(t.Elem())
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			w.token(",[")
			w.text(f.Name)
			w.token(",")
			w.text(f.Tag.Get("json"))
			w.token(",")
			w.schema(f.Type)
			w.token("]")
		}
	}
	w.token("]")
}

type readModelDigestWriter struct {
	writer    io.Writer
	canonical bool
	err       error
}

func (w *readModelDigestWriter) token(value string) {
	if w.err == nil {
		var n int
		n, w.err = io.WriteString(w.writer, value)
		if w.err == nil && n != len(value) {
			w.err = io.ErrShortWrite
		}
	}
}

func (w *readModelDigestWriter) bytes(value []byte) {
	if w.err == nil {
		var n int
		n, w.err = w.writer.Write(value)
		if w.err == nil && n != len(value) {
			w.err = io.ErrShortWrite
		}
	}
}

func (w *readModelDigestWriter) text(value string) {
	if w.err != nil {
		return
	}
	if !utf8.ValidString(value) {
		w.err = errors.New("invalid UTF-8 in read model digest input")
		return
	}
	// Encode only this scalar. Neither a complete Finding array nor a complete
	// inventory is ever passed to Marshal, including nested slice/map inputs.
	data, err := json.Marshal(value)
	if err != nil {
		w.err = err
		return
	}
	w.bytes(data)
}

func (w *readModelDigestWriter) value(v reflect.Value) {
	if w.err != nil {
		return
	}
	if !v.IsValid() {
		w.token("null")
		return
	}
	if v.Kind() == reflect.Ptr {
		if v.IsNil() {
			w.token("null")
		} else {
			w.value(v.Elem())
		}
		return
	}
	if v.Type() == digestTimeType {
		stamp := v.Interface().(time.Time)
		if w.canonical {
			stamp = stamp.UTC().Round(0)
		}
		data, err := stamp.MarshalJSON()
		if err != nil {
			w.err = errors.New("invalid timestamp in read model digest input")
			return
		}
		w.bytes(data)
		return
	}
	switch v.Kind() {
	case reflect.Bool:
		w.token(strconv.FormatBool(v.Bool()))
	case reflect.String:
		w.text(v.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		w.token(strconv.FormatInt(v.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		w.token(strconv.FormatUint(v.Uint(), 10))
	case reflect.Float32, reflect.Float64:
		if math.IsNaN(v.Float()) || math.IsInf(v.Float(), 0) {
			w.err = errors.New("non-finite number in read model digest input")
			return
		}
		w.token(strconv.FormatFloat(v.Float(), 'g', -1, v.Type().Bits()))
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() && !w.canonical {
			w.token("null")
			return
		}
		w.token("[")
		for i := 0; i < v.Len() && w.err == nil; i++ {
			if i != 0 {
				w.token(",")
			}
			w.value(v.Index(i))
		}
		w.token("]")
	case reflect.Map:
		if v.IsNil() && !w.canonical {
			w.token("null")
			return
		}
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		w.token("{")
		for i, key := range keys {
			if i != 0 {
				w.token(",")
			}
			w.text(key.String())
			w.token(":")
			w.value(v.MapIndex(key))
		}
		w.token("}")
	case reflect.Struct:
		w.token("{")
		t := v.Type()
		if fields, ok := readModelDigestFields.fields(t); ok {
			for i, name := range fields.names {
				if w.err != nil {
					break
				}
				if i != 0 {
					w.token(",")
				}
				w.bytes(name)
				w.token(":")
				w.value(v.Field(i))
			}
			w.token("}")
			return
		}
		// Over-budget types and invalid UTF-8 names use the original traversal.
		// In particular, an empty container of a type with an invalid field name
		// must not start failing before its field values are actually visited.
		for i := 0; i < t.NumField() && w.err == nil; i++ {
			if i != 0 {
				w.token(",")
			}
			field := t.Field(i)
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name == "" {
				name = field.Name
			}
			w.text(name)
			w.token(":")
			w.value(v.Field(i))
		}
		w.token("}")
	default:
		w.err = errors.New("unsupported value in read model digest input")
	}
}
