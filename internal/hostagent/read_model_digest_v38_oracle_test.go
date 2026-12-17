package hostagent

// Frozen v0.1.38 digest implementation: independent byte-stream oracle for v39.
// Keep value, schema, and scalar encoders independent from optimized production code.

import (
	"crypto/sha256"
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
func v38ReadModelExactDigest(value any) (string, error) {
	return v38ReadModelDigest(value, false)
}

func v38ReadModelCanonicalDigest(value any) (string, error) {
	return v38ReadModelDigest(value, true)
}

func v38ReadModelDigest(value any, canonical bool) (string, error) {
	h := sha256.New()
	if canonical {
		_, _ = io.WriteString(h, "donghuang-read-basis/v1\n")
	} else {
		_, _ = io.WriteString(h, "donghuang-read-exact/v1\n")
	}
	if err := writeV38ReadModelDigestValue(h, value, canonical); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var (
	v38DigestTimeType = reflect.TypeOf(time.Time{})
	v38DigestJSONType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	v38DigestTextType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	v38DigestSchemas  sync.Map // only compiled Go types; never keyed by host data
)

type v38DigestSchemaResult struct {
	err error
	id  string
}

func validateV38ReadModelDigestType(t reflect.Type) error {
	if t == nil {
		return nil
	}
	if previous, ok := v38DigestSchemas.Load(t); ok {
		return previous.(v38DigestSchemaResult).err
	}
	err := checkV38ReadModelDigestType(t, map[reflect.Type]bool{}, 0)
	result := v38DigestSchemaResult{err: err}
	if err == nil {
		h := sha256.New()
		writer := v38ReadModelDigestWriter{writer: h}
		writer.schema(t)
		result.err = writer.err
		result.id = hex.EncodeToString(h.Sum(nil))
	}
	v38DigestSchemas.Store(t, result)
	return result.err
}

func checkV38ReadModelDigestType(t reflect.Type, visiting map[reflect.Type]bool, depth int) error {
	if depth > 64 {
		return errors.New("read model digest schema is too deeply nested")
	}
	if t == v38DigestTimeType {
		return nil // the only explicitly registered custom JSON representation
	}
	if visiting[t] {
		return fmt.Errorf("recursive read model digest type %s is unsupported", t)
	}
	visiting[t] = true
	defer delete(visiting, t)
	if t.Kind() == reflect.Ptr {
		return checkV38ReadModelDigestType(t.Elem(), visiting, depth+1)
	}
	if t.Implements(v38DigestJSONType) || reflect.PointerTo(t).Implements(v38DigestJSONType) ||
		t.Implements(v38DigestTextType) || reflect.PointerTo(t).Implements(v38DigestTextType) {
		return fmt.Errorf("unregistered custom marshaler in read model digest type %s", t)
	}
	switch t.Kind() {
	case reflect.Bool, reflect.String, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return nil
	case reflect.Slice, reflect.Array:
		return checkV38ReadModelDigestType(t.Elem(), visiting, depth+1)
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return fmt.Errorf("non-string map key in read model digest type %s", t)
		}
		if err := checkV38ReadModelDigestType(t.Key(), visiting, depth+1); err != nil {
			return err
		}
		return checkV38ReadModelDigestType(t.Elem(), visiting, depth+1)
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
			if err := checkV38ReadModelDigestType(field.Type, visiting, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported read model digest type %s", t)
	}
}

func writeV38ReadModelDigestValue(w io.Writer, value any, canonical bool) error {
	t := reflect.TypeOf(value)
	if err := validateV38ReadModelDigestType(t); err != nil {
		return err
	}
	writer := v38ReadModelDigestWriter{writer: w, canonical: canonical}
	// Schema changes, including JSON tags that affect transport bytes, cannot
	// silently reuse a previous value digest. This is tiny and cached by type.
	if t != nil {
		result, _ := v38DigestSchemas.Load(t)
		writer.token(result.(v38DigestSchemaResult).id)
		writer.token("\n")
	}
	writer.value(reflect.ValueOf(value))
	return writer.err
}

func (w *v38ReadModelDigestWriter) schema(t reflect.Type) {
	if t == v38DigestTimeType {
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

type v38ReadModelDigestWriter struct {
	writer    io.Writer
	canonical bool
	err       error
}

func (w *v38ReadModelDigestWriter) token(value string) {
	if w.err == nil {
		var n int
		n, w.err = io.WriteString(w.writer, value)
		if w.err == nil && n != len(value) {
			w.err = io.ErrShortWrite
		}
	}
}

func (w *v38ReadModelDigestWriter) bytes(value []byte) {
	if w.err == nil {
		var n int
		n, w.err = w.writer.Write(value)
		if w.err == nil && n != len(value) {
			w.err = io.ErrShortWrite
		}
	}
}

func (w *v38ReadModelDigestWriter) text(value string) {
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

func (w *v38ReadModelDigestWriter) value(v reflect.Value) {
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
	if v.Type() == v38DigestTimeType {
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
