package hostagent

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"unicode/utf8"
)

// Only compiled field names are retained, never snapshot values. Explicit type,
// field, and encoded-byte caps also bound dynamically constructed test types.
const (
	digestFieldTypeLimit  = 128
	digestFieldCountLimit = 8192
	digestFieldByteLimit  = 512 << 10
)

type digestFieldMetadata struct {
	// names is published once and never changed or returned to API callers.
	names [][]byte
}

type digestFieldCache struct {
	entries                       sync.Map
	mu                            sync.Mutex
	types, count, bytes           int
	maxTypes, maxFields, maxBytes int
}

var readModelDigestFields = digestFieldCache{
	maxTypes:  digestFieldTypeLimit,
	maxFields: digestFieldCountLimit,
	maxBytes:  digestFieldByteLimit,
}

func (c *digestFieldCache) fields(t reflect.Type) (*digestFieldMetadata, bool) {
	if value, ok := c.entries.Load(t); ok {
		return value.(*digestFieldMetadata), true
	}
	if t.Kind() != reflect.Struct || t.NumField() > c.maxFields {
		return nil, false
	}
	// Serialize only misses and admission; normal reads need no mutex. Building
	// under this lock avoids duplicate allocations when a type first appears.
	c.mu.Lock()
	defer c.mu.Unlock()
	if value, ok := c.entries.Load(t); ok {
		return value.(*digestFieldMetadata), true
	}
	if c.types >= c.maxTypes || c.count+t.NumField() > c.maxFields {
		return nil, false
	}
	entry := &digestFieldMetadata{names: make([][]byte, t.NumField())}
	size := 0
	for i := range entry.names {
		field := t.Field(i)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "" {
			name = field.Name
		}
		if !utf8.ValidString(name) || len(name) > c.maxBytes-c.bytes-size {
			return nil, false
		}
		encoded, err := json.Marshal(name)
		if err != nil || len(encoded) > c.maxBytes-c.bytes-size {
			return nil, false
		}
		entry.names[i] = encoded
		size += len(encoded)
	}
	c.types++
	c.count += len(entry.names)
	c.bytes += size
	c.entries.Store(t, entry)
	return entry, true
}
