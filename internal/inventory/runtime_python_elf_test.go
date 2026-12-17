package inventory

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func pythonELFFixture(class byte, order binary.ByteOrder) []byte {
	b := make([]byte, 2048)
	copy(b, []byte("\x7fELF"))
	b[4], b[5], b[6] = class, 1, 1
	if order == binary.BigEndian {
		b[5] = 2
	}
	order.PutUint16(b[16:], 3)
	order.PutUint32(b[20:], 1)
	entry, word, symbol := 64, 8, 24
	if class == 1 {
		order.PutUint16(b[40:], 52)
		entry, word, symbol = 40, 4, 16
		order.PutUint32(b[32:], 1024)
		order.PutUint16(b[46:], uint16(entry))
		order.PutUint16(b[48:], 6)
	} else {
		order.PutUint16(b[52:], 64)
		order.PutUint64(b[40:], 1024)
		order.PutUint16(b[58:], uint16(entry))
		order.PutUint16(b[60:], 6)
	}
	section := func(index int, typ uint32, flags, addr, offset, size, entsize uint64, link uint32) {
		h := b[1024+index*entry:]
		order.PutUint32(h[4:], typ)
		if class == 1 {
			order.PutUint32(h[8:], uint32(flags))
			order.PutUint32(h[12:], uint32(addr))
			order.PutUint32(h[16:], uint32(offset))
			order.PutUint32(h[20:], uint32(size))
			order.PutUint32(h[24:], link)
			order.PutUint32(h[36:], uint32(entsize))
		} else {
			order.PutUint64(h[8:], flags)
			order.PutUint64(h[16:], addr)
			order.PutUint64(h[24:], offset)
			order.PutUint64(h[32:], size)
			order.PutUint32(h[40:], link)
			order.PutUint64(h[56:], entsize)
		}
	}
	section(1, 1, 2, 0x1000, 128, 16, 0, 0)
	section(2, 3, 0, 0, 160, 12, 0, 0)
	section(3, 2, 0, 0, 256, uint64(symbol*2), uint64(symbol), 2)
	section(4, 11, 0, 0, 512, uint64(symbol*2), uint64(symbol), 2)
	section(5, 4, 0, 0, 768, uint64(word*3), uint64(word*3), 0)
	copy(b[160:], []byte("\x00Py_Version\x00"))
	for _, offset := range []int{256 + symbol, 512 + symbol} {
		s := b[offset:]
		order.PutUint32(s, 1)
		if class == 1 {
			order.PutUint32(s[4:], 0x1000)
			order.PutUint32(s[8:], 4)
			s[12] = 0x11
			order.PutUint16(s[14:], 1)
		} else {
			s[4] = 0x11
			order.PutUint16(s[6:], 1)
			order.PutUint64(s[8:], 0x1000)
			order.PutUint64(s[16:], 8)
		}
	}
	if word == 4 {
		order.PutUint32(b[128:], 0x030c0af0)
		order.PutUint32(b[768:], 0x2000)
	} else {
		order.PutUint64(b[128:], 0x030c0af0)
		order.PutUint64(b[768:], 0x2000)
	}
	return b
}

func TestPythonELFVersionUsesDefinedABIObjectAcrossWidthsAndByteOrders(t *testing.T) {
	for _, class := range []byte{1, 2} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			b := pythonELFFixture(class, order)
			v, err := readPythonELFVersion(bytes.NewReader(b), int64(len(b)))
			if err != nil || v.Version != "3.12.10" || !v.Final {
				t.Fatal(class, order, v, err)
			}
		}
	}
}

func TestPythonELFRejectsUnsupportedOrConflictingEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]byte)
		want   error
	}{
		{"no_sections", func(b []byte) { binary.LittleEndian.PutUint16(b[60:], 0) }, errRuntimeELFSectionsUnavailable},
		{"too_many_sections", func(b []byte) { binary.LittleEndian.PutUint16(b[60:], 65535) }, errRuntimeELFBudget},
		{"header_offset_overflow", func(b []byte) { binary.LittleEndian.PutUint64(b[40:], ^uint64(0)-1) }, errRuntimeELFInvalid},
		{"undefined", func(b []byte) {
			binary.LittleEndian.PutUint16(b[256+24+6:], 0)
			binary.LittleEndian.PutUint16(b[512+24+6:], 0)
		}, errRuntimeSymbolImported},
		{"not_object", func(b []byte) { b[256+24+4] = 0x12 }, errRuntimeELFInvalid},
		{"wrong_word_size", func(b []byte) { binary.LittleEndian.PutUint64(b[256+24+16:], 4) }, errRuntimeELFInvalid},
		{"non_allocated", func(b []byte) { binary.LittleEndian.PutUint64(b[1024+64+8:], 0) }, errRuntimeELFInvalid},
		{"nobits", func(b []byte) { binary.LittleEndian.PutUint32(b[1024+64+4:], 8) }, errRuntimeSymbolNotFileBacked},
		{"absolute", func(b []byte) { binary.LittleEndian.PutUint16(b[256+24+6:], 0xfff1) }, errRuntimeSymbolNotFileBacked},
		{"common", func(b []byte) { binary.LittleEndian.PutUint16(b[256+24+6:], 0xfff2) }, errRuntimeSymbolNotFileBacked},
		{"compressed_symbols", func(b []byte) { binary.LittleEndian.PutUint64(b[1024+3*64+8:], 0x800) }, errRuntimeELFInvalid},
		{"compressed_strings", func(b []byte) { binary.LittleEndian.PutUint64(b[1024+2*64+8:], 0x800) }, errRuntimeELFInvalid},
		{"relocation", func(b []byte) { binary.LittleEndian.PutUint64(b[768:], 0x1000) }, errRuntimeELFInvalid},
		{"conflict", func(b []byte) {
			binary.LittleEndian.PutUint64(b[512+24+8:], 0x1008)
			binary.LittleEndian.PutUint64(b[136:], 0x030d00f0)
		}, errRuntimeSymbolConflict},
		{"symbol_outside_section", func(b []byte) { binary.LittleEndian.PutUint64(b[256+24+8:], 0x100f) }, errRuntimeELFInvalid},
		{"unsupported_series", func(b []byte) { binary.LittleEndian.PutUint64(b[128:], 0x030a00f0) }, errRuntimeELFInvalid},
		{"reserved_upper_bits", func(b []byte) { binary.LittleEndian.PutUint64(b[128:], 0x1030c0af0) }, errRuntimeELFInvalid},
		{"malformed_level", func(b []byte) { binary.LittleEndian.PutUint64(b[128:], 0x030c0ad0) }, errRuntimeELFInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := pythonELFFixture(2, binary.LittleEndian)
			tc.change(b)
			_, err := readPythonELFVersion(bytes.NewReader(b), int64(len(b)))
			if !errors.Is(err, tc.want) {
				t.Fatal(err, tc.want)
			}
		})
	}
}

func TestPythonELFPrereleaseIsNotFinal(t *testing.T) {
	for value, want := range map[uint64]string{0x030d00a1: "3.13.0a1", 0x030d00b2: "3.13.0b2", 0x030d00c3: "3.13.0rc3"} {
		b := pythonELFFixture(2, binary.LittleEndian)
		binary.LittleEndian.PutUint64(b[128:], value)
		v, err := readPythonELFVersion(bytes.NewReader(b), int64(len(b)))
		if err != nil || v.Final || v.Version != want {
			t.Fatal(v, err)
		}
	}
}

type observedRuntimeReadAt struct {
	r          io.ReaderAt
	total, max int
}

func (r *observedRuntimeReadAt) ReadAt(b []byte, offset int64) (int, error) {
	r.total += len(b)
	r.max = max(r.max, len(b))
	return r.r.ReadAt(b, offset)
}

func TestPythonELFMetadataBoundsDoNotAllocateFromUntrustedSizes(t *testing.T) {
	b := pythonELFFixture(2, binary.LittleEndian)
	binary.LittleEndian.PutUint64(b[1024+2*64+32:], 9<<20)
	r := &observedRuntimeReadAt{r: bytes.NewReader(b)}
	_, err := readPythonELFVersion(r, 16<<20)
	if !errors.Is(err, errRuntimeELFBudget) || r.max > 64*1024+64 || r.total > 4096 {
		t.Fatal(err, r.total, r.max)
	}
}

func TestPythonELFDuplicateNamesCannotHideAConflictingDefinition(t *testing.T) {
	b := pythonELFFixture(2, binary.LittleEndian)
	copy(b[160:], []byte("\x00Py_Version\x00Py_Version\x00"))
	binary.LittleEndian.PutUint64(b[1024+2*64+32:], 23)
	binary.LittleEndian.PutUint32(b[512+24:], 12)
	binary.LittleEndian.PutUint64(b[512+24+8:], 0x1008)
	binary.LittleEndian.PutUint64(b[136:], 0x030d00f0)
	if _, err := readPythonELFVersion(bytes.NewReader(b), int64(len(b))); !errors.Is(err, errRuntimeSymbolConflict) {
		t.Fatal("duplicate string-table name hid conflict", err)
	}
}

func TestPythonELFStringTableSuffixOffsetsAreValidNames(t *testing.T) {
	b := pythonELFFixture(2, binary.LittleEndian)
	copy(b[160:], []byte("\x00_Py_Version\x00"))
	binary.LittleEndian.PutUint64(b[1024+2*64+32:], 13)
	binary.LittleEndian.PutUint32(b[256+24:], 2)
	binary.LittleEndian.PutUint32(b[512+24:], 2)
	v, err := readPythonELFVersion(bytes.NewReader(b), int64(len(b)))
	if err != nil || v.Version != "3.12.10" {
		t.Fatal("valid suffix-shared symbol was lost", v, err)
	}
}

func FuzzPythonELFMetadata(f *testing.F) {
	f.Add(pythonELFFixture(1, binary.LittleEndian))
	f.Add(pythonELFFixture(2, binary.BigEndian))
	f.Add([]byte("not an executable"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip("fuzz seed size budget")
		}
		reader := &observedRuntimeReadAt{r: bytes.NewReader(data)}
		value, err := readPythonELFVersion(reader, int64(len(data)))
		if err == nil && value.Version == "" {
			t.Fatal("empty success")
		}
		if reader.total > 16<<20 || reader.max > 64*1024+64 {
			t.Fatal("parser exceeded metadata bounds", reader.total, reader.max)
		}
	})
}

func TestPythonELFRELRRejectsDirectAndBitmapWritesAcrossABIs(t *testing.T) {
	for _, class := range []byte{1, 2} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			for _, scenario := range []string{"direct", "bitmap", "unrelated", "unbased", "unsupported", "misaligned", "overflow_direct", "overflow_bitmap"} {
				b := pythonELFFixture(class, order)
				word, entry := 4, 40
				if class == 2 {
					word, entry = 8, 64
				}
				section := b[1024+5*entry:]
				order.PutUint32(section[4:], 19)
				if class == 1 {
					order.PutUint32(section[20:], uint32(word*2))
					order.PutUint32(section[36:], uint32(word))
				} else {
					order.PutUint64(section[32:], uint64(word*2))
					order.PutUint64(section[56:], uint64(word))
				}
				first, second := uint64(0x1000), uint64(1)
				maximum := ^uint64(0)
				if word == 4 {
					maximum = 1<<32 - 1
				}
				switch scenario {
				case "bitmap":
					first, second = 0x1000-uint64(word), 3
				case "unrelated":
					first, second = 0x2000, 7
				case "unbased":
					first = 3
				case "unsupported":
					order.PutUint32(section[4:], 0x40000014)
				case "misaligned":
					first = 0x2002
				case "overflow_direct":
					first = maximum - uint64(word) + 1
				case "overflow_bitmap":
					first = maximum - 2*uint64(word) + 1
				}
				if word == 4 {
					order.PutUint32(b[768:], uint32(first))
					order.PutUint32(b[768+word:], uint32(second))
				} else {
					order.PutUint64(b[768:], first)
					order.PutUint64(b[768+word:], second)
				}
				value, err := readPythonELFVersion(bytes.NewReader(b), int64(len(b)))
				want := errRuntimeELFInvalid
				if scenario == "unrelated" {
					want = nil
				}
				if scenario == "unsupported" {
					want = errRuntimeELFRelocationUnsupported
				}
				if !errors.Is(err, want) || err == nil && value.Version != "3.12.10" {
					t.Fatal(class, order, scenario, value, err, want)
				}
			}
		}
	}
}

func TestPythonELFPackedRelocationsHaveDecodedWorkBudget(t *testing.T) {
	b := append(pythonELFFixture(2, binary.LittleEndian), make([]byte, 8*5001)...)
	section := b[1024+5*64:]
	binary.LittleEndian.PutUint32(section[4:], 19)
	binary.LittleEndian.PutUint64(section[24:], 2048)
	binary.LittleEndian.PutUint64(section[32:], 8*5001)
	binary.LittleEndian.PutUint64(section[56:], 8)
	binary.LittleEndian.PutUint64(b[2048:], 0x2000)
	for i := 1; i <= 5000; i++ {
		binary.LittleEndian.PutUint64(b[2048+8*i:], ^uint64(0))
	}
	if _, err := readPythonELFVersion(bytes.NewReader(b), int64(len(b))); !errors.Is(err, errRuntimeELFBudget) {
		t.Fatal("packed relocation expansion was unbounded", err)
	}
}

type fullEOFRuntimeReaderAt struct{ io.ReaderAt }

func (r fullEOFRuntimeReaderAt) ReadAt(b []byte, off int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(b, off)
	if n == len(b) {
		return n, io.EOF
	}
	return n, err
}
func TestPythonELFAllowsFullReadWithEOF(t *testing.T) {
	b := pythonELFFixture(2, binary.LittleEndian)
	v, err := readPythonELFVersion(fullEOFRuntimeReaderAt{bytes.NewReader(b)}, int64(len(b)))
	if err != nil || v.Version != "3.12.10" {
		t.Fatal(v, err)
	}
}

func TestPythonELFDefinitionWinsOverAnImportedReference(t *testing.T) {
	b := pythonELFFixture(2, binary.LittleEndian)
	binary.LittleEndian.PutUint16(b[256+24+6:], 0)
	v, err := readPythonELFVersion(bytes.NewReader(b), int64(len(b)))
	if err != nil || v.Version != "3.12.10" {
		t.Fatal(v, err)
	}
}
