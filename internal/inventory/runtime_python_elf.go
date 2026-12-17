package inventory

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

var (
	errRuntimeSymbolAbsent             = errors.New("runtime version symbol unavailable")
	errRuntimeSymbolImported           = errors.New("runtime version symbol is imported, not defined here")
	errRuntimeELFSectionsUnavailable   = errors.New("runtime ELF section table unavailable or uses unsupported extended numbering")
	errRuntimeSymbolNotFileBacked      = errors.New("runtime version symbol has no file-backed initial value")
	errRuntimeELFRelocationUnsupported = errors.New("runtime ELF packed relocation format is unsupported")
	errRuntimeSymbolConflict           = errors.New("runtime version symbol conflict")
	errRuntimeELFInvalid               = errors.New("runtime ELF evidence invalid")
	errRuntimeELFBudget                = errors.New("runtime ELF metadata read budget exceeded")
)

type pythonELFVersion struct {
	Version string
	Final   bool
}

type runtimeELFSection struct {
	typ                                uint32
	flags, addr, offset, size, entsize uint64
	link                               uint32
}

// This parser never executes an interpreter and does not load arbitrary-sized
// section/symbol arrays. The caller pins the file, counts these ReadAt bytes in
// the shared collection budget and verifies its generation after hashing and
// parsing. A numeric ABI value is only a hint until same-view PY_VERSION agrees.
// This is a section-table view, not a live-memory or PT_DYNAMIC-only relocation
// verifier; it never grants a corroborated runtime verdict on its own.
type runtimeELFReader struct {
	r           io.ReaderAt
	size        uint64
	remaining   uint64
	order       binary.ByteOrder
	word        uint64
	sections    []runtimeELFSection
	relocations uint64
}

func (e *runtimeELFReader) read(offset uint64, data []byte) error {
	n := uint64(len(data))
	if offset > e.size || n > e.size-offset {
		return errRuntimeELFInvalid
	}
	if n > e.remaining {
		return errRuntimeELFBudget
	}
	e.remaining -= n
	got, err := e.r.ReadAt(data, int64(offset))
	if got != len(data) {
		if err != nil {
			return err
		}
		return io.ErrUnexpectedEOF
	}
	if err == io.EOF {
		return nil
	}
	return err
}

func openRuntimeELF(r io.ReaderAt, size int64) (*runtimeELFReader, error) {
	if size < 64 || size > 128<<20 {
		return nil, errRuntimeELFInvalid
	}
	e := &runtimeELFReader{r: r, size: uint64(size), remaining: 16 << 20}
	header := make([]byte, 64)
	if err := e.read(0, header); err != nil {
		return nil, err
	}
	if !bytes.Equal(header[:4], []byte("\x7fELF")) || header[6] != 1 {
		return nil, errRuntimeELFInvalid
	}
	switch header[5] {
	case 1:
		e.order = binary.LittleEndian
	case 2:
		e.order = binary.BigEndian
	default:
		return nil, errRuntimeELFInvalid
	}
	if typ := e.order.Uint16(header[16:18]); typ != 2 && typ != 3 {
		return nil, errRuntimeELFInvalid
	}
	if e.order.Uint32(header[20:24]) != 1 {
		return nil, errRuntimeELFInvalid
	}
	var offset uint64
	var count, entry uint16
	switch header[4] {
	case 1:
		if e.order.Uint16(header[40:42]) != 52 {
			return nil, errRuntimeELFInvalid
		}
		e.word = 4
		offset = uint64(e.order.Uint32(header[32:36]))
		entry = e.order.Uint16(header[46:48])
		count = e.order.Uint16(header[48:50])
		if entry != 40 {
			return nil, errRuntimeELFInvalid
		}
	case 2:
		if e.order.Uint16(header[52:54]) != 64 {
			return nil, errRuntimeELFInvalid
		}
		e.word = 8
		offset = e.order.Uint64(header[40:48])
		entry = e.order.Uint16(header[58:60])
		count = e.order.Uint16(header[60:62])
		if entry != 64 {
			return nil, errRuntimeELFInvalid
		}
	default:
		return nil, errRuntimeELFInvalid
	}
	// Extended section counts and stripped section tables are visible gaps, not
	// an invitation to follow unbounded pointers through PT_DYNAMIC.
	if count == 0 || offset == 0 {
		return nil, errRuntimeELFSectionsUnavailable
	}
	if count > 4096 {
		return nil, errRuntimeELFBudget
	}
	if offset > e.size || uint64(entry)*uint64(count) > e.size-offset {
		return nil, errRuntimeELFInvalid
	}
	buf := make([]byte, entry)
	for i := uint16(0); i < count; i++ {
		if err := e.read(offset+uint64(i)*uint64(entry), buf); err != nil {
			return nil, err
		}
		s := runtimeELFSection{typ: e.order.Uint32(buf[4:8])}
		if e.word == 4 {
			s.flags = uint64(e.order.Uint32(buf[8:12]))
			s.addr = uint64(e.order.Uint32(buf[12:16]))
			s.offset = uint64(e.order.Uint32(buf[16:20]))
			s.size = uint64(e.order.Uint32(buf[20:24]))
			s.link = e.order.Uint32(buf[24:28])
			s.entsize = uint64(e.order.Uint32(buf[36:40]))
		} else {
			s.flags = e.order.Uint64(buf[8:16])
			s.addr = e.order.Uint64(buf[16:24])
			s.offset = e.order.Uint64(buf[24:32])
			s.size = e.order.Uint64(buf[32:40])
			s.link = e.order.Uint32(buf[40:44])
			s.entsize = e.order.Uint64(buf[56:64])
		}
		if s.typ != 8 && (s.offset > e.size || s.size > e.size-s.offset) {
			return nil, errRuntimeELFInvalid
		}
		e.sections = append(e.sections, s)
	}
	return e, nil
}

func (e *runtimeELFReader) versionNames(section runtimeELFSection) (map[uint32]bool, error) {
	if section.typ != 3 || section.flags&0x800 != 0 {
		return nil, errRuntimeELFInvalid
	}
	if section.size > 8<<20 {
		return nil, errRuntimeELFBudget
	}
	pattern := []byte("Py_Version\x00")
	buf := make([]byte, 64*1024+len(pattern))
	carry := 0
	names := map[uint32]bool{}
	for offset := uint64(0); offset < section.size; {
		n := int(min(uint64(64*1024), section.size-offset))
		if err := e.read(section.offset+offset, buf[carry:carry+n]); err != nil {
			return nil, err
		}
		window := buf[:carry+n]
		for start := 0; start < len(window); {
			pos := bytes.Index(window[start:], pattern)
			if pos < 0 {
				break
			}
			pos += start
			name := offset - uint64(carry) + uint64(pos)
			names[uint32(name)] = true
			if len(names) > 16 {
				return nil, errRuntimeELFBudget
			}
			start = pos + len(pattern) - 1
		}
		offset += uint64(n)
		carry = min(len(pattern)-1, len(window))
		copy(buf, window[len(window)-carry:])
	}
	return names, nil
}

type pythonSymbolDefinition struct{ address, value uint64 }

func (e *runtimeELFReader) pythonDefinitions() ([]pythonSymbolDefinition, error) {
	definitions := []pythonSymbolDefinition{}
	imported := false
	for _, s := range e.sections {
		if s.typ != 2 && s.typ != 11 {
			continue
		}
		entry := uint64(16)
		if e.word == 8 {
			entry = 24
		}
		if s.flags&0x800 != 0 || s.entsize != entry || s.size%entry != 0 || uint64(s.link) >= uint64(len(e.sections)) {
			return nil, errRuntimeELFInvalid
		}
		if s.size > 8<<20 {
			return nil, errRuntimeELFBudget
		}
		names, err := e.versionNames(e.sections[s.link])
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			continue
		}
		buf := make([]byte, entry*1024)
		for offset := uint64(0); offset < s.size; {
			n := min(uint64(len(buf)), s.size-offset)
			if err := e.read(s.offset+offset, buf[:n]); err != nil {
				return nil, err
			}
			for at := uint64(0); at < n; at += entry {
				b := buf[at : at+entry]
				if !names[e.order.Uint32(b[:4])] {
					continue
				}
				var value, size uint64
				var section uint16
				var info byte
				if e.word == 4 {
					value = uint64(e.order.Uint32(b[4:8]))
					size = uint64(e.order.Uint32(b[8:12]))
					info = b[12]
					section = e.order.Uint16(b[14:16])
				} else {
					info = b[4]
					section = e.order.Uint16(b[6:8])
					value = e.order.Uint64(b[8:16])
					size = e.order.Uint64(b[16:24])
				}
				if section == 0 {
					imported = true
					continue
				} // An imported symbol is not the core definition.
				if section == 0xfff1 || section == 0xfff2 {
					return nil, errRuntimeSymbolNotFileBacked
				}
				if info&15 != 1 || info>>4 != 1 && info>>4 != 2 || size != e.word || int(section) >= len(e.sections) {
					return nil, errRuntimeELFInvalid
				}
				dataSection := e.sections[section]
				if dataSection.typ == 8 {
					return nil, errRuntimeSymbolNotFileBacked
				}
				if dataSection.typ != 1 || dataSection.flags&2 == 0 || dataSection.flags&0x800 != 0 || value < dataSection.addr {
					return nil, errRuntimeELFInvalid
				}
				delta := value - dataSection.addr
				if delta > dataSection.size || e.word > dataSection.size-delta {
					return nil, errRuntimeELFInvalid
				}
				data := make([]byte, e.word)
				if err := e.read(dataSection.offset+delta, data); err != nil {
					return nil, err
				}
				version := uint64(e.order.Uint32(data))
				if e.word == 8 {
					version = e.order.Uint64(data)
				}
				definitions = append(definitions, pythonSymbolDefinition{address: value, value: version})
				if len(definitions) > 16 {
					return nil, errRuntimeELFBudget
				}
			}
			offset += n
		}
	}
	if len(definitions) == 0 && imported {
		return nil, errRuntimeSymbolImported
	}
	return definitions, nil
}

func (e *runtimeELFReader) rejectVersionRelocations(definitions []pythonSymbolDefinition) error {
	for _, s := range e.sections {
		switch s.typ {
		case 0x40000014, 0x60000001, 0x60000002, 0x6fffff00:
			return errRuntimeELFRelocationUnsupported
		case 19:
			if err := e.checkRELR(s, definitions); err != nil {
				return err
			}
			continue
		}
		if s.typ != 4 && s.typ != 9 {
			continue
		}
		entry := e.word * 2
		if s.typ == 4 {
			entry += e.word
		}
		if s.flags&0x800 != 0 || s.entsize != entry || s.size%entry != 0 {
			return errRuntimeELFInvalid
		}
		if s.size > 8<<20 {
			return errRuntimeELFBudget
		}
		buf := make([]byte, entry*1024)
		for offset := uint64(0); offset < s.size; {
			n := min(uint64(len(buf)), s.size-offset)
			if err := e.read(s.offset+offset, buf[:n]); err != nil {
				return err
			}
			for at := uint64(0); at < n; at += entry {
				address := uint64(e.order.Uint32(buf[at : at+4]))
				if e.word == 8 {
					address = e.order.Uint64(buf[at : at+8])
				}
				if err := e.checkRelocation(address, definitions); err != nil {
					return err
				}
			}
			offset += n
		}
	}
	return nil
}

func (e *runtimeELFReader) checkRelocation(address uint64, definitions []pythonSymbolDefinition) error {
	e.relocations++
	if e.relocations > 262144 {
		return errRuntimeELFBudget
	}
	for _, d := range definitions {
		if address >= d.address && address-d.address < e.word || address < d.address && d.address-address < e.word {
			return errRuntimeELFInvalid
		}
	}
	return nil
}

func (e *runtimeELFReader) checkRELR(s runtimeELFSection, definitions []pythonSymbolDefinition) error {
	if s.flags&0x800 != 0 || s.entsize != e.word || s.size%e.word != 0 {
		return errRuntimeELFInvalid
	}
	if s.size > 8<<20 {
		return errRuntimeELFBudget
	}
	maximum := ^uint64(0)
	if e.word == 4 {
		maximum = 1<<32 - 1
	}
	where := uint64(0)
	based := false
	buf := make([]byte, e.word*1024)
	for offset := uint64(0); offset < s.size; {
		n := min(uint64(len(buf)), s.size-offset)
		if err := e.read(s.offset+offset, buf[:n]); err != nil {
			return err
		}
		for at := uint64(0); at < n; at += e.word {
			entry := uint64(e.order.Uint32(buf[at : at+4]))
			if e.word == 8 {
				entry = e.order.Uint64(buf[at : at+8])
			}
			if entry&1 == 0 {
				if entry%e.word != 0 || entry > maximum-e.word {
					return errRuntimeELFInvalid
				}
				if err := e.checkRelocation(entry, definitions); err != nil {
					return err
				}
				where, based = entry+e.word, true
				continue
			}
			step := (8*e.word - 1) * e.word
			if !based || where > maximum-step {
				return errRuntimeELFInvalid
			}
			for bitmap := entry >> 1; bitmap != 0; bitmap &= bitmap - 1 {
				address := where + uint64(bits.TrailingZeros64(bitmap))*e.word
				if err := e.checkRelocation(address, definitions); err != nil {
					return err
				}
			}
			where += step
		}
		offset += n
	}
	return nil
}

func readPythonELFVersion(r io.ReaderAt, size int64) (pythonELFVersion, error) {
	var out pythonELFVersion
	e, err := openRuntimeELF(r, size)
	if err != nil {
		return out, err
	}
	definitions, err := e.pythonDefinitions()
	if err != nil {
		return out, err
	}
	if len(definitions) == 0 {
		return out, errRuntimeSymbolAbsent
	}
	value := definitions[0].value
	for _, definition := range definitions {
		if definition.value != value {
			return out, errRuntimeSymbolConflict
		}
	}
	if err := e.rejectVersionRelocations(definitions); err != nil {
		return out, err
	}
	major, minor, micro, level, serial := value>>24, value>>16&255, value>>8&255, value>>4&15, value&15
	if major != 3 || minor < 11 {
		return out, errRuntimeELFInvalid
	}
	out.Version = fmt.Sprintf("%d.%d.%d", major, minor, micro)
	switch level {
	case 15:
		if serial != 0 {
			return pythonELFVersion{}, errRuntimeELFInvalid
		}
		out.Final = true
	case 10:
		out.Version += fmt.Sprintf("a%d", serial)
	case 11:
		out.Version += fmt.Sprintf("b%d", serial)
	case 12:
		out.Version += fmt.Sprintf("rc%d", serial)
	default:
		return pythonELFVersion{}, errRuntimeELFInvalid
	}
	return out, nil
}
