package inventory

import (
	"bytes"
	"errors"
)

// Section-backed DT_NEEDED inspection uses the same bounded reader as the
// version parser. Unsupported stripped/extended layouts remain unknown.
func (e *runtimeELFReader) neededLibraries() ([]string, error) {
	out := []string{}
	dynamic := 0
	for _, s := range e.sections {
		if s.typ != 6 {
			continue
		}
		dynamic++
		if dynamic > 1 || s.size > 1<<20 || s.entsize != 2*e.word || s.size%s.entsize != 0 || int(s.link) >= len(e.sections) {
			return nil, errRuntimeELFInvalid
		}
		str := e.sections[s.link]
		if str.typ != 3 || str.size > 8<<20 {
			return nil, errRuntimeELFBudget
		}
		ended := false
		buf := make([]byte, s.entsize*512)
		for offset := uint64(0); offset < s.size && !ended; {
			n := min(uint64(len(buf)), s.size-offset)
			if err := e.read(s.offset+offset, buf[:n]); err != nil {
				return nil, err
			}
			for at := uint64(0); at < n; at += s.entsize {
				tag, value := uint64(e.order.Uint32(buf[at:])), uint64(e.order.Uint32(buf[at+e.word:]))
				if e.word == 8 {
					tag, value = e.order.Uint64(buf[at:]), e.order.Uint64(buf[at+e.word:])
				}
				if tag == 0 {
					ended = true
					break
				}
				if tag != 1 {
					continue
				}
				if value >= str.size || len(out) >= 64 {
					return nil, errRuntimeELFBudget
				}
				b := make([]byte, min(uint64(256), str.size-value))
				if err := e.read(str.offset+value, b); err != nil {
					return nil, err
				}
				end := bytes.IndexByte(b, 0)
				if end <= 0 {
					return nil, errRuntimeELFInvalid
				}
				out = append(out, string(b[:end]))
			}
			offset += n
		}
		if !ended {
			return nil, errors.New("unterminated ELF dynamic table")
		}
	}
	return out, nil
}
