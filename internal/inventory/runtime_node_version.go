package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"donghuang/internal/workload"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
)

var nodeReleaseMarker = regexp.MustCompile(`\x00https://nodejs\.org/download/release/v([0-9][A-Za-z0-9.+-]{0,47})/node-v([0-9][A-Za-z0-9.+-]{0,47}?)(-headers)?\.tar\.gz`)
var nodeReleasePrefix = []byte("https://nodejs.org/download/release/v")
var nodeFinalVersion = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}$`)
var errNodeReleaseMarkers = errors.New("node source and headers release markers unavailable")
var errNodeDevelopmentVersion = errors.New("node release markers are not a final version")
var errRuntimeBinarySizeBudget = errors.New("runtime binary size verification budget exceeded")

// Both null-terminated Release metadata URLs must agree. Generic vX.Y.Z strings
// (V8, OpenSSL, embedded documentation, etc.) are never version evidence. These
// local markers are only hints until node_version.h corroborates them; they do
// not authenticate an official build or prove absence of local patches.
func streamNodeVersion(ctx context.Context, r io.Reader) (sum, version string, total int64, err error) {
	if err = ctx.Err(); err != nil {
		return
	}
	header := make([]byte, 4)
	var n int
	n, err = io.ReadFull(r, header)
	total = int64(n)
	if err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = errRuntimeELFInvalid
		}
		return
	}
	if !bytes.Equal(header, []byte("\x7fELF")) {
		err = errRuntimeELFInvalid
		return
	}
	h := sha256.New()
	h.Write(header)
	buf := make([]byte, 64*1024+256)
	carry := 0
	seenSource, seenHeaders := false, false
	nextCheckpoint := int64(0)
	for {
		if total >= nextCheckpoint {
			if err = workload.Checkpoint(ctx, "分块核验 Node 运行文件"); err != nil {
				return
			}
			nextCheckpoint = total + 1<<20
		}
		if err = ctx.Err(); err != nil {
			return
		}
		n, err = r.Read(buf[carry : carry+64*1024])
		if n > 0 {
			total += int64(n)
			if total > 128<<20 {
				err = errRuntimeBinarySizeBudget
				return
			}
			h.Write(buf[carry : carry+n])
			window := buf[:carry+n]
			for searchAt := 0; searchAt < len(window); {
				at := bytes.Index(window[searchAt:], nodeReleasePrefix)
				if at < 0 {
					break
				}
				at += searchAt
				searchAt = at + len(nodeReleasePrefix)
				if at == 0 || window[at-1] != 0 {
					continue
				}
				// Avoid invoking the regexp at every NUL in sparse binaries. A
				// bounded candidate window is enough for the longest marker.
				candidate := window[at-1 : min(len(window), at+200)]
				match := nodeReleaseMarker.FindSubmatchIndex(candidate)
				// Do not consume the terminating NUL: adjacent C strings share it
				// as the next string's leading boundary.
				if match == nil || match[0] != 0 || match[1] >= len(candidate) || candidate[match[1]] != 0 {
					continue
				}
				a, b := string(candidate[match[2]:match[3]]), string(candidate[match[4]:match[5]])
				if a != b {
					err = errRuntimeSymbolConflict
					return
				}
				if !nodeFinalVersion.MatchString(a) {
					err = errNodeDevelopmentVersion
					return
				}
				if version != "" && version != a {
					err = errRuntimeSymbolConflict
					return
				}
				version = a
				if match[6] >= 0 {
					seenHeaders = true
				} else {
					seenSource = true
				}
			}
			end := carry + n
			carry = min(256, end)
			copy(buf, buf[end-carry:end])
		}
		if err == io.EOF {
			err = nil
			if !seenSource || !seenHeaders {
				err = errNodeReleaseMarkers
				return
			}
			sum = hex.EncodeToString(h.Sum(nil))
			return
		}
		if err != nil {
			return
		}
	}
}
