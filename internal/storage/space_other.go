//go:build !linux

package storage

func available(string) (string, Space, error) { return "", Space{Known: false}, nil }
