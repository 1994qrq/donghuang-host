package storage

import (
	"errors"
	"testing"
)

func TestReservationsShareFilesystemAndRelease(t *testing.T) {
	r := reservations{bytes: map[string]int64{}}
	sample := func(string) (string, Space, error) {
		return "disk", Space{Known: true, Available: SafetyMargin + 100}, nil
	}
	first, err := r.reserve("a", 60, sample)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.reserve("b", 50, sample); !errors.Is(err, ErrSpace) {
		t.Fatal("concurrent writer overcommitted disk", err)
	}
	second, err := r.reserve("b", 40, sample)
	if err != nil {
		t.Fatal(err)
	}
	first()
	first()
	second()
	if len(r.bytes) != 0 {
		t.Fatal("reservation leaked or double-released", r.bytes)
	}
	if _, err = r.reserve("a", -1, sample); err == nil {
		t.Fatal("negative reservation")
	}
	if _, err = r.reserve("a", 101, sample); !errors.Is(err, ErrSpace) {
		t.Fatal(err)
	}
}

func TestSpaceUnknownIsDistinctFromFailedMeasurement(t *testing.T) {
	r := reservations{bytes: map[string]int64{}}
	release, err := r.reserve("unused", 50, func(string) (string, Space, error) { return "", Space{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	release()
	if _, err = r.reserve("unused", 50, func(string) (string, Space, error) { return "", Space{}, errors.New("denied") }); err == nil {
		t.Fatal("measurement error hidden")
	}
}
