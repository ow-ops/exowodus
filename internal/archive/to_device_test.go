package archive

import (
	"errors"
	"reflect"
	"testing"
)

func toDeviceKeys(t *testing.T, a *Archive, s *Server) []string {
	t.Helper()
	var keys []string
	for m, err := range a.ToDeviceIter(s) {
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, m.Key)
	}
	return keys
}

func TestToDeviceFileAndLegacyField(t *testing.T) {
	a, err := Create(t.TempDir(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	legacy := &Server{ToDevice: []ToDevice{{Key: "old"}}}
	if got := toDeviceKeys(t, a, legacy); !reflect.DeepEqual(got, []string{"old"}) || legacy.ToDeviceCount() != 1 {
		t.Fatalf("legacy keys=%v", got)
	}
	count, err := a.WriteToDevice(func(yield func(ToDevice, error) bool) {
		_ = yield(ToDevice{Key: "a"}, nil) && yield(ToDevice{Key: "b"}, nil)
	})
	if err != nil || count != 2 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	failure := errors.New("read failed")
	if _, err := a.WriteToDevice(func(yield func(ToDevice, error) bool) {
		_ = yield(ToDevice{Key: "c"}, nil) && yield(ToDevice{}, failure)
	}); !errors.Is(err, failure) {
		t.Fatalf("err=%v", err)
	}
	if got := toDeviceKeys(t, a, &Server{ToDeviceMessages: count}); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("failed write replaced messages: %v", got)
	}
}
