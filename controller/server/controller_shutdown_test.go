package server

import (
	"errors"
	"testing"

	"github.com/hanzozt/zt/v2/controller/model"
)

func TestDefaultAdminShutdown(t *testing.T) {
	done := make(chan struct{})
	_, active := checkDefaultAdmin(done, func() (*model.Identity, error) {
		close(done)
		return nil, errors.New("database not open")
	})
	if active {
		t.Fatal("shutdown raced the read")
	}
	_, active = checkDefaultAdmin(done, func() (*model.Identity, error) {
		t.Fatal("read after shutdown")
		return nil, nil
	})
	if active {
		t.Fatal("already stopped")
	}
}

func TestDefaultAdminRunning(t *testing.T) {
	for _, want := range []*model.Identity{nil, {}} {
		got, active := checkDefaultAdmin(make(chan struct{}), func() (*model.Identity, error) { return want, nil })
		if !active || got != want {
			t.Fatal("live result lost")
		}
	}
}

func TestDefaultAdminLiveReadErrorStillPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("live read error ignored")
		}
	}()
	checkDefaultAdmin(make(chan struct{}), func() (*model.Identity, error) { return nil, errors.New("database not open") })
}
