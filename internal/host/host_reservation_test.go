package host

import (
	"testing"

	"github.com/jklqw/strata/internal/config"
)

func TestEvalHostReservation(t *testing.T) {
	snap := Snapshot{MemoryTotalMB: 8192, CPUCores: 4, DiskTotalMB: 20480}

	okCfg := &config.Config{Host: config.HostConfig{ReserveMemMB: 1024, ReserveCPUMillis: 500, ReserveDiskMB: 2048}}
	if c := evalHostReservation(okCfg, snap); c.Status != StatusPass {
		t.Fatalf("expected StatusPass, got %+v", c)
	}

	badMem := &config.Config{Host: config.HostConfig{ReserveMemMB: 8192}}
	if c := evalHostReservation(badMem, snap); c.Status != StatusFail {
		t.Fatalf("expected StatusFail for reserve_mem_mb >= total, got %+v", c)
	}

	badCPU := &config.Config{Host: config.HostConfig{ReserveCPUMillis: 4000}}
	if c := evalHostReservation(badCPU, snap); c.Status != StatusFail {
		t.Fatalf("expected StatusFail for reserve_cpu_millis >= total, got %+v", c)
	}

	badDisk := &config.Config{Host: config.HostConfig{ReserveDiskMB: 20480}}
	if c := evalHostReservation(badDisk, snap); c.Status != StatusFail {
		t.Fatalf("expected StatusFail for reserve_disk_mb >= total, got %+v", c)
	}
}
