//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func notifyWindowResize(ch chan<- os.Signal) func() {
	signal.Notify(ch, syscall.SIGWINCH)
	return func() {
		signal.Stop(ch)
	}
}
