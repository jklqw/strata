//go:build windows

package main

import "os"

func notifyWindowResize(chan<- os.Signal) func() {
	return func() {}
}
