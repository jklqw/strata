//go:build !linux

package runtime

func killExecTree(_, _ int) {}
