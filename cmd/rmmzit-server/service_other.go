//go:build !windows

package main

func runWindowsService() error {
	return run()
}
