//go:build !windows

package main

import "errors"

const startCommand = "start-service"

// On Linux and macOS the service manager starts the agent again by itself.
func startServiceCmd(string) error { return errors.New("only on Windows") }

func removeStartTask() {}
