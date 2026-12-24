//go:build !windows

package agent

func childScript() (shell, body string) { return "sh", "echo ready; sleep 25 &\nexit 0" }
