package agent

func childScript() (shell, body string) {
	return "cmd", "@echo ready\r\n@start /b ping -n 25 127.0.0.1\r\n@exit /b 0"
}
