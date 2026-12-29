# Windows Server Handover

## Goal

Add native Windows Server support for the RMMZit server, including:

- A Windows service entry point for `RMMZitServer`.
- A 64-bit server MSI for Windows Server.
- Release-build integration that publishes the server MSI.
- Setup and agent installation documentation in the README and built-in console guide.

## Work completed

### Windows server runtime

- Updated `cmd/rmmzit-server/main.go` so startup can use either normal process execution or Windows SCM service execution.
- Added `cmd/rmmzit-server/service_windows.go` for Windows service lifecycle handling.
- Added `cmd/rmmzit-server/service_other.go` so non-Windows builds continue to use the existing process startup path.
- The Windows service supports start, stop, shutdown, and interrogate requests.
- Stop and shutdown requests cancel the server context and wait up to 15 seconds for clean shutdown.

### Windows server MSI

- Added `packaging/windows/server.wxs`.
- Added `packaging/windows/build-server-msi.ps1`.
- The MSI installs the server into `C:\Program Files\RMMZit Server`.
- The service is installed as `RMMZitServer`, runs as `LocalSystem`, and starts automatically.
- Server data is under `C:\ProgramData\RMMZit`.
- The MSI requires a PostgreSQL connection URL through the public `RMMZITDB` property.
- The database URL is retained in `HKLM\SOFTWARE\MaxZit\RMMZit Server\Install\DatabaseURL` for upgrades.
- PostgreSQL is not installed or managed by the MSI.

Example unattended installation:

```powershell
msiexec /i rmmzit-server-x64.msi /qn RMMZITDB="postgres://rmmzit:PASSWORD@db-host:5432/rmmzit?sslmode=require"
```

### Release integration

- Updated `tools/release/build.sh` to build `rmmzit-server-$V-x64.msi`.
- The MSI is copied into the release directory and therefore included by the existing SHA-256 manifest flow.
- Updated `README.md` with Windows Server installation and supported-system information.

### Built-in guide

- Updated `internal/web/docs/en/install.html` with:
  - Windows Server as installation option 7.
  - PostgreSQL prerequisites.
  - MSI installation command.
  - Firewall, service, setup-token, start, stop, restart, and uninstall instructions.
- Updated `internal/web/docs/en/agents.html` with Windows Server agent verification and connectivity troubleshooting.
- Updated `internal/web/docs/en/start.html` to mention Windows Server installation.

## Verification performed

- Installed a portable Go 1.27.5 toolchain because Go was initially absent from the environment.
- Formatted the modified Go files.
- Cross-built `cmd/rmmzit-server` for `windows/amd64`; the build succeeded.
- Compiled the `internal/web` test package; compilation succeeded.
- Compiled the `internal/helper` test package; compilation succeeded.
- Ran `git diff --check`; it passed.

The following test executables could not be run under the host policy:

- `internal/helper` tests.
- `internal/web` documentation tests.

Both failures occurred because Windows denied execution of the Go-generated test executables, not because the test packages reported code failures.

## Work still to verify on a Windows Server host

1. Build the MSI with WiX 5.0.2:

```powershell
.\packaging\windows\build-server-msi.ps1 -Version 0.1.0
```

2. Install PostgreSQL and create the RMMZit database/login.
3. Install the MSI with `RMMZITDB`.
4. Verify the service:

```powershell
Get-Service RMMZitServer
Start-Service RMMZitServer
Get-NetTCPConnection -State Listen -LocalPort 8443,8444
```

5. Read the setup token:

```powershell
& "$env:ProgramFiles\RMMZit Server\rmmzit-server.exe" -setup-token
```

6. Open `https://<server-address>:8443`, complete setup, and create an enrollment code.
7. Install an agent on Windows and verify:

```powershell
msiexec /i rmmzit-agent-x64.msi /qn ENROLLCODE="RZ1-..."
Get-Service RMMZitAgent
Get-Process rmmzit-agent
Get-Content "$env:ProgramData\RMMZit Agent\agent.log" -Tail 50
```

8. Test the upgrade path. The MSI must retain `RMMZITDB` on upgrade and keep existing data under `C:\ProgramData\RMMZit`.
9. Test stop, restart, crash recovery, and firewall behavior on Windows Server.
10. Run the relevant Go test suites on a host that permits execution of generated test binaries.

## Key files

- `cmd/rmmzit-server/main.go`
- `cmd/rmmzit-server/service_windows.go`
- `cmd/rmmzit-server/service_other.go`
- `packaging/windows/server.wxs`
- `packaging/windows/build-server-msi.ps1`
- `tools/release/build.sh`
- `README.md`
- `internal/web/docs/en/install.html`
- `internal/web/docs/en/agents.html`
- `internal/web/docs/en/start.html`

## Suggested continuation prompt

```text
Continue the Windows Server implementation from WINDOWS_SERVER_HANDOVER.md.
Build the server MSI, run focused tests, and verify the Windows service installation
and upgrade behavior on a Windows Server host.
```
