# Thertix Endpoint Agent (Windows)

A Windows endpoint agent that watches processes, outbound connections, files, startup entries, and optional file-hash reputation. It alerts on suspicious activity, quarantines eligible files without deleting them, and syncs detections to your Thertix platform.

## No sign-in

This build opens with no account, no password and no sign-in step. The agent
syncs detections with the platform's publishable (public client) key and row
level security decides what it may write. To require a sign-in again, set
`"open_access": false` in the `platform` section of `config.json`.

## Install and run

1. Download [`thertix-app-windows.zip`](https://github.com/abrahymbarmak129-del/thertix-app-windows/releases/download/v1.2.2/thertix-app-windows.zip) and extract it.
2. Copy the extracted `thertix-app-windows` folder somewhere permanent.
3. Double-click `run-thertix-agent.bat`. The local dashboard opens at `http://127.0.0.1:8787`.

Quarantine folder: `%LOCALAPPDATA%\Thertix\quarantine\`. Files are moved there with a sidecar record, not deleted. Restore them from the Quarantine tab.

## 12 detection rules

1. Process from an unusual or user-writable folder.
2. System-process name from a wrong folder.
3. Encoded, hidden, or download-style PowerShell.
4. Windows utility aimed at remote or encoded content.
5. New Run/RunOnce startup entry.
6. Outbound connection to an unusual port.
7. Unusual-port connection from a temp/user-folder process.
8. Deceptive double file extension.
9. Executable, installer, or script in a watched user folder.
10. Script dropped in a watched folder while a browser runs.
11. Macro-enabled Office document in a user folder.
12. Optional malicious file-hash reputation match (VirusTotal).

## Platform setup and limits

In dashboard Settings, enter your platform URL and ingest token. The default ingest path is `/functions/v1/ingest`; direct REST table mode is also available. You can set the token as `THERTIX_INGEST_TOKEN`. Events queue locally while offline.

This polling agent does not kill processes, block network traffic, inspect encrypted traffic, or delete files. VirusTotal reputation checks are optional and need your own API key. The archive includes the full project and rule documentation.
