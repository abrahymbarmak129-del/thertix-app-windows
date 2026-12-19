# Thertix Endpoint Agent (Windows)

A Windows endpoint agent that watches processes, outbound connections, files, startup entries, and optional file-hash reputation. It alerts on suspicious activity, ends a process that one of its rules catches, quarantines eligible files without deleting them, and syncs detections to your Thertix platform.

## No sign-in

This build opens with no account, no password and no sign-in step. The agent
syncs detections with the platform's publishable (public client) key and row
level security decides what it may write. To require a sign-in again, set
`"open_access": false` in the `platform` section of `config.json`.

## Install and run

1. Download [`thertix-app-windows.zip`](https://github.com/abrahymbarmak129-del/thertix-app-windows/releases/download/v1.3.0/thertix-app-windows.zip) and extract it.
2. Copy the extracted `thertix-app-windows` folder somewhere permanent.
3. Double-click `run-thertix-agent.bat`. The local dashboard opens at `http://127.0.0.1:8787`.

Quarantine folder: `%LOCALAPPDATA%\Thertix\quarantine\`. Files are moved there with a sidecar record, not deleted. Restore them from the Quarantine tab.

## 13 detection rules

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
13. Rapid mass file modification in one folder (ransomware pattern).

## Active response: it ends the process

When a process rule catches a process, the agent ends it instead of only writing
an event. Processes are polled every second, so the kill lands while the program
is still running.

| Setting (`config.json` -> `response`) | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | end processes at all |
| `dry_run` | `false` | report what it would kill and kill nothing |
| `min_severity` | `high` | a rule below this only warns |
| `kill_rules` | the four process rules | which rules may end a process |
| `kill_timeout_ms` | `1000` | how long to wait for the process to die |
| `ransomware_kill` | `false` | also end a program running from a folder being mass-rewritten |

Safety rules, enforced in `thertix_agent/response.py`:

- A kill needs a rule hit on that exact process: the detection must carry a pid,
  its rule must be in `kill_rules`, and the pid must still be the same image
  (name and path) when the agent acts. A reused pid is skipped, not killed.
- Never touched: kernel and idle processes, every system process name
  (`lsass.exe`, `svchost.exe`, `explorer.exe`, ...), anything under `\Windows`,
  `Program Files` or `Program Files (x86)`, the agent itself, its parent chain
  and its own interpreter.
- Every action is logged, including refusals and dry-run decisions: rule,
  process, pid, path, time and latency, in the Protection tab, in the
  `response_actions` table and in `%LOCALAPPDATA%\Thertix\responses.jsonl`.
- Each kill is its own `response_kill` event, so the platform sees it like any
  other detection.

The ransomware rule fires when 20 or more files in one watched folder change
inside 10 seconds (both configurable). Its kill is opt-in, because a backup or an
unzip can also rewrite many files; when enabled, only a program whose own image
sits inside the folder being rewritten is ended.

## Platform setup and limits

In dashboard Settings, enter your platform URL and ingest token. The default ingest path is `/functions/v1/ingest`; direct REST table mode is also available. You can set the token as `THERTIX_INGEST_TOKEN`. Events queue locally while offline.

Limits: this is a polling agent, not a kernel driver. It does not block network traffic, inspect encrypted traffic, or delete files. It ends a process only after one of its own rules caught that exact process, and it cannot stop a program before it first runs. VirusTotal reputation checks are optional and need your own API key. The archive includes the full project and rule documentation.
