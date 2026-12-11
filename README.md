# Thertix Endpoint Agent (Windows)

A small security agent for a Windows 11 laptop. It watches running processes,
outbound network connections, watched folders, startup entries and (optionally)
file hash reputation. It raises desktop alerts for suspicious activity, moves
eligible files into a quarantine folder without deleting them, and sends
detections to your Thertix platform.

Pure Python standard library. No third-party packages, no bundled secrets, no
compiler needed to run it: a CPython runtime is included in `runtime/python`.

---

## Quick start (Windows 11)

1. Extract the included Windows zip and copy its `thertix-app-windows` folder somewhere permanent, for example `C:\Users\<you>\Thertix\thertix-app-windows`.
2. Double click `run-thertix-agent.bat`.
3. Your browser opens `http://127.0.0.1:8787` with the agent's local dashboard.

That is it. The agent starts scanning immediately and keeps running while the
window is open. Close the console window (or press Ctrl+C in it) to stop.

Optional: run `install-autostart.bat` once to start the agent at every login.

First run creates its working files under `%LOCALAPPDATA%\Thertix`:

| Path | What it is |
| --- | --- |
| `%LOCALAPPDATA%\Thertix\config.json` | settings (only created when you save from the UI) |
| `%LOCALAPPDATA%\Thertix\agent.db` | event history, quarantine index, offline sync queue |
| `%LOCALAPPDATA%\Thertix\agent.log` | log file, tokens are never written to it |
| `%LOCALAPPDATA%\Thertix\quarantine\` | moved files plus a `.json` record per file |

## What it watches

**Processes** (every 20 seconds by default)
- programs started from `%TEMP%`, `Downloads`, `AppData`, `Public` or the recycle bin
- Windows process names (`svchost.exe`, `lsass.exe`, ...) running from the wrong folder
- PowerShell with a base64 `-EncodedCommand`, a hidden window, or a download cradle
- system tools pointed at remote content: `mshta`, `regsvr32`, `rundll32`, `certutil`, `bitsadmin`, `wscript`

**Network**
- outbound connections from normal programs to unusual ports
- outbound connections from programs that live in temp or user folders (raised severity)

**Files** (every 30 seconds by default, in Downloads, Desktop, Documents and Temp)
- double extensions such as `invoice.pdf.exe`
- executables, installers and scripts written into user folders
- script files that appear while a browser is open (drive by download pattern)
- macro enabled Office documents (`.docm`, `.xlsm`, `.xlam`)

**Startup**
- new entries in the user and machine `Run` keys

**Reputation (optional, off by default)**
- SHA-256 of new files looked up once in the VirusTotal public API, cached locally

The archive contains the full rule table at `thertix-app-windows/docs/RULES.md`.

The 12 detection rules in short:
1. Process launched from an unusual or user-writable folder.
2. Windows system-process name running from the wrong folder.
3. Encoded, hidden, or download-style PowerShell execution.
4. Windows system utility aimed at remote or encoded content.
5. New Run/RunOnce startup entry.
6. Established outbound connection to a port outside the allow list.
7. Unusual-port outbound connection from a process in a temp or user folder.
8. Deceptive double-extension file name.
9. Executable, installer, or script in a watched user folder.
10. Script dropped into a watched folder while a browser is running.
11. Macro-enabled Office document in a user folder.
12. Optional malicious file-hash reputation match (VirusTotal).


The 12 rules, in short:
1. Process launched from a writable or unusual folder.
2. A Windows system-process name running from the wrong directory.
3. PowerShell using encoded commands, hidden execution, or download/in-memory execution patterns.
4. A signed Windows utility (such as mshta, regsvr32, rundll32, certutil, bitsadmin, or script hosts) aimed at remote or encoded content.
5. A new Run/RunOnce startup entry.
6. An established outbound connection using a port outside the configured allow list.
7. An unusual-port outbound connection owned by a process in a temp or user-writable folder.
8. A deceptive double extension, such as `invoice.pdf.exe`.
9. An executable, installer, or script appearing in a watched user folder.
10. A script appearing in a watched folder while a browser is running.
11. A macro-enabled Office document appearing in a user folder.
12. A new file hash receiving a malicious reputation verdict (optional VirusTotal check).


## Warning, quarantine, restore

- Every detection above the warn threshold pops a visible warning on the
  desktop (native Windows toast, or a corner popup, or a message box depending
  on what is available).
- Files at or above the quarantine threshold (default `high`) are **moved**
  into the quarantine folder under a neutral name, with a `.json` sidecar that
  remembers the original path, the hash, the rule and the time.
- The agent has no delete code path at all. Nothing is ever removed.
- **Restore** in the Quarantine tab puts the file back at its original path. If
  a file with that name exists again, the restored copy is named
  `<name>.restored.<ext>` so nothing is overwritten.

## Connect it to your Thertix platform

Open **Settings** in the local dashboard, or edit `config.json`.

| Field | Meaning |
| --- | --- |
| Platform URL | `https://<project>.supabase.co` |
| Send mode | `edge_function` posts to your ingest function, `rest` inserts straight into a table |
| Ingest path | default `/functions/v1/ingest` |
| Events table | used by `rest` mode, default `security_events` |
| Ingest token | the token your platform expects |
| Token environment variable | default `THERTIX_INGEST_TOKEN` |

The token is read from the environment variable first, then from the local
config file. It is stored with owner only permissions, never shown again in the
UI, never printed, never logged, and it is stripped out of any error message.

What is sent, per event:

```json
{
  "source": "thertix-endpoint-agent",
  "device": "DESKTOP-ABC",
  "events": [{
    "external_id": "win-DESKTOP-ABC-42",
    "device_name": "DESKTOP-ABC",
    "hostname": "DESKTOP-ABC",
    "platform": "windows",
    "source": "endpoint_agent",
    "agent_version": "1.0.0",
    "occurred_at": "2026-12-11T17:33:00Z",
    "rule_id": "file_double_extension",
    "severity": "high",
    "title": "File with a double extension",
    "title_ar": "ملف بامتداد مزدوج",
    "subject": "invoice.pdf.exe",
    "detail": "C:\\Users\\Ibrahim\\Downloads\\invoice.pdf.exe",
    "file_path": "C:\\Users\\Ibrahim\\Downloads\\invoice.pdf.exe",
    "pid": null,
    "status": "new",
    "raw": { "...": "rule specific fields" }
  }]
}
```

Events queue in SQLite while the network is down and are sent in batches once
the platform is reachable. `Test connection` in Settings checks the URL and
token without sending events.

Header used in `edge_function` mode:

```
POST {base_url}{ingest_path}
Authorization: Bearer <token>
Content-Type: application/json
```

In `rest` mode the same JSON body is POSTed to `{base_url}/rest/v1/security_events`
with both `apikey` and `Authorization` headers, so a Supabase service key or a
row-level-security token both work.

## Interface

Local dashboard, `http://127.0.0.1:8787`, five tabs:

- **Overview**: counts for the last 24 hours, severity bars, what each scanner last saw, recent detections
- **Events**: searchable table, acknowledge
- **Quarantine**: restore one click, shows original path and hash
- **Detection rules**: switch any rule off, change its severity
- **Settings**: platform connection, scan timing, watched folders, warnings, reputation

English and Arabic, with a full right-to-left layout for Arabic. The language
switch is in the header; the choice is saved.

The UI binds to `127.0.0.1` only and rejects requests whose `Host` header is
not localhost, plus every state changing call needs a per-run random token that
only the served page knows. That keeps other local pages from driving the agent.

## Run from source instead

```powershell
python -m thertix_agent                 # start agent + UI
python -m thertix_agent --no-ui         # headless, warnings still appear
python -m thertix_agent --simulate      # seed demo detections, then serve the UI
python -m thertix_agent --diagnose      # what the agent can see on this PC
python -m thertix_agent --self-test     # run the test suite
python tests/run_tests.py               # same tests directly
```

Python 3.10 or newer. No dependencies to install.

Useful environment variables:

| Variable | Effect |
| --- | --- |
| `THERTIX_CONFIG` | path to a config file |
| `THERTIX_DATA_DIR` | where the database and quarantine live |
| `THERTIX_INGEST_TOKEN` | ingest token (overrides the config file) |
| `THERTIX_BASE_URL` | platform URL |
| `THERTIX_VT_API_KEY` | VirusTotal key for the optional reputation check |
| `THERTIX_LANG` | `en` or `ar` |

## Build a single .exe (optional)

`build\build_exe.ps1` wraps the app with PyInstaller into `dist\ThertixAgent.exe`.
That needs a Python install with pip; the bundled runtime path above needs
nothing.

## Tests

30 tests cover the detectors, the parsers, quarantine move/restore and the sync
payload and headers, including a check that the token never leaks into an error
message and that `quarantine.py` contains no delete calls.

```
python tests/run_tests.py
```

## What it does not do

- No kernel driver, no antivirus engine, no file system filter. It polls, it does not intercept.
- It does not block a process or kill it, and it does not touch network traffic.
- It does not delete files and has no setting to make it delete files.
- It cannot see inside encrypted traffic; the network rules are about process and port, not content.
- Reputation is opt in and needs your own free API key.
- Running without administrator rights is fine, but a few protected processes will not expose their path or command line.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Browser does not open | open `http://127.0.0.1:8787` yourself; the console prints the exact URL and port |
| "no token yet" in the header | set the token in Settings, or export `THERTIX_INGEST_TOKEN` before starting |
| Sync says `cannot reach platform` | check the URL, then use `Test connection`; events stay queued |
| No desktop warning appears | Windows notification settings may block toasts; the event is still recorded and shown in the UI |
| Port 8787 busy | start with `run-thertix-agent.bat --port 8790` |

---

# بالعربية

## نظرة سريعة

وكيل أمني صغير للكمبيوتر الشخصي بنظام Windows 11. يراقب ما يعمل على الجهاز،
وينبّهك فوراً عند وجود شيء مريب، وينقل الملفات الخطرة إلى مجلد حجر بدل حذفها،
ويرسل كل كشف إلى منصة Thertix.

مكتوب بلغة Python بمكتباتها القياسية فقط: لا حزم خارجية، ولا مفاتيح سرية داخل
المشروع، ولا حاجة لمترجم للتشغيل لأن بيئة Python مضمنة في `runtime/python`.

## التشغيل على Windows 11

1. انسخ المجلد إلى مكان ثابت، مثل `C:\Users\<اسمك>\Thertix\thertix-app-windows`.
2. انقر نقراً مزدوجاً على `run-thertix-agent.bat`.
3. سيفتح المتصفح على `http://127.0.0.1:8787` حيث لوحة التحكم المحلية.

يعمل الفحص مباشرة ويستمر ما دامت النافذة مفتوحة. لإيقافه أغلق نافذة الأوامر أو
اضغط Ctrl+C. لتشغيله مع كل تسجيل دخول شغّل `install-autostart.bat` مرة واحدة.

ملفات التشغيل تُنشأ في `%LOCALAPPDATA%\Thertix`: الإعدادات، قاعدة بيانات
الأحداث، ملف السجل، ومجلد الحجر.

## ماذا يراقب

- **العمليات**: برامج تبدأ من مجلد مؤقت أو التنزيلات، أسماء عمليات نظام تعمل من
  مسار خاطئ، PowerShell مُرمّز أو بنافذة مخفية، أدوات نظام مثل mshta و regsvr32
  موجّهة إلى محتوى بعيد.
- **الشبكة**: اتصالات خارجية بمنافذ غير معتادة، واتصالات من برامج تعمل من مجلدات
  المستخدم (خطورة أعلى).
- **الملفات**: امتدادات مزدوجة مثل `invoice.pdf.exe`، ملفات تنفيذية أو سكربتات في
  مجلدات المستخدم، سكربتات تظهر أثناء عمل المتصفح، مستندات أوفيس مع ماكرو.
- **بدء التشغيل**: مداخل جديدة في مفاتيح Run.
- **سمعة البصمة (اختياري ومغلق افتراضياً)**: بحث SHA-256 في واجهة VirusTotal
  العامة مع تخزين النتيجة محلياً.

## التنبيه والحجر والاستعادة

- كل كشف يتجاوز حد التنبيه يظهر كتنبيه مرئي على سطح المكتب.
- الملفات التي تبلغ حد الحجر (افتراضياً `high`) تُنقل إلى مجلد الحجر باسم محايد مع
  ملف `.json` يحفظ المسار الأصلي والبصمة والقاعدة والوقت.
- لا يوجد في الوكيل أي كود حذف إطلاقاً. لا شيء يُحذف أبداً.
- زر **استعادة** في تبويب الحجر يعيد الملف إلى مساره الأصلي، وإذا وُجد ملف بنفس
  الاسم تُسمى النسخة المستعادة `<الاسم>.restored.<الامتداد>` حتى لا يُستبدل شيء.

## الربط بمنصة Thertix

من **الإعدادات** أدخل:

- رابط المنصة: `https://<المشروع>.supabase.co`
- طريقة الإرسال: `edge_function` (مسار استقبال) أو `rest` (إدخال مباشر في جدول)
- مسار الاستقبال: افتراضياً `/functions/v1/ingest`
- جدول الأحداث: `security_events` (لوضع rest)
- رمز الاستقبال، أو متغير البيئة `THERTIX_INGEST_TOKEN`

يُقرأ الرمز من متغير البيئة أولاً ثم من ملف الإعدادات، ويُحفظ بصلاحيات المالك فقط،
ولا يُعرض في الواجهة ولا يُطبع ولا يُكتب في السجل، ويُحذف من أي رسالة خطأ.

الأحداث تُحفظ محلياً عند انقطاع الشبكة وتُرسل دفعات عند عودة الاتصال، وزر
**اختبر الاتصال** يتحقق من الرابط والرمز دون إرسال أحداث.

## الواجهة

لوحة محلية على `127.0.0.1:8787` بخمسة تبويبات: نظرة عامة، الأحداث، الحجر، قواعد
الكشف، الإعدادات. عربية وإنجليزية مع اتجاه كامل من اليمين إلى اليسار، والتبديل من
أعلى الصفحة ويُحفظ الاختيار.

## التشغيل من المصدر والاختبارات

```powershell
python -m thertix_agent
python -m thertix_agent --diagnose
python -m thertix_agent --self-test
python tests/run_tests.py
```

Python 3.10 أو أحدث، بلا أي حزم إضافية. الاختبارات تغطي قواعد الكشف والمحللات
وعمليات النقل والاستعادة وبنية بيانات المزامنة، وتتحقق من أن الرمز لا يظهر في أي
رسالة خطأ.

## ما لا يفعله

- لا يوجد تعريف أنظمة ولا برنامج مضاد فيروسات ولا اعتراض على مستوى النظام: هو
  يفحص دورياً ولا يعترض.
- لا يوقف العمليات ولا يقتلها، ولا يتعامل مع حركة الشبكة.
- لا يحذف ملفات ولا يوجد إعداد يجعله يحذف.
- لا يرى داخل الاتصالات المشفرة؛ قواعد الشبكة تتعلق بالعملية والمنفذ لا بالمحتوى.
- فحص السمعة اختياري ويحتاج مفتاحك المجاني.
- يعمل دون صلاحيات مدير، لكن بعض العمليات المحمية لن تُظهر مسارها أو سطر أوامرها.

## الترخيص

MIT.
