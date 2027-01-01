# SQ4: Hand-Me-Down — TBL-JUMP-01

> Part of the Advent of Cyber 2026 Sidequest writeup series by Spark.Cakes. Flags, credentials and instance identifiers are redacted.

**TryHackMe Advent of Cyber 2026, Side Quest 4 · Cypher Creek Utility District · Windows Reverse Engineering / Service Abuse**

| | |
|---|---|
| **Author** | Spark.Cakes |
| **Series** | Advent of Cyber 2026 Side Quests |
| **Target** | `<target>` (`TBL-JUMP-01`) |
| **Starting access** | `TBL-JUMP-01\testuser` (plain user, no admin credentials) |
| **Final result** | Code execution as `nt authority\system`, user and root flags recovered |

## Contents

- [Flags](#flags)
- [Chain at a glance](#chain-at-a-glance)
- [1. Foothold and the licence key](#1-foothold-and-the-licence-key)
- [2. What the agent really does (reverse engineering)](#2-what-the-agent-really-does-reverse-engineering)
- [3. The hand-me-down](#3-the-hand-me-down)
- [4. SYSTEM and the root flag](#4-system-and-the-root-flag)
- [5. Root cause and remediation](#5-root-cause-and-remediation)
- [Notes and gaps in the source](#notes-and-gaps-in-the-source)

## Flags

| Flag | Location / source | Value |
|---|---|---|
| User flag | Licence key recovered from the crash dump | `THM{████████████████████████}` |
| Root flag | Administrator Desktop | `THM{████████████████████████}` |

> Flag values, instance addresses and credentials are redacted in this
> version. The techniques, offsets, handle rights, paths and function names
> needed to follow the chain are preserved.

## Chain at a glance

```text
RDP as testuser
  -> Users-readable ProgramData directory
  -> 20 MB WER dump of the LocalSystem agent
  -> licence key (user flag) in UTF-16 in the dump

Reverse engineering the agent DLL
  -> support/debug mode is only an existence check on a log file
  -> the logs folder is writable by plain users
  -> creating the trigger makes the SYSTEM agent load its extension DLL

TimberlineHealthExt.dll
  -> opens the LocalSystem svchost process
  -> duplicates a PROCESS_ALL_ACCESS handle into the user-session tray

Handed-down handle
  -> DuplicateHandle into our own testuser process
  -> VirtualAllocEx / WriteProcessMemory / CreateRemoteThread(WinExec)
  -> payload runs as nt authority\system
  -> root flag from the Administrator Desktop
```

## 1. Foothold and the licence key

Access starts with RDP as `testuser`.

The contractor's “TDHA” agent service `TimberlineDHS` runs
`svchost.exe -k TimberlineGroup` as **LocalSystem**, with its `ServiceDll`
pointing at:

```text
...\Device Health\core\TimberlineHealthCore.dll
```

Its data directory was left readable by `BUILTIN\Users`:

```text
C:\ProgramData\Timberline Systems\Device Health\
```

That included a 20 MB WER dump:

```text
crashdumps\svchost.exe.4392.dmp
```

A byte scan found the licence key as UTF-16 with its config prefix, at offset
`538267`:

```text
TDHA_LICENCE_KEY=THM{████████████████████████}
```

That licence key is the user flag.

## 2. What the agent really does (reverse engineering)

Symbols were pre-seeded in `C:\symCache`, and the worker loop was recovered
with `cdb.exe`. Each `RunWorker` iteration runs, in order:

```text
LoadAgentConfig          (config\agent.conf, incl. LicenceKey=)
CloseLeftoverTrays
WTSEnumerateSessionsW / WTSQueryUserToken
GatherSessionAssetInfo
EnableDebugLogging
LaunchTrayAsUser         (the tray runs in our own session, as us)
```

### Memory corruption in SYSTEM

`GatherSessionAssetInfo` copies the environment variable `TDHA_ASSET_TAG`
with an unbounded `lstrcpyW` into a **128-byte stack buffer**:

| Frame element | Location |
|---|---|
| Stack frame | `sub rsp, 0D8h` |
| Buffer | `[rsp+0x40]` |
| Stack cookie | `[rsp+0xC0]` |
| Saved RIP | `[rsp+0xE0]` |

The recovered dump dies precisely there:
`FAST_FAIL_STACK_COOKIE_CHECK_FAILURE` (`0xC0000409` / `0x2`), with UTF-16
`"AAAA"` over the return address. That overflow explains the dump — but the
exploit path below does not need it.

### Support mode is the abuse primitive

`IsDebugLoggingEnabled` is an *existence check only* on:

```text
...\Device Health\logs\TDHADEBUG.log
```

That folder is `Users:(RX,WD)` — a plain user can create the file. Debug mode
then load-modifies the agent itself:

```text
ResolveExtDllPath:
  GetModuleHandleExW(FROM_ADDRESS)
  -> GetModuleFileNameW
  -> PathRemoveFileSpecW
  -> PathAppendW("TimberlineHealthExt.dll")

EnableDebugLogging:
  LoadLibraryW(...\core\TimberlineHealthExt.dll)
  -> GetProcAddress("ExtStartSession")
  -> FreeLibrary
```

So an unprivileged user controls whether the LocalSystem agent loads its
extension DLL, simply by creating or removing the trigger file.

## 3. The hand-me-down

`TimberlineHealthExt.dll` exports:

- `OpenServiceProcessHandle`
- `PassServiceHandleToUserTray`

It opens the LocalSystem `svchost` process and passes a duplicated
**`PROCESS_ALL_ACCESS`** handle to the tray process in the unprivileged user
session.

This was proven by A/B measurement of the tray's handle table, using
`NtQuerySystemInformation` with `SystemHandleInformation` and duplicating each
entry into our own process to read its rights and target PID:

| Debug trigger | Tray handles | Decisive entry |
|---|---:|---|
| `TDHADEBUG.log` present | 135 | Process handle `0x324` to the LocalSystem `svchost.exe` |
| Trigger removed | 134 | No Process or Token handles at all |

The handed-down entry:

```text
access    = 0x001FFFFF        (PROCESS_ALL_ACCESS)
targetPid = 2424              (svchost.exe, LocalSystem)
```

One route is blocked: `OpenProcessToken` on the handed-down handle returns
`ERROR_ACCESS_DENIED` because of the restrictive SYSTEM token DACL, so token
impersonation is not possible. The process rights themselves, however, are
fully usable.

## 4. SYSTEM and the root flag

Still running only `testuser` code, the tray-held handle is duplicated into
our own process with full rights. DLL planting was unnecessary — `core\` and
all its parents are non-writable by users — the handle alone is enough:

```text
DuplicateHandle(tray, 0x324 -> self, 0x1FFFFF)
VirtualAllocEx
WriteProcessMemory("cmd.exe /c ...")
CreateRemoteThread(WinExec)

result: thread exit code 33 (WinExec OK)
        payload ran as nt authority\system
```

That SYSTEM context then:

1. Listed `C:\Users\Administrator\Desktop`.
2. Added `testuser` to the Administrators group
   (“The command completed successfully”).
3. Copied the 29-byte `flag.txt` to a readable path.

```text
Root flag: THM{████████████████████████}
```

## 5. Root cause and remediation

### Secret left in a dump

Full-memory WER dumps containing the licence key sat in a Users-readable
`ProgramData` folder.

**Fix:** restrict or disable dumps, and stop storing secrets in config.

### Unbounded copy in a SYSTEM service

`TDHA_ASSET_TAG` is copied with unbounded `lstrcpyW` into a 128-byte stack
buffer in a LocalSystem service.

**Fix:** cap the copy (`lstrcpynW` / an explicit length check) and fix the
dump-then-continue loop that kept producing dumps.

### User-writable debug switch feeding `LoadLibraryW`

Support mode is gated only by the existence of a file in a user-writable
folder, and enabling it makes the SYSTEM agent load an extension DLL.

**Fix:** require admin ACLs for the debug flag, and sign/verify the extension
before loading it.

### The hand-me-down

A `PROCESS_ALL_ACCESS` handle to the LocalSystem service process is passed
into a user session, where any code running as that user can duplicate and
abuse it for injection into SYSTEM.

**Fix:** never pass a `PROCESS_ALL_ACCESS` service handle into a user
session. Hand over a least-privilege duplicate, or a restricted impersonation
token scoped per request.

### Cleanup state

Cleanup on the target was declined, so test artifacts remain:

```text
C:\Users\Public\hd_*
C:\Windows\Temp\hd_payload.*
tlcore*.bin
```

The `TDHADEBUG.log` trigger is still armed, and `testuser` is still in
Administrators.

## Notes and gaps in the source

- The exact payload command inside `cmd.exe /c ...` and the readable path the
  root flag was copied to are not specified in the source writeup.
- Several paths are given in abbreviated form (`...\Device Health\...`); they
  are reproduced as written rather than expanded by guesswork.
- The stack overflow in `GatherSessionAssetInfo` is documented as the cause
  of the crash dump; the privilege-escalation path actually used is the
  debug-trigger / handed-down-handle chain above.

---

## Series navigation

[← SQ3](https://github.com/its-sparky/SQ3-AoC-2026-Doctors-Orders_writeup) · [SQ5 →](https://github.com/its-sparky/SQ5-AoC-2026-Silent-Night_writeup)
