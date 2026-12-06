<div align="center">

# Anti-Cheat Integrity Prototype

**A Windows console tool that watches a running game process for injected code.**<br>
Memory regions, module signatures, a verdict. Nothing touches the game itself.

![c++](https://img.shields.io/badge/C%2B%2B-20-00599c)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4)
![build](https://github.com/Fakih-Hamid/anti-cheat-integrity-prototype/actions/workflows/build.yml/badge.svg)
![tests](https://img.shields.io/badge/tests-6%20passed-2ea44f)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

</div>

## What it checks

You pick a process. Every two seconds a background thread takes a snapshot and reports what changed.

| Check | How | Win32 behind it |
|---|---|---|
| **Injected code** | every committed executable region is read and matched against a signature database; a region that is both writable and executable is flagged on its own | `VirtualQueryEx`, `ReadProcessMemory` |
| **Tampered modules** | every loaded module's file is checked for a valid Authenticode signature; unsigned, untrusted and missing files are listed | `EnumProcessModules`, `WinVerifyTrust` |
| **A verdict** | the counts of suspicious regions and unsigned modules are combined into a cheat category with a one-line explanation, for a human to review | |

Signatures load from a text file (`category name hex bytes`), so the database grows without a rebuild. The two built-in patterns are placeholders for the demonstration.

```
[INFO] Scanning process: target.exe (PID: 1234)
[ALERT] Suspicious region at 0x00007FF612340000: Writable + executable region suggests injection
[REPORT] Integrity check passed: 45/46 modules verified
```

Type `snapshot` for the current detections, `stop` to end monitoring.

## Build

Visual Studio 2022 and CMake 3.20 or newer. GoogleTest is fetched at configure time.

```powershell
cmake -S . -B build -G "Visual Studio 17 2022"
cmake --build build --config Release
.\build\Release\game_security_tool.exe
```

`build.bat Release` does the same. With a newer Visual Studio, drop the `-G` option and CMake picks the installed one. Tests build with the project and run with `ctest --test-dir build -C Release`; they exercise the pattern matcher, the detector and the integrity checker without opening any process, so they are safe on a work machine. The sources also compile with MinGW-w64, which is how they were checked on Linux. The workflow in `.github` builds and tests them with MSVC on every push.

## Inside

```
src/core/        scanner, background monitor, cheat detector
src/memory/      region reading, pattern matching, signature database
src/processes/   process and module enumeration, Authenticode checks
src/ui/          the console
tests/           GoogleTest: scanner, detector, integrity checker
```

RAII around every handle, `std::jthread` for the monitor, `std::format` for the output. About 1,400 lines.

## Limits and ethics

- A user-mode demonstrator. A real anti-cheat lives partly in the kernel and protects itself against tampering; this one does neither.
- Reading another process needs the right privileges; protected processes refuse even an administrator.
- The cheat categories are illustrative thresholds, not a model trained on real cheats.
- Only inspect software you own or have permission to inspect.

## License

MIT.
