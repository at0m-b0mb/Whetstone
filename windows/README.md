
# Whetstone - Windows Implementation and Evaluation

This directory documents Windows-specific setup, validation, telemetry evaluation, and proposed research extensions for Whetstone.

The original upstream README and implementation remain unchanged.

## 1. Research Objectives

- Validate Whetstone compatibility with Windows 10.
- Evaluate the existing Windows adapter.
- Collect and examine Windows security telemetry.
- Compare expected detection coverage with observed telemetry.
- Document limitations and future research extensions.

## 2. Tested Environment

| Component | Environment |
|---|---|
| Operating system | Windows 10 Home |
| OS build | 19045 |
| Architecture | 64-bit |
| Python | 3.11.9 |
| Git | 2.56.1 |
| Pytest | 9.2.0 |
| Shell | Windows PowerShell |
| Branch | windows-pytorch-backend |

## 3. Installation

```powershell
cd C:\CyberResearch\Whetstone
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

For development and testing:

```powershell
python -m pip install -e ".[dev]"
```

Alternatively, invoke the CLI directly:

```powershell
.\.venv\Scripts\python.exe -m whetstone.cli --help
```

## 4. CLI Commands

| Command | Purpose |
|---|---|
| `whet verbs` | Lists registered actions |
| `whet coverage` | Displays detection and remediation coverage |
| `whet check` | Validates an engagement document |
| `whet plan` | Evaluates policy without executing an action |
| `whet audit` | Verifies an audit log hash chain |

## 5. Initial Windows Validation

The CLI was successfully invoked on the Windows 10 evaluation machine. The neutral verb listing returned 15 registered actions.

## 6. Initial Test Results

| Test group | Passed | Deselected |
|---|---:|---:|
| Host, users, groups, processes, services, persistence and network parsers | 19 | 46 |
| Audit policy, Event Log, Sysmon, telemetry assessment and detection honesty | 24 | 41 |
| Total | 43 | 87 |

These were focused fixture-based and mocked tests. They do not establish successful live Windows telemetry collection or full adapter functionality.

## 7. Windows Telemetry Evaluation

The next evaluation stage will inspect:

- Windows audit policy.
- Security Event Log availability.
- Sysmon service status, if installed.
- PowerShell Script Block Logging.
- PowerShell Module Logging.
- PowerShell Transcription.

Collection will be read-only and will not modify security settings.

Results are intended to be recorded in `results/windows10-baseline.md` when that evaluation is performed.

## 8. Research Extensions

The following areas will be investigated:

1. Deterministic driver and action execution.
2. Structured Boolean oracle responses.
3. Shared state and message-board communication.
4. Independent validation of agent outputs.
5. Windows telemetry and detection verification.
6. Reproducible tests and measurable pass criteria.

Proposed features will be distinguished from implemented and tested features.

## 9. Current Directory Structure

```text
windows/
    README.md
```

Additional scripts, results, tests, and architecture documentation may be added as those research activities are implemented.

## 10. Limitations

- Windows compatibility must be evaluated per action.
- Fixture-based tests do not prove live operating-system behavior.
- Telemetry availability depends on host configuration and installed components.
- macOS and Linux examples in the upstream README are not Windows results.
- Proposed extensions will not be described as implemented until verified.
