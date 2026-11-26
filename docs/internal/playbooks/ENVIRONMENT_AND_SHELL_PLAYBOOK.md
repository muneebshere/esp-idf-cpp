# Environment, Shell & Toolchain Playbook (Windows 11 / ESP-IDF v6.1)

> **Modular Playbook (Layer 1).** Pass this file path to any Orchestrator or subagent permitted to execute terminal commands (`run_command`), run Python scripts, invoke `xtensa-esp32*-elf-g++` / `esp-clangd`, run QEMU, or touch Git.

---

## 1. Verified Host Inventory & Exact Binary Paths

All paths below were empirically verified on this host:

| Role | Exact Path / Setting | Notes & Constraints |
| :--- | :--- | :--- |
| **Workspace (Read/Write)** | `${WORKSPACE_ROOT}` | Active repo (`main` branch). All created project files live here. |
| **ESP-IDF v6.1 Tree** | `${IDF_PATH}` *(git tag `v6.1`)* | **STRICTLY READ-ONLY.** Never modify files inside ESP-IDF. |
| **Reference Repo** | `${MOTIVATING_PROJECT_PATH}` | **STRICTLY READ-ONLY.** Never modify files inside reference repo. |
| **LSP MCP Fork** | `beruang-lsp-mcp` *(linked globally)* | Maintained separately; do not alter during Phase 0. |
| **General Python 3.14.4** | `${USER_HOME}\AppData\Local\Python\bin\python.exe` | Verified: both `python` and `python3` on `PATH` resolve to `Python 3.14.4` here (no WindowsApps stub shadowing). Prefer explicit `.exe` path in non-interactive scripts for zero ambiguity. |
| **ESP-IDF v6.1 Python Venv** | `${IDF_TOOLS_PATH}\python\v6.1\venv\Scripts\python.exe` | Use exclusively for `idf.py` / IDF build tooling (`${IDF_PATH}\tools\idf.py`). |
| **`codebase-memory-mcp` CLI** | `${USER_HOME}\AppData\Local\Programs\codebase-memory-mcp\codebase-memory-mcp.exe` | `v0.11.0`. Use flags or `--args-file <json_path>` with `cli <tool>` (raw positional JSON strings are deprecated). |
| **Xtensa GCC `15.2.0`** | `${IDF_TOOLS_PATH}\xtensa-esp-elf\esp-15.2.0_20251204\xtensa-esp-elf\bin\` | Contains `xtensa-esp32-elf-g++.exe` (`S0`), `xtensa-esp32s2-elf-g++.exe` (`S1`), `xtensa-esp32s3-elf-g++.exe` (`S1`). |
| **`esp-clangd` `21.1.3`** | `${IDF_TOOLS_PATH}\esp-clangd\esp-21.1.3_20260408\esp-clangd\bin\clangd.exe` | Requires `--resource-dir=${IDF_TOOLS_PATH}/esp-clang/esp-21.1.3_20260408/esp-clang/lib/clang/21` (otherwise `float.h` / C++ headers fail). |
| **`qemu-system-xtensa`** | `${IDF_TOOLS_PATH}\qemu-xtensa\esp_develop_9.2.2_20260417\qemu\bin\qemu-system-xtensa.exe` | Verified `-machine help`: supports **`esp32`** and **`esp32s3`** ONLY. **`esp32s2` is NOT supported** (`Compile-verified [S1]` only). |
| **Hardware RAM Ceiling** | **7.7 GB total host RAM** (~0.8–1.0 GB typical headroom) | Baseline `beruang-lsp-mcp` → `esp-clangd`: ~110 MB WS / ~252 MB Private (`clangd.exe`) + ~8 MB WS / ~81 MB Private (`node.exe`). Never spike concurrent heavy processes blindly. |

---

## 2. PowerShell & Command-Line Survival Rules

1. **ExecutionPolicy Blocks `.ps1` Scripts:**
   - PowerShell restricts `.ps1` execution (`Microsoft.v6.1.PowerShell_profile.ps1`, `npm.ps1`, `pnpm.ps1`).
   - **Never** bypass ExecutionPolicy (`-ExecutionPolicy Bypass` is strictly prohibited).
   - Invoke `.cmd` shims (`npm.cmd`, `pnpm.cmd`) or direct `.exe` binaries (`${IDF_TOOLS_PATH}\python\v6.1\venv\Scripts\python.exe ${IDF_PATH}\tools\idf.py ...`, mirroring [`.agents/mcp_runner.py`](../../../.agents/mcp_runner.py)) instead of sourcing `.ps1` profiles.
2. **`rg` (ripgrep) Is Not Installed on PATH:**
   - `rg` fails with `CommandNotFoundException` in PowerShell here.
   - Use PowerShell native `Select-String` (e.g. `Select-String -Path 'path' -Pattern 'regex'`) or Python scripts instead. Note: `Select-String`'s `.LineNumber` is **1-based** while `$match.Matches[0].Index` is **0-based**.
3. **Mandatory Watchdog Timers on Background Commands:**
   - Whenever `run_command` backgrounds a task (`task-NNN`), **immediately** pair it with `schedule(DurationSeconds=..., TimerCondition="<task_id>", Prompt="Check status/output of <task_id>.")` so the agent never waits indefinitely on a stalled QEMU run, compiler batch, or hung pipe.
   - Set hard internal timeouts inside Python `subprocess.run(..., timeout=...)` for QEMU smoke runs so QEMU cannot hang forever waiting for UART exit.
4. **Never Attach Undrained `PIPE`s to Long-Lived Grandchildren:**
   - Redirect verbose child/daemon stdout/stderr to log files or `DEVNULL` if spawning backgrounded subprocesses from Python; undrained OS pipe buffers cause classic Windows deadlocks (`clangd`, `qemu`).
5. **Mandatory GPG-Signed Git Commits (`<GPG_KEY_ID>`):**
   - **No unsigned commits (`--no-gpg-sign` is prohibited).** Never amend/rebase commits already pushed to `origin`.
   - Before committing, check passphrase cache status cleanly (no pinentry prompt):
     `gpg-connect-agent "keyinfo <GPG_KEYGRIP>" /bye`
   - If field 7 of `S KEYINFO ...` is `1` (passphrase cached), create a signed commit (`git commit -S -m "..."`).
   - If field 7 is `-` (uncached), do **not** run the unlock command yourself—ask the user to run `echo unlock | gpg --clearsign -u <GPG_KEY_ID> > NUL`. If commit generation blocks further work, pause and use a standard input/approval prompt to ask the user to confirm once the passphrase has been cached.
6. **Dual-Serial <serial-port> Access Protocol (Future S0 HIL Only):**
   - <serial-port> is exclusive; headless flash/capture scripts must never open <serial-port> while an interactive monitor is attached. (Phase 0 does **not** require physical <serial-port> hardware flashing.)

---

## 3. Authoritative S0 & S1 Stateless C++26 Compiler Gate (`ADR-008`, `ADR-013`)

LSP diagnostics (`esp-clangd`) are advisory only. The authoritative syntax/semantics gate for every `.hpp` contract uses the Espressif Xtensa GCC `15.2.0` compiler directly with the workspace compile flags:

```powershell
# Mandatory baseline flags matching sdkconfig.defaults + AGENTS.md ADR-003:
#   -std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only
```

- When compiling against `build/compile_commands.json` extract flags per target (`esp32` [`S0`], `esp32s2` [`S1`], `esp32s3` [`S1`]), verify zero warnings under `-Wall -Wextra -Werror` (excluding `-isystem` ESP-IDF headers already marked system-included by CMake).
- Never disable `CONFIG_LOG_IN_IRAM`, `CONFIG_ESP_SYSTEM_IN_IRAM`, or `CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM` in `sdkconfig*` (Classic ESP32 lacks `SOC_SPI_MEM_SUPPORT_AUTO_SUSPEND`, per [`AGENTS.md`](../../../AGENTS.md) §3.7).
