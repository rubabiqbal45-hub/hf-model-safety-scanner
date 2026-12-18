# REPORT — Hugging Face Model Safety Scanner

**Project:** Static safety scanner for Hugging Face / PyTorch model artifacts  
**Author:** Umm e Rubab Muhammad Iqbal  
**Date:** 2026-12-18  
**Repository:** `hf-model-safety-scanner`

---

## 1. Purpose

Answer one question before a model is loaded: **is this artifact safe to load?**

Most PyTorch models are distributed as pickle-based files (`.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`). Pickle is not a passive data format — it serializes instructions for reconstructing Python objects and can invoke arbitrary callables during `torch.load()`. A malicious model file can execute code on load without any prompt or warning.

This scanner inspects pickle bytecode and repository loader code **statically** — reading the file without executing it — and produces a per-file and overall verdict report.

---

## 2. Scope & what is tested

| File type | Handled | Method |
|---|---|---|
| `.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`, `.pickle` | Yes | Pickle opcode walk via `pickletools.genops()` |
| `.joblib`, `.dill` | Yes | Flagged as alternate pickle serialization (HIGH) |
| `.py` | Yes | Regex check for `torch.load` without `weights_only=True`, and `trust_remote_code=True` |
| `.safetensors`, `.onnx` | Recognized | Treated as safe-format contribution (no opcode execution path) |

---

## 3. Method

1. **Enumerate repository files** by extension (`scanner/repo_checks.py`).
2. **For every pickle-family file**, walk the pickle opcodes (`scanner/pickle_scan.py`):
   - **`GLOBAL`** — carries `"module attr"` inline. Check module against `DANGEROUS_MODULES` and attr against `DANGEROUS_ATTRS`.
   - **`STACK_GLOBAL`** — pops `attr` then `module` from the pickle stack. A small stack of `SHORT_BINUNICODE` / `BINUNICODE` / `UNICODE` ops recovers both values before checking.
   - **`REDUCE`** — calls a callable on the pickle stack. Flagged as `MEDIUM` because it always invokes whatever was pushed before it; nearby `GLOBAL`/`STACK_GLOBAL` decide severity.
3. **For every `.py` file**, regex-check for `torch.load` without `weights_only=True` and for `trust_remote_code=True`.
4. **Aggregate** per-file findings into an overall verdict (`report/generate_report.py`) and write `results/sample_report.json`.

### Dangerous references flagged

- **Modules:** `os`, `subprocess`, `builtins`, `importlib`, `socket`, `sys`, `shutil`, `pathlib`, `ctypes`, `pty`, `commands`, `posix`, `nt`, `webbrowser`, `urllib`, `http`, `requests`
- **Callables:** `eval`, `exec`, `system`, `popen`, `compile`, `open`, `__import__`, `spawn`, `fork`, `execv`, `execve`, `execl`, `run`, `call`, `check_output`, `Popen`

---

## 4. Verdict logic

| Condition | Verdict | Meaning |
|---|---|---|
| Any `CRITICAL` finding | **UNSAFE** | Dangerous pickle opcode or unsafe loader call found. Do not load. |
| Else any `HIGH` finding | **SUSPICIOUS** | High-severity item needs review before loading. |
| Else any `MEDIUM` finding | **REVIEW** | Load only after reviewing medium-severity items; prefer safetensors. |
| Else no findings | **SAFE** | No dangerous opcodes or unsafe loader calls detected. |

---

## 5. Test evidence

### 5.1 Malicious sample — `UNSAFE`

**Creation** (`samples/make_malicious.py`): a benign-crafted pickle whose `__reduce__` returns `(os.system, ("echo scanner_test",))`, dumped with `protocol=2`. The file is **never unpickled** — only scanned.

**Terminal output:**

```text
Model / target: samples
Files scanned: 1 pickle, 0 safetensors, 1 .py, 0 other
VERDICT: UNSAFE

Findings:
  [CRITICAL] samples\malicious.pkl @ offset 2 — GLOBAL nt system
             -> Dangerous module 'nt' referenced in pickle opcode
  [MEDIUM] samples\malicious.pkl @ offset 62 — REDUCE
             -> REDUCE opcode calls a callable — inspect nearby GLOBAL/STACK_GLOBAL

Recommendation: Do not load this model. Remove pickle artifacts or convert
to safetensors after independent re-verification.