# Hugging Face Model Safety Scanner

**Verdict proof:** `UNSAFE` on a self-crafted malicious pickle (`GLOBAL nt system` via `__reduce__`), `SAFE` on a `.safetensors` file — determined statically, without loading the model.

Static scanner that inspects Hugging Face / PyTorch model files **before** loading them. Catches pickle-based code execution (`GLOBAL` / `STACK_GLOBAL` / `REDUCE` referencing `os`, `subprocess`, `builtins.eval`, `__import__`), unsafe `torch.load` calls, and `trust_remote_code=True` usage.

---

## Why this exists

Most PyTorch models are saved as pickle files (`.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`). Pickle is not a data format — it reconstructs Python objects and can execute arbitrary code when `torch.load()` runs. A malicious model can run code on load, without any prompt or warning.

This scanner reads the pickle bytecode **without executing it** and produces a per-file and overall verdict report.

---

## Results

| Target | Verdict | Findings |
|---|---|---|
| `samples/malicious.pkl` | **UNSAFE** | `CRITICAL: GLOBAL nt system` at offset 2; `MEDIUM: REDUCE` at offset 62 |
| `samples/safe/model.safetensors` | **SAFE** | none |

Machine-readable reports:
- `results/unsafe_report.json`
- `results/safe_report.json`

---

## Quick start

Run from the repository root (`D:\AI security\hugging-face-model-safety-scanner>`):

```powershell
# 1. Generate the benign-malicious sample (never unpickled — only scanned)
python samples\make_malicious.py

# 2. Scan the malicious sample -> expect VERDICT: UNSAFE
python report\generate_report.py samples

# 3. Save unsafe JSON
Copy-Item results\sample_report.json results\unsafe_report.json

# 4. Create a safe-format sample and scan it -> expect VERDICT: SAFE
mkdir samples\safe
"dummy" | Set-Content samples\safe\model.safetensors
python report\generate_report.py samples\safe

# 5. Save safe JSON
Copy-Item results\sample_report.json results\safe_report.json
