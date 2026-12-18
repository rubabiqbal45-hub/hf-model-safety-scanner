# Hugging Face Model Safety Scanner

**Proof:** `UNSAFE` on a self-crafted malicious pickle (`GLOBAL nt system` via `__reduce__`), `SAFE` on a `.safetensors` file — determined statically, without loading the model.

Static scanner that inspects Hugging Face model files *before* loading them. Catches pickle-based code execution (`GLOBAL` / `STACK_GLOBAL` / `REDUCE` referencing `os`, `subprocess`, `builtins.eval`, `__import__`), unsafe `torch.load` calls, and `trust_remote_code=True` usage.

## Why this exists

Most PyTorch models are saved as pickle files (`.bin`, `.pt`, `.pth`, `.ckpt`). Pickle is not a data format — it reconstructs Python objects and can execute arbitrary code on `torch.load()`. This scanner reads the pickle opcodes without executing them and produces a per-file verdict report.

## Quick start

```powershell
python samples\make_malicious.py
python report\generate_report.py samples
python report\generate_report.py samples\safe