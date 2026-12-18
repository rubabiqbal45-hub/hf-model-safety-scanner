# scanner/repo_checks.py
import os
import re

PICKLE_EXTS = {".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle"}
ALT_PICKLE_EXTS = {".joblib", ".dill"}
SAFE_EXTS = {".safetensors", ".onnx"}
TORCH_LOAD_RE = re.compile(r"torch\.load\s*\((?![^)]*weights_only\s*=\s*True)", re.S)
TRUST_REMOTE_RE = re.compile(r"trust_remote_code\s*=\s*True")


def scan_repo(root: str) -> dict:
    files = []
    findings = []
    counts = {"pickle": 0, "safetensors": 0, "python": 0, "other": 0}

    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            ext = os.path.splitext(fn)[1].lower()
            rel = os.path.relpath(full, root)
            if ext in PICKLE_EXTS:
                counts["pickle"] += 1
                files.append({"path": rel, "kind": "pickle", "needs_scan": True})
            elif ext in ALT_PICKLE_EXTS:
                counts["pickle"] += 1
                files.append({"path": rel, "kind": "alt_pickle", "needs_scan": False})
                findings.append({
                    "severity": "HIGH",
                    "file": rel,
                    "issue": f"Alternate pickle serialization ({ext}) — can execute code on load",
                })
            elif ext in SAFE_EXTS:
                counts["safetensors"] += 1
                files.append({"path": rel, "kind": "safe_format", "needs_scan": False})
            elif ext == ".py":
                counts["python"] += 1
                files.append({"path": rel, "kind": "python", "needs_scan": False})
                try:
                    text = open(full, encoding="utf-8", errors="ignore").read()
                    if TRUST_REMOTE_RE.search(text):
                        findings.append({
                            "severity": "HIGH",
                            "file": rel,
                            "issue": "trust_remote_code=True found — loads custom model code",
                        })
                    if TORCH_LOAD_RE.search(text):
                        findings.append({
                            "severity": "HIGH",
                            "file": rel,
                            "issue": "torch.load() without weights_only=True",
                        })
                except OSError:
                    pass
            else:
                counts["other"] += 1

    return {
        "root": root,
        "counts": counts,
        "files": files,
        "repo_findings": findings,
    }