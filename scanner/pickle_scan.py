import io
import pickletools

DANGEROUS_MODULES = {
    "os", "subprocess", "builtins", "importlib", "socket",
    "sys", "shutil", "pathlib", "ctypes", "pty", "commands",
    "posix", "nt", "webbrowser", "urllib", "http", "requests",
}

DANGEROUS_ATTRS = {
    "eval", "exec", "system", "popen", "compile", "open",
    "__import__", "spawn", "fork", "execv", "execve", "execl",
    "run", "call", "check_output", "Popen",
}

SAFE_DUNDERS = {"__reduce__", "__reduce_ex__", "__getstate__", "__setstate__"}


def _check_global(module, attr, opcode, pos, findings):
    """Decide whether a GLOBAL/STACK_GLOBAL reference is dangerous."""
    if module in DANGEROUS_MODULES:
        findings.append({
            "offset": pos, "opcode": opcode,
            "module": module, "attribute": attr,
            "severity": "CRITICAL",
            "reason": f"Dangerous module '{module}' referenced in pickle opcode",
        })
    elif attr in DANGEROUS_ATTRS:
        findings.append({
            "offset": pos, "opcode": opcode,
            "module": module, "attribute": attr,
            "severity": "CRITICAL",
            "reason": f"Dangerous callable '{attr}' referenced in pickle opcode",
        })
    elif attr and attr not in SAFE_DUNDERS and ("__" in attr or attr.startswith("_")):
        findings.append({
            "offset": pos, "opcode": opcode,
            "module": module, "attribute": attr,
            "severity": "HIGH",
            "reason": f"Private/dunder attribute '{attr}' referenced",
        })


def scan_pickle_bytes(data: bytes) -> list[dict]:
    """
    Walk pickle opcodes without executing anything.
    Handles both GLOBAL (inline 'module attr') and STACK_GLOBAL
    (module + attr pushed on the stack first) opcodes.
    """
    findings = []
    try:
        ops = list(pickletools.genops(io.BytesIO(data)))
    except Exception as e:
        return [{
            "offset": 0, "opcode": "PARSE_ERROR",
            "module": "", "attribute": "",
            "severity": "MEDIUM",
            "reason": f"Could not parse pickle: {e}",
        }]

    stack = []
    for op, arg, pos in ops:
        name = op.name

        if name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE"):
            stack.append(arg)
        elif name == "GLOBAL":
            if isinstance(arg, str):
                module, _, attr = arg.partition(" ")
            else:
                module, attr = "", str(arg)
            _check_global(module, attr, name, pos, findings)
            stack = []
        elif name == "STACK_GLOBAL":
            attr = stack.pop() if stack else ""
            module = stack.pop() if stack else ""
            _check_global(module, attr, name, pos, findings)
        elif name == "REDUCE":
            findings.append({
                "offset": pos, "opcode": name,
                "module": "", "attribute": "",
                "severity": "MEDIUM",
                "reason": "REDUCE opcode calls a callable — inspect nearby GLOBAL/STACK_GLOBAL",
            })

    return findings


def scan_pickle_file(path: str) -> dict:
    with open(path, "rb") as f:
        data = f.read()
    findings = scan_pickle_bytes(data)
    if any(f["severity"] == "CRITICAL" for f in findings):
        verdict = "UNSAFE"
    elif any(f["severity"] in ("HIGH", "MEDIUM") for f in findings):
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"
    return {
        "file": path,
        "size_bytes": len(data),
        "verdict": verdict,
        "finding_count": len(findings),
        "findings": findings,
    }