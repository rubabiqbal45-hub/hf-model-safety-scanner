# report/generate_report.py
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.pickle_scan import scan_pickle_file
from scanner.repo_checks import scan_repo


def build_report(target_path: str, repo_root: str) -> dict:
    repo = scan_repo(repo_root)
    pickle_results = []

    for f in repo["files"]:
        if f["needs_scan"]:
            full = os.path.join(repo_root, f["path"])
            pickle_results.append(scan_pickle_file(full))

    # Overall verdict
    all_severities = [x["severity"] for pr in pickle_results for x in pr["findings"]]
    all_severities += [x["severity"] for x in repo["repo_findings"]]

    if "CRITICAL" in all_severities:
        verdict = "UNSAFE"
    elif "HIGH" in all_severities:
        verdict = "SUSPICIOUS"
    elif "MEDIUM" in all_severities:
        verdict = "REVIEW"
    else:
        verdict = "SAFE"

    recommendation = {
        "UNSAFE": "Do not load this model. Remove pickle artifacts or convert to safetensors after independent re-verification.",
        "SUSPICIOUS": "Do not load with default trust_remote_code/unsafe torch.load. Review flagged files and re-scan after remediation.",
        "REVIEW": "Load only after reviewing flagged medium-severity items; prefer safetensors format.",
        "SAFE": "No dangerous pickle opcodes or unsafe loader calls detected in scanned files. Still load with weights_only=True and avoid trust_remote_code unless reviewed.",
    }[verdict]

    return {
        "target": target_path,
        "repo_counts": repo["counts"],
        "verdict": verdict,
        "recommendation": recommendation,
        "pickle_scans": pickle_results,
        "repo_findings": repo["repo_findings"],
    }


def print_report(rep: dict):
    print(f"Model / target: {rep['target']}")
    c = rep["repo_counts"]
    print(f"Files scanned: {c['pickle']} pickle, {c['safetensors']} safetensors, {c['python']} .py, {c['other']} other")
    print(f"VERDICT: {rep['verdict']}\n")
    print("Findings:")
    if not rep["pickle_scans"] and not rep["repo_findings"]:
        print("  [none]")
    for pr in rep["pickle_scans"]:
        for f in pr["findings"]:
            print(f"  [{f['severity']}] {pr['file']} @ offset {f['offset']} — {f['opcode']} {f['module']} {f['attribute']}")
            print(f"             → {f['reason']}")
    for rf in rep["repo_findings"]:
        print(f"  [{rf['severity']}] {rf['file']} — {rf['issue']}")
    print(f"\nRecommendation: {rep['recommendation']}")


if __name__ == "__main__":
    root = sys.argv[1] if len(sys.argv) > 1 else "samples"
    rep = build_report(root, root)
    print_report(rep)
    out_path = os.path.join("results", "sample_report.json")
    os.makedirs("results", exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(rep, f, indent=2)
    print(f"\nSaved JSON report to {out_path}")