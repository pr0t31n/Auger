#!/usr/bin/env python3
"""Regenerate Auger's finding catalogue FROM the code (single source of truth).

Auger emits findings via self.out.add_finding(..., catalogue_id="DB-XXX"), and add_finding
enriches each finding from _CATALOGUE (loaded from catalogue/auger_catalogue.json). Every
emitted catalogue_id MUST therefore have a catalogue entry, or the finding emits unenriched
and the finding library is wrong. Per the pr0t31n-validation decision (2026-12-11), the code
is the source of truth: this script walks the add_finding/finding_from_cat call sites, builds
a catalogue entry per catalogue_id (merging the literal kwargs across call sites), PRESERVES
any already-curated fields in the existing catalogue, and writes BOTH the runtime catalogue
(catalogue/auger_catalogue.json) and the top-level findings_catalogue.json so code + both
files agree.

Run from the repo root:  python3 scripts/gen_catalogue.py [--check]
  (no args) regenerate both catalogue files
  --check   exit 1 if any emitted catalogue_id is missing from the runtime catalogue
"""
import argparse
import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "catalogue" / "auger_catalogue.json"
TOPLEVEL = ROOT / "findings_catalogue.json"

# add_finding kwargs that map onto a catalogue entry field
FIELD_KWARGS = ("title", "risk", "description", "remediation", "phase", "cves",
                "owasp", "owasp_asvs", "iso_27001", "pci_dss", "hipaa", "nist",
                "validation_required", "validation_notes")
# add_finding positional order (title, risk, description, … are usually passed positionally)
POSITIONAL = ("title", "risk", "description", "phase", "output", "cves", "sources",
              "remediation", "owasp", "owasp_asvs", "iso_27001", "pci_dss", "hipaa",
              "nist", "catalogue_id", "command", "validation_required",
              "validation_notes", "db_version")
ENTRY_KEYS = ["id", "title", "risk", "owasp", "owasp_asvs", "iso_27001", "pci_dss",
              "hipaa", "nist", "sources", "cves", "phase", "description",
              "remediation", "validation_required", "validation_notes"]


def _literal(node):
    """Return a Python value for a literal/f-string node, else None (dynamic non-string)."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.JoinedStr):            # f-string → template with {…}
        out = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                out.append(str(v.value))
            else:
                # FormattedValue — use the expression source if simple, else {…}
                try:
                    out.append("{" + ast.unparse(v.value) + "}")
                except Exception:
                    out.append("{…}")
        return "".join(out)
    return None


def extract_from_code():
    tree = ast.parse((ROOT / "auger.py").read_text(encoding="utf-8"))
    by_id = {}
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        name = getattr(n.func, "attr", None) or getattr(n.func, "id", None)
        if name not in ("add_finding", "finding_from_cat"):
            continue
        kw = {k.arg: k.value for k in n.keywords if k.arg}
        # map positional args onto their parameter names (finding_from_cat takes cat_id first;
        # only add_finding uses the POSITIONAL order, so apply positionals for add_finding only)
        if name == "add_finding":
            for i, arg in enumerate(n.args):
                if i < len(POSITIONAL) and POSITIONAL[i] not in kw:
                    kw.setdefault(POSITIONAL[i], arg)
        cid = _literal(kw.get("catalogue_id"))
        if not isinstance(cid, str) or not cid:
            continue
        entry = by_id.setdefault(cid, {"id": cid})
        for fk in FIELD_KWARGS:
            if fk in kw and fk not in entry:
                val = _literal(kw[fk])
                if val is not None and val != "":
                    entry[fk] = val
    return by_id


def normalise(entry):
    out = {}
    for k in ENTRY_KEYS:
        if k == "sources":
            out[k] = entry.get("sources") or ["auger"]
        elif k == "cves":
            v = entry.get("cves")
            out[k] = v if isinstance(v, list) else ([v] if v else [])
        elif k == "validation_required":
            out[k] = bool(entry.get("validation_required", False))
        elif k == "risk":
            # a handful of checks compute risk at runtime (risk=risk var); the live finding
            # carries the real severity, so document a neutral nominal rather than leave blank.
            out[k] = entry.get("risk") or "MEDIUM"
        else:
            out[k] = entry.get(k, "")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ns = ap.parse_args()

    code = extract_from_code()
    existing = {e["id"]: e for e in json.load(open(RUNTIME))} if RUNTIME.exists() else {}

    emitted = set(code)
    missing = sorted(emitted - set(existing))
    if ns.check:
        if missing:
            print(f"CATALOGUE INCOMPLETE — {len(missing)} emitted ids absent from runtime catalogue:")
            for m in missing:
                print("  -", m)
            return 1
        print(f"OK — all {len(emitted)} emitted catalogue_ids present in the runtime catalogue")
        return 0

    # Merge: keep every curated field already in the catalogue; fill gaps + add missing from code.
    merged = {}
    for cid in sorted(emitted | set(existing)):
        cur = dict(existing.get(cid, {}))
        src = code.get(cid, {})
        for k, v in src.items():
            if not cur.get(k):        # only fill empty/absent — never overwrite curated data
                cur[k] = v
        cur["id"] = cid
        merged[cid] = normalise(cur)

    entries = [merged[c] for c in sorted(merged)]
    # Runtime catalogue (what the code's _CATALOGUE loads) — Auger's own flat schema.
    RUNTIME.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    # Top-level findings_catalogue.json is the engagement-suite CANONICAL schema; produce it
    # from the runtime catalogue with the shared converter so the two never diverge in schema.
    try:
        sys.path.insert(0, "/opt/pr0t31n/shared")
        import pr0t31n_catalogue as pc
        pc.upgrade_catalogue(str(RUNTIME), str(TOPLEVEL), "auger")
        # Auger's runtime schema has no `impact` and some entries omit description/remediation;
        # fill the canonical required fields from available data (honest derivation, not fabricated
        # facts): impact <- description, description <- title, remediation_brief <- remediation.
        doc = json.loads(TOPLEVEL.read_text())
        fills = doc.get("findings") if isinstance(doc, dict) else doc
        GENERIC_REMEDIATION = ("Review the configuration or privilege identified in this finding "
                               "and remediate in line with the vendor's hardening guidance.")
        list_fields = set(getattr(pc, "LIST_FIELDS", ()))
        for e in fills:
            if not e.get("description"):
                e["description"] = e.get("title", "")
            if not e.get("impact"):
                e["impact"] = e.get("description", "") or e.get("title", "")
            if not e.get("remediation_brief"):
                e["remediation_brief"] = e.get("remediation") or GENERIC_REMEDIATION
            # canonical list-fields may arrive as scalar strings from the runtime schema
            for lf in list_fields:
                v = e.get(lf)
                if isinstance(v, str):
                    e[lf] = [v] if v else []
        TOPLEVEL.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        tl_note = "canonical top-level regenerated (pr0t31n_catalogue.upgrade_catalogue + required-field fallbacks)"
    except Exception as exc:
        tl_note = f"WARNING top-level NOT regenerated ({exc})"
    added = len(emitted - set(existing))
    dead = len(set(existing) - emitted)
    print(f"wrote {len(entries)} entries to runtime catalogue "
          f"(+{added} added from code, {dead} catalogued ids no longer emitted kept-if-curated)")
    print(f"  {tl_note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
