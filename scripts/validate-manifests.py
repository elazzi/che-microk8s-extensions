#!/usr/bin/env python3
# SPDX-License-Identifier: EPL-2.0
"""Validate YAML and JSON syntax plus required Kubernetes manifest fields."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml


def validate_k8s_doc(path: Path, idx: int, doc: Any) -> list[str]:
    errors: list[str] = []
    prefix = f"{path} [doc #{idx}]"

    if not isinstance(doc, dict):
        return [f"{prefix}: expected YAML mapping, got {type(doc).__name__}"]

    api_version = doc.get("apiVersion")
    kind = doc.get("kind")
    if not api_version or not isinstance(api_version, str):
        errors.append(f"{prefix}: missing required string field 'apiVersion'")
    if not kind or not isinstance(kind, str):
        errors.append(f"{prefix}: missing required string field 'kind'")

    if kind == "Kustomization":
        resources = doc.get("resources")
        if not isinstance(resources, list) or not resources:
            errors.append(f"{prefix}: Kustomization must declare a non-empty 'resources' list")
        else:
            for rel in resources:
                target = path.parent / str(rel)
                if not target.exists():
                    errors.append(f"{prefix}: Kustomization resource not found: {rel}")
        return errors

    metadata = doc.get("metadata")
    if not isinstance(metadata, dict) or not metadata.get("name"):
        errors.append(f"{prefix}: missing required 'metadata.name'")

    spec = doc.get("spec")

    if kind == "Deployment":
        if not isinstance(spec, dict):
            errors.append(f"{prefix}: Deployment missing 'spec'")
        else:
            if not isinstance(spec.get("selector"), dict):
                errors.append(f"{prefix}: Deployment missing 'spec.selector'")
            tmpl = spec.get("template")
            containers = (
                tmpl.get("spec", {}).get("containers")
                if isinstance(tmpl, dict) and isinstance(tmpl.get("spec"), dict)
                else None
            )
            if not isinstance(containers, list) or not containers:
                errors.append(f"{prefix}: Deployment missing non-empty 'spec.template.spec.containers'")
            else:
                for c in containers:
                    if not isinstance(c, dict) or not c.get("name") or not c.get("image"):
                        errors.append(f"{prefix}: Deployment container missing 'name' or 'image'")

    elif kind == "Service":
        if not isinstance(spec, dict) or not isinstance(spec.get("ports"), list) or not spec["ports"]:
            errors.append(f"{prefix}: Service missing non-empty 'spec.ports'")
        if not isinstance(spec, dict) or not isinstance(spec.get("selector"), dict):
            errors.append(f"{prefix}: Service missing 'spec.selector'")

    elif kind == "NetworkPolicy":
        if not isinstance(spec, dict):
            errors.append(f"{prefix}: NetworkPolicy missing 'spec'")
        else:
            if not isinstance(spec.get("podSelector"), dict):
                errors.append(f"{prefix}: NetworkPolicy missing 'spec.podSelector'")
            if not isinstance(spec.get("policyTypes"), list) or not spec["policyTypes"]:
                errors.append(f"{prefix}: NetworkPolicy missing non-empty 'spec.policyTypes'")

    elif kind in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"):
        webhooks = doc.get("webhooks")
        if not isinstance(webhooks, list) or not webhooks:
            errors.append(f"{prefix}: {kind} missing non-empty 'webhooks'")
        else:
            for wh in webhooks:
                for req in ("name", "clientConfig", "rules", "admissionReviewVersions", "sideEffects"):
                    if not isinstance(wh, dict) or req not in wh:
                        errors.append(f"{prefix}: {kind} webhook entry missing '{req}'")

    elif kind == "StorageClass":
        if not doc.get("provisioner"):
            errors.append(f"{prefix}: StorageClass missing 'provisioner'")

    elif kind == "VolumeSnapshotClass":
        if not doc.get("driver"):
            errors.append(f"{prefix}: VolumeSnapshotClass missing 'driver'")
        if not doc.get("deletionPolicy"):
            errors.append(f"{prefix}: VolumeSnapshotClass missing 'deletionPolicy'")

    elif kind == "CheCluster":
        if not isinstance(spec, dict):
            errors.append(f"{prefix}: CheCluster missing 'spec'")
        else:
            for req in ("devEnvironments", "networking"):
                if not isinstance(spec.get(req), dict):
                    errors.append(f"{prefix}: CheCluster missing 'spec.{req}'")

    elif kind == "DevWorkspaceTemplate":
        if not isinstance(spec, dict) or not isinstance(spec.get("components"), list) or not spec["components"]:
            errors.append(f"{prefix}: DevWorkspaceTemplate missing non-empty 'spec.components'")

    elif kind == "ConfigMap":
        data = doc.get("data")
        if not isinstance(data, dict) or not data:
            errors.append(f"{prefix}: ConfigMap missing non-empty 'data'")
        else:
            for key, val in data.items():
                if isinstance(key, str) and (key.endswith(".yaml") or key.endswith(".yml")):
                    if not isinstance(val, str):
                        errors.append(f"{prefix}: ConfigMap key '{key}' must be a string")
                    else:
                        try:
                            embedded = yaml.safe_load(val)
                            if embedded is None:
                                errors.append(f"{prefix}: ConfigMap embedded YAML '{key}' is empty")
                        except yaml.YAMLError as exc:
                            errors.append(f"{prefix}: invalid embedded YAML in ConfigMap key '{key}': {exc}")

    elif kind == "IPPool":
        if not isinstance(spec, dict) or not spec.get("cidr"):
            errors.append(f"{prefix}: Calico IPPool missing 'spec.cidr'")

    elif kind == "NetworkAttachmentDefinition":
        cfg = spec.get("config") if isinstance(spec, dict) else None
        if not isinstance(cfg, str) or not cfg.strip():
            errors.append(f"{prefix}: NetworkAttachmentDefinition missing 'spec.config'")
        else:
            try:
                parsed = json.loads(cfg)
                if not isinstance(parsed, dict) or "type" not in parsed:
                    errors.append(f"{prefix}: NetworkAttachmentDefinition 'spec.config' JSON missing 'type'")
            except json.JSONDecodeError as exc:
                errors.append(f"{prefix}: invalid JSON inside NetworkAttachmentDefinition spec.config: {exc}")

    return errors


def validate_yaml_file(path: Path) -> tuple[int, list[str]]:
    errors: list[str] = []
    try:
        raw = path.read_text(encoding="utf-8")
        docs = [d for d in yaml.safe_load_all(raw) if d is not None]
    except yaml.YAMLError as exc:
        return 0, [f"{path}: YAML syntax error: {exc}"]

    if not docs:
        return 0, [f"{path}: file contains no YAML documents"]

    # Helm values files (e.g., *-values.yaml) are plain YAML mappings, not K8s manifests.
    if path.name.endswith("-values.yaml") or path.name.endswith("-values.yml"):
        for idx, doc in enumerate(docs, start=1):
            if not isinstance(doc, dict):
                errors.append(f"{path} [doc #{idx}]: Helm values file must be a YAML mapping")
        return len(docs), errors

    for idx, doc in enumerate(docs, start=1):
        errors.extend(validate_k8s_doc(path, idx, doc))

    return len(docs), errors


def validate_json_file(path: Path) -> tuple[int, list[str]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return 0, [f"{path}: JSON syntax error: {exc}"]
    if not isinstance(data, (dict, list)):
        return 0, [f"{path}: expected JSON object or array"]
    return 1, []


def collect_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for ext in ("*.yaml", "*.yml", "*.json"):
                files.extend(sorted(target.rglob(ext)))
    return sorted(set(files))


def main(argv: list[str]) -> int:
    roots = [Path(arg) for arg in argv[1:]] if len(argv) > 1 else [Path("deploy")]
    missing = [str(r) for r in roots if not r.exists()]
    if missing:
        print(f"ERROR: path(s) not found: {', '.join(missing)}", file=sys.stderr)
        return 2

    files = collect_files(roots)
    if not files:
        print("ERROR: no YAML or JSON files found to validate", file=sys.stderr)
        return 2

    total_docs = 0
    all_errors: list[str] = []

    for path in files:
        if path.suffix in (".yaml", ".yml"):
            count, errs = validate_yaml_file(path)
        else:
            count, errs = validate_json_file(path)
        total_docs += count
        all_errors.extend(errs)
        status = "OK" if not errs else "FAIL"
        print(f"[{status}] {path} ({count} document(s))")

    if all_errors:
        print("\nValidation FAILED:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"\nValidation PASSED: {len(files)} file(s), {total_docs} document(s) verified with 0 errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
