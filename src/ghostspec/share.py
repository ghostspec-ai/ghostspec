"""Deterministic escaped Markdown renderer and atomic static sharing bundle generator (v0.1)."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import html
import json
import os
import re
import secrets
import shutil
import stat
from pathlib import Path
from typing import Any

from ._design_tokens import GHOST_MARK_SVG, STATIC_SHARE_CSS
from ._fs import (
    atomic_swap_dirs,
    cleanup_dir_fd_entries,
    create_private_stage_dir,
    fsync_dir_fd,
    is_exclusive_user_parent,
    is_windows_reparse_or_symlink,
    open_pinned_parent_dir,
    prepare_windows_parent_dir,
    validate_windows_filename,
    write_all_fd,
)
from .validator import MAX_MINIFIED_SPEC_BYTES, MAX_RAW_SPEC_BYTES, dumps_json_exact

_STATIC_BUNDLE_CSS = STATIC_SHARE_CSS + ".gs-scope .gs-list{margin:0;padding-left:1.25rem;display:flex;flex-direction:column;gap:var(--gs-space-2)}"
_STYLE_CSP_HASH = base64.b64encode(hashlib.sha256(_STATIC_BUNDLE_CSS.encode("utf-8")).digest()).decode("ascii")
_MD_SCHEME_RE = re.compile(r"(?i)(https?|ftp|mailto|file|data|javascript)://")
_MD_WWW_RE = re.compile(r"(?i)(?<![A-Za-z0-9.-])www\.")
_MD_LEADING_LIST_RE = re.compile(r"^([-+])(?=\s|$)")
_MD_THEMATIC_DASH_RE = re.compile(r"^(-{3,})$")
_MD_TILDE_FENCE_RE = re.compile(r"^(~{3,})")
_MD_ORDERED_LIST_RE = re.compile(r"^(\d{1,9})([.)])(?=\s|$)")
_SHA_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$")


def escape_md(s: str) -> str:
    """Escape untrusted creator text for Markdown context (prevents raw HTML, links, images, GFM autolinks, backticks, and heading/list/fence spoofs)."""
    txt = " ".join(str(s).splitlines()).strip()
    txt = txt.replace("\\", "\\\\")
    for ch in ("<", ">", "[", "]", "`", "*", "_", "@"):
        txt = txt.replace(ch, "\\" + ch)
    txt = _MD_SCHEME_RE.sub(lambda m: f"{m.group(1)}\\://", txt)
    txt = _MD_WWW_RE.sub(lambda m: f"{m.group(0)[:-1]}\\.", txt)
    if txt.startswith("#"):
        txt = "\\" + txt
    txt = _MD_LEADING_LIST_RE.sub(r"\\\1", txt)
    txt = _MD_THEMATIC_DASH_RE.sub(r"\\\1", txt)
    txt = _MD_TILDE_FENCE_RE.sub(r"\\\1", txt)
    txt = _MD_ORDERED_LIST_RE.sub(r"\1\\\2", txt)
    return txt


def escape_code_span(s: str) -> str:
    """Render text as a CommonMark code span using a delimiter strictly longer than any contained backtick run."""
    txt = " ".join(str(s).splitlines())
    if not txt:
        return ""
    runs = re.findall(r"`+", txt)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    if txt.startswith("`") or txt.endswith("`") or (txt.startswith(" ") and txt.endswith(" ") and txt.strip()):
        return f"{fence} {txt} {fence}"
    return f"{fence}{txt}{fence}"


def _compact_json(val: Any, limit: int = 220) -> str:
    s = dumps_json_exact(val, ensure_ascii=False, separators=(",", ":"))
    if len(s) > limit:
        return s[: limit - 1] + "…"
    return s


def format_spec_json(obj: Any, *, max_line_width: int = 88, indent: int = 2, minify: bool = False) -> str:
    """Format a Ghostspec JSON value into a deterministic compact-but-readable layout (LF line endings).

    Preserves exact `Decimal` numeric tokens verbatim without IEEE-754 float precision drift.
    Collapses short objects/arrays onto one line when their single-line form fits within `max_line_width`,
    recovering ~15-25% of the raw spec budget while keeping the spec easy to read before sharing.
    With `minify=True`, emits minimal RFC 8259 JSON with no extraneous whitespace.
    """
    if minify:
        return dumps_json_exact(obj, ensure_ascii=False, separators=(",", ":")) + "\n"

    def _dump(val: Any, level: int) -> str:
        if not isinstance(val, (dict, list)):
            return dumps_json_exact(val, ensure_ascii=False)
        if not val:
            return "{}" if isinstance(val, dict) else "[]"
        inline = dumps_json_exact(val, ensure_ascii=False, separators=(", ", ": "))
        if level > 0 and (level * indent + len(inline)) <= max_line_width:
            return inline
        pad = " " * (level * indent)
        child_pad = " " * ((level + 1) * indent)
        if isinstance(val, list):
            items = [f"{child_pad}{_dump(item, level + 1)}" for item in val]
            return "[\n" + ",\n".join(items) + f"\n{pad}]"
        entries = [
            f"{child_pad}{json.dumps(k, ensure_ascii=False, allow_nan=False)}: {_dump(v, level + 1)}"
            for k, v in val.items()
        ]
        return "{\n" + ",\n".join(entries) + f"\n{pad}}}"

    return _dump(obj, 0) + "\n"


def _render_interface_md(ui: dict[str, Any], indent: str = "") -> list[str]:
    out = [f"{indent}- **Kind:** `{ui['kind']}`"]
    for vc in ui["views_or_commands"]:
        out.append(
            f"{indent}- **{escape_code_span(vc['name'])}:** {escape_md(vc['purpose'])} "
            f"(inputs: {escape_md(vc['inputs'])} -> outputs: {escape_md(vc['outputs'])})"
        )
    if ui.get("visual_notes"):
        out.append(f"{indent}- *Visual notes:* {escape_md(ui['visual_notes'])}")
    return out


def _format_negative_md(neg: Any) -> str:
    if isinstance(neg, str):
        return escape_md(neg)
    if isinstance(neg, dict):
        if "absent_key" in neg or "forbidden_key" in neg:
            kname = neg["forbidden_key"] if "forbidden_key" in neg else neg["absent_key"]
            return f"step {neg['step']}: parent {escape_code_span(_compact_json(neg['parent']))} must not contain key {escape_code_span(kname)}"
        if "differs_from" in neg or "forbidden_value" in neg:
            fval = neg["forbidden_value"] if "forbidden_value" in neg else neg["differs_from"]
            return f"step {neg['step']}: {escape_code_span(_compact_json(neg['at']))} != {escape_code_span(_compact_json(fval))}"
        if "calls_to" in neg:
            return f"calls_to {escape_code_span(_compact_json(neg['calls_to']))} == 0"
    return escape_md(str(neg))


def render_markdown(spec: dict[str, Any]) -> str:
    manifest = spec["manifest"]
    app_req = manifest["app_runtime_requirements"]
    lines = [
        f"# {escape_md(spec['title'])}",
        "",
        f"> {escape_md(spec['summary'])}",
        "",
        f"**ID:** {escape_code_span(spec['id'])} | **Schema:** `v{spec['schema_version']}` | **License:** `{spec['license']}` | **Support:** `{spec['support_policy']}`",
        "",
        "## Manifest & App Runtime Requirements",
        f"- **App Runtime:** filesystem=`{app_req['filesystem']}`, network=`{app_req['network']}`, local_server=`{app_req['local_server']}`, subprocess=`{app_req['subprocess']}`",
        "- **External Domains:** " + (", ".join(f"{escape_code_span(d['domain'])} ({d['auth_type']})" for d in manifest["external_domains"]) or "None"),
    ]
    if manifest.get("local_services"):
        svc_s = ", ".join(f"{escape_code_span(s['id'])} ({s['protocol']}: {escape_md(s['purpose'])})" for s in manifest["local_services"])
        lines.append(f"- **Local Services (Loopback Only):** {svc_s}")
    lines.extend([
        "- **Reference Packages:** " + (", ".join(escape_code_span(f"{p['ecosystem']}:{p['name']}") for p in manifest["reference_packages"]) or "None (stdlib)"),
        "- **Env Vars:** " + (", ".join(f"{escape_code_span(ev['name'])} (secret={ev['secret']})" for ev in manifest["env_vars"]) or "None"),
        "",
        "## Intent",
        f"- **Problem:** {escape_md(spec['intent']['problem'])}",
        f"- **Target user:** {escape_md(spec['intent']['target_user'])}",
        "- **Outcomes:**",
    ])
    for o in spec["intent"]["outcomes"]:
        lines.append(f"  - {escape_md(o)}")
    if spec["intent"]["non_goals"]:
        lines.append("- **Non-goals:**")
        for ng in spec["intent"]["non_goals"]:
            lines.append(f"  - {escape_md(ng)}")

    lines.append("\n## Interface & Workflow")
    ui = spec["workflow"]["ui_or_interface"]
    if "slot" in ui and "variants" in ui:
        lines.append(f"- **Conditional Interface (by slot {escape_code_span(ui['slot'])}):**")
        for v in ui["variants"]:
            lines.append(f"  - Option {escape_code_span(v['option'])}:")
            lines.extend(_render_interface_md(v["interface"], indent="    "))
    else:
        lines.extend(_render_interface_md(ui))

    dm_with_values = [
        (dm["entity"], f)
        for dm in (spec["workflow"].get("data_model") or [])
        for f in (dm.get("fields") or [])
        if f.get("values")
    ]
    if dm_with_values:
        lines.append("\n## Data Model Enums")
        for ent_name, fld in dm_with_values:
            vals = " | ".join(escape_code_span(v) for v in fld["values"])
            lines.append(f"- **{escape_code_span(ent_name + '.' + fld['name'])}** (`{escape_md(fld['type'])}`): {vals}")

    lines.append("\n## Hard-Won Gotchas")
    if spec["gotchas"]:
        for g in spec["gotchas"]:
            refs = ", ".join(escape_code_span(r) for r in g["manifest_refs"]) or "stdlib/logic"
            lines.append(f"- **{escape_md(g['id'])} ({escape_md(g['surface'])})** [{refs}]")
            lines.append(f"  - *Symptom:* {escape_md(g['symptom'])}")
            lines.append(f"  - *Cause:* {escape_md(g['root_cause'])}")
            lines.append(f"  - *Rule:* {escape_md(g['rule'])}")
    else:
        lines.append("- (none)")

    lines.append("\n## Adaptation Choices")
    if spec["adaptation_slots"]:
        for s in spec["adaptation_slots"]:
            opts = " | ".join(escape_code_span(o) for o in s["options"])
            lines.append(f"- **{escape_code_span(s['id'])}:** {escape_md(s['question'])} ({opts}; default: {escape_code_span(s['default'])})")
    else:
        lines.append("- (none)")

    lines.append("\n## Security Invariants")
    for inv in spec["security_invariants"]:
        lines.append(f"- {escape_md(inv)}")

    lines.append(f"\n## Acceptance Fixtures ({len(spec['acceptance_fixtures'])} cases)")
    for f in spec["acceptance_fixtures"]:
        ev_tag = f", evidence={escape_code_span(f['evidence'])}"
        scope_tag = ""
        if "applies_when" in f:
            aw = f["applies_when"]
            scope_tag = f", when {escape_code_span(aw['slot'] + '==' + aw['equals'])}"
        if "steps" in f:
            ops = " -> ".join(escape_code_span(st["op"]) for st in f["steps"])
            lines.append(f"- **{escape_code_span(f['id'])}** (`sequence`, {len(f['steps'])} steps{ev_tag}{scope_tag}): {escape_md(f['scenario'])}")
            lines.append(f"  - *Steps:* {ops}")
        else:
            lines.append(
                f"- **{escape_code_span(f['id'])}** ({escape_code_span(f['operation'])}, {escape_code_span(f['comparison'])}{ev_tag}{scope_tag}): {escape_md(f['scenario'])}"
            )
            lines.append(f"  - *Expected:* {escape_code_span(_compact_json(f['expected_output']))}")
        for neg in f["must_not_happen"]:
            lines.append(f"  - *Must not happen:* {_format_negative_md(neg)}")

    return "\n".join(lines) + "\n"


def _render_interface_html(ui: dict[str, Any]) -> str:
    e = html.escape
    items = "".join(
        f"<div><dt><code class=\"gs-inline-code\">{e(vc['name'])}</code></dt>"
        f"<dd>{e(vc['purpose'])} <span class=\"gs-muted\">(inputs: {e(vc['inputs'])} &rarr; outputs: {e(vc['outputs'])})</span></dd></div>"
        for vc in ui["views_or_commands"]
    )
    notes = (
        f"<p class=\"gs-caption\"><strong>Visual notes:</strong> {e(ui['visual_notes'])}</p>"
        if ui.get("visual_notes")
        else ""
    )
    return (
        f"<div class=\"gs-stack-sm\">"
        f"<div class=\"gs-cluster\"><span class=\"gs-badge gs-badge-info\">kind: {e(ui['kind'])}</span></div>"
        f"<dl class=\"gs-definition-list\">{items}</dl>"
        f"{notes}"
        f"</div>"
    )


def _format_negative_html(neg: Any) -> str:
    e = html.escape
    if isinstance(neg, str):
        return e(neg)
    if isinstance(neg, dict):
        if "absent_key" in neg or "forbidden_key" in neg:
            kname = neg["forbidden_key"] if "forbidden_key" in neg else neg["absent_key"]
            return (
                f"step {e(str(neg['step']))}: parent "
                f"<code class=\"gs-inline-code\">{e(_compact_json(neg['parent']))}</code> "
                f"must not contain key <code class=\"gs-inline-code\">{e(kname)}</code>"
            )
        if "differs_from" in neg or "forbidden_value" in neg:
            fval = neg["forbidden_value"] if "forbidden_value" in neg else neg["differs_from"]
            return (
                f"step {e(str(neg['step']))}: "
                f"<code class=\"gs-inline-code\">{e(_compact_json(neg['at']))}</code> "
                f"!= <code class=\"gs-inline-code\">{e(_compact_json(fval))}</code>"
            )
        if "calls_to" in neg:
            return (
                f"calls_to <code class=\"gs-inline-code\">{e(_compact_json(neg['calls_to']))}</code> == 0"
            )
    return e(str(neg))


def _html_chips(items: list[str], empty_html: str) -> str:
    if not items:
        return empty_html
    return '<ul class="gs-chip-list">' + "".join(f'<li class="gs-chip">{item}</li>' for item in items) + "</ul>"


def _render_gotchas_html(gotchas: list[dict[str, Any]]) -> str:
    e = html.escape
    if not gotchas:
        return '<p class="gs-muted">None declared.</p>'
    items: list[str] = []
    for g in gotchas:
        refs_html = _html_chips([e(r) for r in (g.get("manifest_refs") or [])], '<span class="gs-badge">stdlib/logic</span>')
        items.append(
            f'<li class="gs-gotcha"><div class="gs-gotcha-head"><strong>{e(g["id"])} &middot; {e(g["surface"])}</strong>{refs_html}</div>'
            f'<dl class="gs-definition-list"><div><dt>Symptom</dt><dd>{e(g["symptom"])}</dd></div>'
            f'<div><dt>Root cause</dt><dd>{e(g["root_cause"])}</dd></div>'
            f'<div><dt>Rule</dt><dd>{e(g["rule"])}</dd></div></dl></li>'
        )
    return f'<ul class="gs-gotcha-list">{"".join(items)}</ul>'


def _render_slots_html(slots: list[dict[str, Any]]) -> str:
    e = html.escape
    if not slots:
        return '<p class="gs-muted">None declared.</p>'
    rows = "".join(
        f'<div><dt><code class="gs-inline-code">{e(s["id"])}</code></dt>'
        f'<dd class="gs-stack-sm"><span>{e(s["question"])}</span><ul class="gs-chip-list">'
        + "".join(f'<li class="gs-chip">{e(o)}{" (default)" if o == s["default"] else ""}</li>' for o in s["options"])
        + ('<li class="gs-badge gs-badge-info">custom allowed</li>' if s.get("allow_custom") else '<li class="gs-badge">closed options</li>')
        + "</ul></dd></div>"
        for s in slots
    )
    return f'<dl class="gs-definition-list">{rows}</dl>'


def _render_fixtures_html(fixtures: list[dict[str, Any]]) -> str:
    e = html.escape
    items: list[str] = []
    for f in fixtures:
        badges = (
            [f'<span class="gs-badge">sequence &middot; {len(f["steps"])} steps</span>']
            if "steps" in f
            else [f'<span class="gs-badge">{e(f["operation"])}</span>', f'<span class="gs-badge">{e(f["comparison"])}</span>']
        )
        badges.append(f'<span class="gs-badge gs-badge-info">evidence: {e(f["evidence"])}</span>')
        if "applies_when" in f:
            aw = f["applies_when"]
            badges.append(f'<span class="gs-badge gs-badge-warning">when {e(aw["slot"])}=={e(aw["equals"])}</span>')
        if "steps" in f:
            steps_html = '<span class="gs-step-arrow" aria-hidden="true">&rarr;</span>'.join(
                f'<span class="gs-chip">{e(st["op"])}</span>' for st in f["steps"]
            )
            body = [f'<div class="gs-fixture-steps" aria-label="Sequence steps">{steps_html}</div>']
        else:
            body = [f'<p class="gs-caption">Expected output: <code class="gs-inline-code">{e(_compact_json(f["expected_output"]))}</code></p>']
        negs = f.get("must_not_happen") or []
        if negs:
            neg_lis = "".join(f"<li>{_format_negative_html(n)}</li>" for n in negs)
            body.append(f'<div class="gs-caption"><strong>Must not happen:</strong><ul class="gs-list">{neg_lis}</ul></div>')
        items.append(
            f'<li class="gs-fixture"><div class="gs-fixture-head">'
            f'<div class="gs-cluster"><strong>{e(f["id"])} &middot; {e(f["scenario"])}</strong>{"".join(badges)}</div></div>'
            f'{"".join(body)}</li>'
        )
    return "".join(items)


def render_static_html(
    spec: dict[str, Any],
    sha256_hex: str,
    json_filename: str,
    *,
    spec_bytes: int | None = None,
) -> str:
    e = html.escape
    manifest = spec["manifest"]
    app_req = manifest["app_runtime_requirements"]
    if spec_bytes is None:
        spec_bytes = len(dumps_json_exact(spec, ensure_ascii=False).encode("utf-8"))
    size_kb = f"{spec_bytes / 1000:.1f} KB"
    md_filename = f"{spec['id']}.md"

    domains_html = _html_chips(
        [f"{e(d['domain'])} ({e(d['auth_type'])})" for d in manifest["external_domains"]],
        '<span class="gs-badge gs-badge-success">None declared</span>',
    )
    local_svcs = manifest.get("local_services") or []
    svc_chips = [f"service:{e(s['id'])} ({e(s['protocol'])}: {e(s['purpose'])})" for s in local_svcs]
    local_svcs_row = f"<div><dt>Local services</dt><dd>{_html_chips(svc_chips, '')}</dd></div>" if local_svcs else ""
    pkgs_html = _html_chips(
        [f"{e(p['ecosystem'])}:{e(p['name'])}" for p in manifest["reference_packages"]],
        '<span class="gs-badge gs-badge-success">None (stdlib)</span>',
    )
    envs_html = _html_chips(
        [
            f"env:{e(ev['name'])}{' · secret' if ev.get('secret') else ''}{' · required' if ev.get('required', True) else ' · optional'}"
            for ev in manifest["env_vars"]
        ],
        '<span class="gs-badge">None declared</span>',
    )
    secret_env_count = sum(1 for ev in manifest["env_vars"] if ev.get("secret"))

    outcomes_html = "".join(f"<li>{e(o)}</li>" for o in spec["intent"]["outcomes"])
    non_goals = spec["intent"].get("non_goals") or []
    non_goals_html = (
        '<div><dt>Non-goals</dt><dd><ul class="gs-list">' + "".join(f"<li>{e(ng)}</li>" for ng in non_goals) + "</ul></dd></div>"
        if non_goals
        else ""
    )

    ui = spec["workflow"]["ui_or_interface"]
    if "slot" in ui and "variants" in ui:
        variant_blocks = "".join(
            f'<div class="gs-surface gs-surface-muted gs-stack-sm">'
            f'<p class="gs-eyebrow">When <code class="gs-inline-code">{e(ui["slot"])}=={e(v["option"])}</code></p>'
            f"{_render_interface_html(v['interface'])}</div>"
            for v in ui["variants"]
        )
        interface_html = (
            f'<p class="gs-caption">Conditional interface selected by slot '
            f'<code class="gs-inline-code">{e(ui["slot"])}</code>.</p>'
            f'<div class="gs-stack-sm">{variant_blocks}</div>'
        )
    else:
        interface_html = _render_interface_html(ui)

    dm_enum_rows = "".join(
        f'<div><dt><code class="gs-inline-code">{e(dm["entity"])}.{e(fld["name"])}</code> '
        f'<span class="gs-muted">({e(fld["type"])})</span></dt>'
        f'<dd>{_html_chips([e(v) for v in fld["values"]], "")}</dd></div>'
        for dm in (spec["workflow"].get("data_model") or [])
        for fld in (dm.get("fields") or [])
        if fld.get("values")
    )
    dm_enum_html = (
        f'\n      <hr class="gs-divider"><h3 class="gs-eyebrow">Data Model Enums</h3>'
        f'<dl class="gs-definition-list">{dm_enum_rows}</dl>'
        if dm_enum_rows
        else ""
    )
    size_limit_label = (
        f"{MAX_MINIFIED_SPEC_BYTES:,} bytes (50 KB) minified / {MAX_RAW_SPEC_BYTES:,} bytes (64 KiB) raw limit"
    )

    gotchas_html = _render_gotchas_html(spec["gotchas"])
    slots_html = _render_slots_html(spec["adaptation_slots"])
    invariants_html = "".join(f"<li>{e(inv)}</li>" for inv in spec["security_invariants"])
    fixtures_html = _render_fixtures_html(spec["acceptance_fixtures"])

    adopt_cmd = (
        f"# 1. Validate offline (and optionally check public packages online)\n"
        f"ghostspec validate {json_filename}\n"
        f"ghostspec validate {json_filename} --online\n\n"
        f"# 2. Compile choices & preview sandbox grants\n"
        f"ghostspec compile-brief {json_filename} -o behavioral_brief.json\n"
        f"ghostspec run-sandboxed {json_filename} --stage rebuilt:. --dry-run-grants -- python3 run_tests.py --out trace.json\n\n"
        f"# 3. After approving the Grant Approval SHA, run tests in the sandbox & grade offline\n"
        f"ghostspec run-sandboxed {json_filename} --stage rebuilt:. --require-grant-sha256 <grant-sha> --keep-dir -- python3 run_tests.py --out trace.json\n"
        f"ghostspec verify {json_filename} <kept-workspace-dir>/trace.json"
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-{_STYLE_CSP_HASH}'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>{e(spec['title'])} — Ghostspec v{e(spec['schema_version'])}</title>
<style>{_STATIC_BUNDLE_CSS}</style>
</head>
<body class="gs-scope">
  <header class="gs-container gs-nav">
    <a class="gs-brand" href="#top" aria-label="Ghostspec">
      {GHOST_MARK_SVG}
      <span>ghost<span class="gs-brand-accent">spec</span></span>
    </a>
    <div class="gs-cluster">
      <span class="gs-badge gs-badge-info">v{e(spec['schema_version'])} static bundle</span>
      <span class="gs-badge">offline &middot; zero JS</span>
    </div>
  </header>

  <main class="gs-container gs-section gs-stack" id="top">
    <section class="gs-stack-sm">
      <div class="gs-meta-bar">
        <span class="gs-badge gs-badge-featured">v{e(spec['schema_version'])}</span>
        <span>ID: <code class="gs-inline-code">{e(spec['id'])}</code></span>
        <span>License: <code class="gs-inline-code">{e(spec['license'])}</code></span>
        <span>Support: <code class="gs-inline-code">{e(spec['support_policy'])}</code></span>
        <span class="gs-mono">{e(size_kb)} / {size_limit_label}</span>
      </div>
      <h1 class="gs-heading">{e(spec['title'])}</h1>
      <p class="gs-lead">{e(spec['summary'])}</p>
      <div class="gs-cluster">
        <a class="gs-button" href="{e(json_filename)}" download>Download {e(json_filename)}</a>
        <a class="gs-button gs-button-secondary" href="{e(md_filename)}">Read Markdown</a>
        <a class="gs-button gs-button-secondary" href="SHA256SUMS">SHA-256</a>
      </div>
    </section>

    <section class="gs-audit-card" aria-labelledby="boundary-title">
      <div class="gs-audit-header">
        <div class="gs-stack-sm">
          <p class="gs-eyebrow">Static Boundary Summary</p>
          <h2 class="gs-subheading" id="boundary-title">Portable behavioral spec (no source code)</h2>
        </div>
        <span class="gs-badge gs-badge-info">STATIC SCHEMA PASS &middot; UNVERIFIED RUNTIME</span>
      </div>
      <div class="gs-audit-grid">
        <div class="gs-audit-stat"><strong>0</strong><span>Source files included</span></div>
        <div class="gs-audit-stat"><strong>{len(manifest['external_domains'])}</strong><span>External domains</span></div>
        <div class="gs-audit-stat"><strong>{len(local_svcs)}</strong><span>Local services</span></div>
        <div class="gs-audit-stat"><strong>{len(manifest['reference_packages'])}</strong><span>Reference packages</span></div>
        <div class="gs-audit-stat"><strong>{secret_env_count}</strong><span>Secret env vars</span></div>
        <div class="gs-audit-stat"><strong>{len(spec['acceptance_fixtures'])}</strong><span>Acceptance fixtures</span></div>
      </div>
      <p class="gs-caption">Static schema checks verify format hygiene and declared boundaries only; they do not guarantee prompt-injection immunity. Validate locally and run builds inside <code class="gs-inline-code">ghostspec run-sandboxed</code>.</p>
    </section>

    <section class="gs-surface gs-stack" id="adopt" aria-labelledby="adopt-title">
      <div class="gs-stack-sm">
        <h2 class="gs-subheading" id="adopt-title">Safe Local Adoption</h2>
        <p class="gs-caption">Validate untrusted JSON deterministically, inspect recipient-owned sandbox grants, and grade your rebuilt observation trace offline.</p>
      </div>
      <div class="gs-code-block">
        <div class="gs-code-header">
          <span>CLI workflow &middot; offline build &amp; verify</span>
        </div>
        <pre class="gs-code"><code>{e(adopt_cmd)}</code></pre>
      </div>
      <p class="gs-caption">JSON SHA-256: <code class="gs-inline-code">{e(sha256_hex)}</code> &middot; Or use the <code class="gs-inline-code">ghostspec-adopt</code> Agent Skill.</p>
    </section>

    <section class="gs-surface gs-stack" aria-labelledby="manifest-title">
      <h2 class="gs-subheading" id="manifest-title">Manifest &amp; App Runtime Requirements</h2>
      <div class="gs-kv-grid">
        <div class="gs-kv-item"><span class="gs-kv-label">Filesystem</span><span class="gs-kv-value">{e(app_req['filesystem'])}</span></div>
        <div class="gs-kv-item"><span class="gs-kv-label">Network</span><span class="gs-kv-value">{e(app_req['network'])}</span></div>
        <div class="gs-kv-item"><span class="gs-kv-label">Local server</span><span class="gs-kv-value">{e(str(app_req['local_server']).lower())}</span></div>
        <div class="gs-kv-item"><span class="gs-kv-label">Subprocess</span><span class="gs-kv-value">{e(str(app_req['subprocess']).lower())}</span></div>
      </div>
      <dl class="gs-definition-list">
        <div><dt>External domains</dt><dd>{domains_html}</dd></div>
        {local_svcs_row}
        <div><dt>Reference packages</dt><dd>{pkgs_html}</dd></div>
        <div><dt>Env vars (post-build)</dt><dd>{envs_html}</dd></div>
      </dl>
    </section>

    <section class="gs-surface gs-stack" aria-labelledby="intent-title">
      <h2 class="gs-subheading" id="intent-title">Intent &amp; Interface</h2>
      <dl class="gs-definition-list">
        <div><dt>Problem</dt><dd>{e(spec['intent']['problem'])}</dd></div>
        <div><dt>Target user</dt><dd>{e(spec['intent']['target_user'])}</dd></div>
        <div><dt>Outcomes</dt><dd><ul class="gs-list">{outcomes_html}</ul></dd></div>
        {non_goals_html}
      </dl>
      <hr class="gs-divider">
      <h3 class="gs-eyebrow">Workflow Interface</h3>
      {interface_html}{dm_enum_html}
    </section>

    <section class="gs-stack" aria-labelledby="gotchas-title">
      <h2 class="gs-subheading" id="gotchas-title">Hard-Won Gotchas ({len(spec['gotchas'])})</h2>
      {gotchas_html}
    </section>

    <section class="gs-surface gs-stack" aria-labelledby="choices-title">
      <h2 class="gs-subheading" id="choices-title">Adaptation Choices ({len(spec['adaptation_slots'])})</h2>
      {slots_html}
    </section>

    <section class="gs-callout gs-callout-warning gs-stack-sm" aria-labelledby="invariants-title">
      <h2 class="gs-callout-title" id="invariants-title">Security Invariants</h2>
      <ul class="gs-list">{invariants_html}</ul>
    </section>

    <section class="gs-stack" aria-labelledby="fixtures-title">
      <h2 class="gs-subheading" id="fixtures-title">Acceptance Fixtures ({len(spec['acceptance_fixtures'])})</h2>
      <ul class="gs-fixture-list">{fixtures_html}</ul>
    </section>
  </main>

  <footer class="gs-container gs-footer">
    <span class="gs-brand">
      {GHOST_MARK_SVG}
      <span>ghost<span class="gs-brand-accent">spec</span></span>
    </span>
    <p class="gs-caption">Offline static bundle &middot; Zero external requests &middot; Zero JavaScript</p>
  </footer>
</body>
</html>
"""


def _write_stage_file(stage_fd: int, name: str, data: bytes, mode: int = 0o644) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=stage_fd)
    try:
        write_all_fd(fd, data)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def _sha256_regular_fd(dir_fd: int, name: str, max_bytes: int = 2_097_152) -> str | None:
    """Compute SHA-256 of a bounded regular file pinned under `dir_fd` (O_NOFOLLOW|O_NONBLOCK)."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)


def _identify_ghostspec_bundle(parent_fd: int, name: str) -> tuple[bool, tuple[int, int] | None, set[str]]:
    """Pin `name` under `parent_fd`, verify it is an empty dir or an unmodified Ghostspec static bundle
    whose 3 payload SHA-256 digests match `SHA256SUMS`, and return `(is_identified, (st_dev, st_ino), files)`."""
    try:
        dfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    except OSError:
        return False, None, set()
    try:
        st_dir = os.fstat(dfd)
        identity = (st_dir.st_dev, st_dir.st_ino)
        entries = os.listdir(dfd)
        if not entries:
            return True, identity, set()
        if len(entries) != 4:
            return False, identity, set()
        entry_set = set(entries)
        required = {"index.html", "SHA256SUMS"}
        if not required.issubset(entry_set):
            return False, identity, set()
        json_files = [e for e in entries if e.endswith(".ghostspec.json")]
        md_files = [e for e in entries if e.endswith(".md")]
        if len(json_files) != 1 or len(md_files) != 1:
            return False, identity, set()
        expected_md = md_files[0]
        spec_id_prefix = json_files[0][: -len(".ghostspec.json")]
        if expected_md not in {f"{spec_id_prefix}.md", "SPEC.md"}:
            return False, identity, set()
        for e in entries:
            st_e = os.lstat(e, dir_fd=dfd)
            if not stat.S_ISREG(st_e.st_mode):
                return False, identity, set()
        # Verify SHA256SUMS parses cleanly AND every listed payload digest matches actual bytes!
        sfd = os.open("SHA256SUMS", os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
        try:
            st_s = os.fstat(sfd)
            if not stat.S_ISREG(st_s.st_mode) or st_s.st_size > 4096:
                return False, identity, set()
            raw_sums = os.read(sfd, 4097)
            if len(raw_sums) > 4096:
                return False, identity, set()
            lines = [ln for ln in raw_sums.decode("utf-8").splitlines() if ln.strip()]
        except (OSError, UnicodeDecodeError):
            return False, identity, set()
        finally:
            os.close(sfd)
        if len(lines) != 3:
            return False, identity, set()
        expected_digests: dict[str, str] = {}
        for ln in lines:
            m = _SHA_LINE_RE.fullmatch(ln)
            if m is None:
                return False, identity, set()
            expected_digests[m.group(2)] = m.group(1)
        if set(expected_digests.keys()) != {json_files[0], expected_md, "index.html"}:
            return False, identity, set()
        for fname, exp_sha in expected_digests.items():
            actual_sha = _sha256_regular_fd(dfd, fname)
            if actual_sha != exp_sha:
                return False, identity, set()
        return True, identity, entry_set
    finally:
        os.close(dfd)


def _write_windows_stage_file(stage_dir: Path, name: str, data: bytes) -> None:
    fd = os.open(
        str(stage_dir / name),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
        0o644,
    )
    try:
        write_all_fd(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish_static_bundle_windows(
    spec: dict[str, Any],
    raw_bytes: bytes,
    out_dir: Path,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Windows-safe static bundle publish (new or empty directory; refuses non-empty --force without atomic swap)."""
    abs_parent, leaf = prepare_windows_parent_dir(out_dir, create_missing=True)
    target = abs_parent / leaf
    json_filename = f"{spec['id']}.ghostspec.json"
    md_filename = f"{spec['id']}.md"
    validate_windows_filename(json_filename, target / json_filename, is_leaf=True)
    validate_windows_filename(md_filename, target / md_filename, is_leaf=True)

    existing_empty_dir = False
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    if st is not None:
        if is_windows_reparse_or_symlink(st):
            raise ValueError(f"Refusing symlink or junction output destination: {out_dir}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Output path exists and is not a directory: {out_dir}")
        if os.listdir(target):
            if not force:
                raise ValueError(
                    f"Output directory {out_dir} is non-empty (remove it first; atomic directory exchange is unsupported on Windows)."
                )
            raise ValueError(
                f"Atomic directory replacement is unsupported on Windows; remove {out_dir} manually before publishing."
            )
        existing_empty_dir = True

    stage_dir: Path | None = None
    for _ in range(16):
        cand = abs_parent / f".ghostspec-stage-{spec['id']}-{secrets.token_hex(8)}"
        try:
            os.mkdir(cand, 0o700)
            stage_dir = cand
            break
        except FileExistsError:
            continue
    if stage_dir is None:
        raise OSError("Could not allocate exclusive temporary staging directory.")

    json_sha = hashlib.sha256(raw_bytes).hexdigest()
    md_bytes = render_markdown(spec).encode("utf-8")
    md_sha = hashlib.sha256(md_bytes).hexdigest()
    html_bytes = render_static_html(spec, json_sha, json_filename, spec_bytes=len(raw_bytes)).encode("utf-8")
    html_sha = hashlib.sha256(html_bytes).hexdigest()
    sums_bytes = (
        f"{json_sha}  {json_filename}\n"
        f"{md_sha}  {md_filename}\n"
        f"{html_sha}  index.html\n"
    ).encode("utf-8")

    committed = False
    try:
        _write_windows_stage_file(stage_dir, json_filename, raw_bytes)
        _write_windows_stage_file(stage_dir, md_filename, md_bytes)
        _write_windows_stage_file(stage_dir, "index.html", html_bytes)
        _write_windows_stage_file(stage_dir, "SHA256SUMS", sums_bytes)
        if existing_empty_dir:
            try:
                os.rmdir(target)
            except OSError as exc:
                raise ValueError(
                    f"Output directory {out_dir} became non-empty or could not be replaced: {exc}"
                ) from exc
        try:
            os.rename(str(stage_dir), str(target))
            committed = True
        except OSError as exc:
            raise ValueError(
                f"Output directory {out_dir} already exists or could not be published atomically: {exc}"
            ) from exc
    finally:
        if not committed:
            with contextlib.suppress(OSError):
                shutil.rmtree(stage_dir)

    return {
        "out_dir": str(target.resolve()),
        "files": [json_filename, "index.html", md_filename, "SHA256SUMS"],
        "checksums": {
            json_filename: json_sha,
            md_filename: md_sha,
            "index.html": html_sha,
        },
        "sha256": json_sha,
    }


def publish_static_bundle(spec: dict[str, Any], raw_bytes: bytes, out_dir: Path, force: bool = False) -> dict[str, Any]:
    """Atomically stage static sharing bundle from validated bytes; hashes all 3 payload files.

    Stages inside an ownership- and mode-verified private 0700 parent directory so no other writer
    can substitute the staged bundle before commit. No-force uses one kernel rename; --force
    requires an empty dir or digest-verified unmodified Ghostspec bundle, atomically exchanges
    the private staged bundle into place (zero empty-bundle crash window), then re-verifies the
    displaced directory inside the private 0700 parent before unlinking only verified files.
    """
    if os.name == "nt":
        return _publish_static_bundle_windows(spec, raw_bytes, out_dir, force=force)

    parent_fd, leaf, abs_parent = open_pinned_parent_dir(out_dir, create_missing=True, dir_mode=0o755)
    stage_parent_name: str | None = None
    stage_parent_fd: int | None = None
    bundle_child = "bundle"
    created_bundle_child = False
    bundle_identity: tuple[int, int] | None = None
    json_filename = f"{spec['id']}.ghostspec.json"
    md_filename = f"{spec['id']}.md"
    staged_files = {json_filename, md_filename, "index.html", "SHA256SUMS"}
    preserved_previous: dict[str, Any] | None = None

    try:
        try:
            st = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink output destination: {out_dir}")
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"Output path exists and is not a directory: {out_dir}")
            if not force:
                existing_fd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
                try:
                    if os.listdir(existing_fd):
                        raise ValueError(
                            f"Output directory {out_dir} is non-empty (pass --force to replace the whole bundle)."
                        )
                finally:
                    os.close(existing_fd)
            else:
                ok_prior, _prior_id, _prior_files = _identify_ghostspec_bundle(parent_fd, leaf)
                if not ok_prior:
                    raise ValueError(
                        f"Refusing --force replacement on {out_dir}: target is non-empty and not an unmodified identified Ghostspec static bundle."
                    )

        # Allocate ownership- & mode-verified private 0700 staging parent under pinned parent_fd
        stage_parent_name, stage_parent_fd = create_private_stage_dir(parent_fd, f".ghostspec-stage-{spec['id']}-")
        os.mkdir(bundle_child, 0o700, dir_fd=stage_parent_fd)
        created_bundle_child = True

        json_sha = hashlib.sha256(raw_bytes).hexdigest()
        md_bytes = render_markdown(spec).encode("utf-8")
        md_sha = hashlib.sha256(md_bytes).hexdigest()
        html_bytes = render_static_html(
            spec, json_sha, json_filename, spec_bytes=len(raw_bytes)
        ).encode("utf-8")
        html_sha = hashlib.sha256(html_bytes).hexdigest()
        sums_bytes = (
            f"{json_sha}  {json_filename}\n"
            f"{md_sha}  {md_filename}\n"
            f"{html_sha}  index.html\n"
        ).encode("utf-8")

        stage_fd = os.open(bundle_child, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=stage_parent_fd)
        try:
            st_stage = os.fstat(stage_fd)
            bundle_identity = (st_stage.st_dev, st_stage.st_ino)
            _write_stage_file(stage_fd, json_filename, raw_bytes, 0o644)
            _write_stage_file(stage_fd, md_filename, md_bytes, 0o644)
            _write_stage_file(stage_fd, "index.html", html_bytes, 0o644)
            _write_stage_file(stage_fd, "SHA256SUMS", sums_bytes, 0o644)
            os.fchmod(stage_fd, 0o755)
            fsync_dir_fd(stage_fd)
        finally:
            os.close(stage_fd)

        try:
            st_now = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            st_now = None
        if st_now is not None:
            if stat.S_ISLNK(st_now.st_mode):
                raise ValueError(f"Refusing symlink output destination: {out_dir}")
            if not stat.S_ISDIR(st_now.st_mode):
                raise ValueError(f"Output path exists and is not a directory: {out_dir}")

        if not force:
            # Kernel-enforced no-clobber install from private stage_parent_fd -> parent_fd
            try:
                os.rename(bundle_child, leaf, src_dir_fd=stage_parent_fd, dst_dir_fd=parent_fd)
                created_bundle_child = False
            except OSError as exc:
                raise ValueError(
                    f"Output directory {out_dir} already exists and is non-empty (pass --force to replace the whole bundle)."
                ) from exc
        else:
            if st_now is None:
                os.rename(bundle_child, leaf, src_dir_fd=stage_parent_fd, dst_dir_fd=parent_fd)
                created_bundle_child = False
            else:
                ok_prior, prior_id, _prior_files = _identify_ghostspec_bundle(parent_fd, leaf)
                if not ok_prior or prior_id is None:
                    raise ValueError(
                        f"Refusing --force replacement on {out_dir}: target is non-empty and not an unmodified identified Ghostspec static bundle."
                    )
                if not atomic_swap_dirs(stage_parent_fd, bundle_child, parent_fd, leaf):
                    raise ValueError(
                        f"Atomic directory exchange is unsupported on this filesystem; remove {out_dir} manually before publishing."
                    )
                fsync_dir_fd(parent_fd)
                created_bundle_child = False
                # Displaced prior directory now resides EXCLUSIVELY inside our private 0700 stage_parent_fd!
                # Only unlink if parent_fd is exclusively user-owned (no other local user could hold a
                # concurrent writer FD) AND BOTH inode identity AND all 3 payload SHA-256 digests match.
                if is_exclusive_user_parent(parent_fd):
                    ok_disp, disp_id, disp_files = _identify_ghostspec_bundle(stage_parent_fd, bundle_child)
                    if ok_disp and disp_id == prior_id:
                        removed_old, kept_entries = cleanup_dir_fd_entries(
                            stage_parent_fd,
                            bundle_child,
                            expected_files=disp_files,
                            expected_identity=prior_id,
                        )
                    else:
                        removed_old, kept_entries = False, ["<modified-or-unexpected-displaced-dir>"]
                else:
                    removed_old, kept_entries = False, ["<shared-parent-preserved-for-recovery>"]
                if not removed_old:
                    preserved_previous = {
                        "recovery_dir_name": f"{stage_parent_name}/{bundle_child}",
                        "preserved_entries": kept_entries,
                    }
        fsync_dir_fd(parent_fd)
    except Exception:
        if stage_parent_fd is not None and created_bundle_child:
            cleanup_dir_fd_entries(
                stage_parent_fd,
                bundle_child,
                expected_files=staged_files,
                expected_identity=bundle_identity,
            )
        raise
    finally:
        if stage_parent_fd is not None:
            os.close(stage_parent_fd)
        if stage_parent_name is not None and preserved_previous is None:
            try:
                os.rmdir(stage_parent_name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)

    result: dict[str, Any] = {
        "out_dir": str((abs_parent / leaf).resolve()),
        "files": [json_filename, "index.html", md_filename, "SHA256SUMS"],
        "checksums": {
            json_filename: json_sha,
            md_filename: md_sha,
            "index.html": html_sha,
        },
        "sha256": json_sha,
    }
    if preserved_previous is not None:
        result["preserved_previous"] = preserved_previous
    return result
