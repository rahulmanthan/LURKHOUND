"""
Report Generator: the downloadable security assessment.

`generate_html_report` builds one self-contained HTML document in the dashboard's
"Crimson Ops" look (dark on screen, a clean light layout when printed or turned
into a PDF). It contains:

  1. Cover and executive summary: risk score, what drives it, the fastest route
     to Tier 0, key numbers and severity spread
  2. Priority actions: the few fixes that break the most attack paths
  3. Findings, grouped by severity, with impact, affected objects, MITRE ATT&CK,
     compliance controls, remediation steps and PowerShell
  4. Attack paths: every path as a readable chain, plus step-by-step walkthroughs
     (tactic, difficulty, noise, log events, fix) for the worst ones
  5. Privilege tiering, compliance coverage, AD CS and domain configuration
  6. Appendix: ATT&CK techniques observed, methodology and limitations

Layout uses tables rather than flex/grid where it matters so that both PDF
engines (WeasyPrint and the xhtml2pdf fallback on Windows) render it.
Every optional section is guarded: a problem in one enrichment never breaks the report.
"""
import html
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List

SEV_ORDER = ["Critical", "High", "Medium", "Low"]
SEV_COLOR = {"Critical": "#FF4D5E", "High": "#FF8A3D", "Medium": "#F5B941", "Low": "#54D98C"}
EASE_COLOR = {"Easy": "#FF4D5E", "Moderate": "#F5B941", "Hard": "#54D98C"}
FRAMEWORK_ORDER = ["iso27001", "nist_800_53", "cis_v8"]


# ── small helpers ────────────────────────────────────────────────────────────

def _esc(text: Any) -> str:
    return html.escape(str(text)) if text not in (None, "") else ""


def _sev_color(sev: str) -> str:
    return SEV_COLOR.get(sev, "#8B8B97")


def _badge(sev: str) -> str:
    c = _sev_color(sev)
    return f'<span class="badge" style="color:{c};border-color:{c}66;background:{c}14">{_esc(sev)}</span>'


def _chip(text: str, cls: str = "chip") -> str:
    return f'<span class="{cls}">{_esc(text)}</span>'


def _plural(n: int, word: str, many: str = "") -> str:
    return f"{n} {word if n == 1 else (many or word + 's')}"


def _safe(fn: Callable[[], str]) -> str:
    try:
        return fn() or ""
    except Exception:  # an enrichment problem must never break the report
        return ""


def _remediation_steps(text: str) -> List[str]:
    if not text:
        return []
    text = text.replace("\\n", "\n")
    steps = []
    for line in text.split("\n"):
        line = line.strip()
        if not line:
            continue
        head = line.split(".", 1)
        if len(head) == 2 and head[0].isdigit():
            line = head[1].strip()
        steps.append(line)
    return steps


def _meter(pct: float, color: str, height: int = 6) -> str:
    pct = max(0.0, min(100.0, float(pct)))
    return (f'<div class="meter" style="height:{height}px"><div style="width:{pct:.0f}%;height:{height}px;'
            f'background:{color}"></div></div>')


def _section(sid: str, num: int, title: str, lead: str, body: str) -> str:
    return (f'<section class="sec" id="{sid}"><div class="sec-head"><span class="sec-num">{num:02d}</span>'
            f'<h2>{_esc(title)}</h2></div><p class="lead">{lead}</p>{body}</section>')


def _chain(path: Dict[str, Any]) -> str:
    """User →(MemberOf)→ Group →(AdminTo)→ Host, as styled pills."""
    edges = path.get("edges") or []
    if not edges:
        return f'<span class="node">{_esc(path.get("source"))}</span><span class="arrow">&rarr;</span><span class="node tgt">{_esc(path.get("target"))}</span>'
    parts = [f'<span class="node">{_esc(edges[0].get("from"))}</span>']
    for i, e in enumerate(edges):
        last = i == len(edges) - 1
        parts.append(f'<span class="edge">{_esc(e.get("type") or e.get("label"))}</span>')
        parts.append(f'<span class="node{" tgt" if last else ""}">{_esc(e.get("to"))}</span>')
    return "".join(parts)


# ── sections ─────────────────────────────────────────────────────────────────

def _verdict(score: int, findings, paths, easy_critical) -> str:
    crit = sum(1 for f in findings if f.get("severity") == "Critical")
    if easy_critical:
        return ("An ordinary account can reach Tier 0 through an attack path rated <b>easy</b>. "
                "Fixing the first actions in section 02 should be treated as urgent.")
    if crit:
        return (f"The domain has {_plural(crit, 'critical finding')}. None of the routes to Tier 0 is rated easy, "
                "but the critical issues should be fixed first.")
    if paths:
        return "Attack paths exist, but none is rated critical. Work through the priority actions to close them."
    if score < 25:
        return "No attack paths to privileged objects were found and the overall exposure is low."
    return "No attack paths were found, but the findings below still weaken the domain's defences."


def _executive(session, summary, findings, paths) -> str:
    rb = summary.get("risk_breakdown") or {}
    score = int(summary.get("risk_score", rb.get("score", 0)) or 0)
    level = summary.get("risk_level", rb.get("level", "Low"))
    lc = _sev_color(level)
    sev = Counter(f.get("severity", "Low") for f in findings)
    psev = Counter(p.get("severity", "Low") for p in paths)
    easy_critical = [p for p in paths if p.get("severity") == "Critical" and p.get("ease") == "Easy"]

    # severity spread bar
    total_f = max(1, len(findings))
    spread = "".join(
        f'<td style="width:{sev.get(s, 0) * 100 / total_f:.2f}%;background:{SEV_COLOR[s]}"></td>'
        for s in SEV_ORDER if sev.get(s))
    spread_bar = f'<table class="spread"><tr>{spread or "<td></td>"}</tr></table>'
    legend = " ".join(
        f'<span class="legend"><i style="background:{SEV_COLOR[s]}"></i>{s} <b>{sev.get(s, 0)}</b></span>'
        for s in SEV_ORDER)

    # score drivers
    comps = rb.get("components") or {}
    comp_rows = ""
    labels = {"findings": "Findings", "paths": "Attack paths", "privilege": "Privilege sprawl"}
    for key in ("findings", "paths", "privilege"):
        c = comps.get(key)
        if not c:
            continue
        cs = c.get("score", 0)
        comp_rows += (f'<tr><td class="w30">{labels[key]}</td><td>{_meter(cs, _sev_color("Critical" if cs >= 75 else "High" if cs >= 50 else "Medium" if cs >= 25 else "Low"))}</td>'
                      f'<td class="num r">{cs}</td><td class="muted r">&times;{c.get("weight", 0)}</td></tr>')
    floor = rb.get("floor") or {}
    floor_note = (f'<p class="note warn">Score floor applied: {_esc(floor.get("reason"))} (minimum {floor.get("value")}).</p>'
                  if floor.get("applied") else "")
    drivers = rb.get("drivers") or []
    driver_rows = "".join(
        f'<tr><td class="mono">{_esc(d.get("source"))}{" <span class=muted>(built-in)</span>" if d.get("by_design") else ""}</td>'
        f'<td>{_badge(d.get("severity", "Low"))}</td><td style="color:{EASE_COLOR.get(d.get("ease"), "#A3A3AE")}">{_esc(d.get("ease"))}</td>'
        f'<td class="num r">{d.get("paths", 0)}</td></tr>' for d in drivers[:5])

    # fastest route to Tier 0
    route = ""
    best = sorted([p for p in paths if p.get("severity") in ("Critical", "High")],
                  key=lambda p: (SEV_ORDER.index(p.get("severity", "Low")), p.get("exploit_cost", 99), p.get("length", 99)))
    if best:
        p = best[0]
        route = (f'<div class="callout"><div class="callout-label">Fastest route to Tier 0</div>'
                 f'<div class="chain">{_chain(p)}</div>'
                 f'<p class="small muted">{_badge(p.get("severity"))} &nbsp;{_plural(p.get("length", 0), "hop")} &middot; '
                 f'ease for attacker: <b style="color:{EASE_COLOR.get(p.get("ease"), "#A3A3AE")}">{_esc(p.get("ease", "n/a"))}</b> &middot; '
                 f'{_esc(p.get("description", ""))}</p></div>')

    kpis = [
        (summary.get("total_users", 0), "Users"), (summary.get("total_groups", 0), "Groups"),
        (summary.get("total_computers", 0), "Computers"), (summary.get("privileged_accounts", 0), "Privileged accounts"),
        (len(summary.get("domain_admins") or []), "Domain Admins"), (len(paths), "Attack paths"),
        (psev.get("Critical", 0), "Critical paths"), (len(findings), "Findings"),
    ]
    kpi_cells = ""
    for i in range(0, len(kpis), 4):
        kpi_cells += "<tr>" + "".join(
            f'<td class="kpi"><div class="kpi-val{" crit" if "Critical" in l and v else ""}">{v}</div><div class="kpi-lbl">{l}</div></td>'
            for v, l in kpis[i:i + 4]) + "</tr>"

    das = summary.get("domain_admins") or []
    da_line = (f'<p class="small muted">Domain Admins: {", ".join(_chip(d, "chip mono") for d in das[:12])}'
               f'{" &hellip;" if len(das) > 12 else ""}</p>') if das else ""

    body = f"""
<table class="hero"><tr>
  <td class="hero-score">
    <div class="score" style="color:{lc}">{score}<span>/100</span></div>
    <div class="level" style="color:{lc}">{_esc(level)} risk</div>
    {_meter(score, lc, 8)}
  </td>
  <td class="hero-text">
    <p class="verdict">{_verdict(score, findings, paths, easy_critical)}</p>
    <p class="small muted">{_plural(len(findings), 'finding')} &middot; {_plural(len(paths), 'attack path')}
    ({psev.get('Critical', 0)} critical, {psev.get('High', 0)} high) &middot; {_plural(len(easy_critical), 'easy critical path')}</p>
  </td>
</tr></table>
<table class="kpis">{kpi_cells}</table>
{da_line}
{route}
<h3>Findings by severity</h3>
{spread_bar}<div class="legend-row">{legend}</div>
<table class="cols"><tr>
  <td class="col"><h3>What drives the score</h3>
    <table class="plain">{comp_rows or '<tr><td class="muted">No breakdown available.</td></tr>'}</table>{floor_note}
    <p class="small muted">Model {_esc(rb.get('model_version', ''))}: findings, attack paths (weighted by how easy each is to abuse)
    and privilege sprawl, combined with the weights shown.</p></td>
  <td class="col"><h3>Accounts that create the most risk</h3>
    <table class="data"><thead><tr><th>Starting account</th><th>Worst</th><th>Ease</th><th class="r">Paths</th></tr></thead>
    <tbody>{driver_rows or '<tr><td colspan="4" class="muted">No attack paths.</td></tr>'}</tbody></table></td>
</tr></table>"""
    return _section("summary", 1, "Executive summary",
                    "How exposed the domain is, why, and where an attacker would start.", body)


def _priority_actions(session, paths, findings) -> str:
    from simulation import chokepoints
    ck = chokepoints(paths, G=session.get("_graph_obj"), findings=findings,
                     users=session.get("users", []), groups=session.get("groups", []),
                     computers=session.get("computers", []), domain_info=session.get("domain_info", {}))
    plan = ck.get("plan") or []
    totals = ck.get("totals") or {}
    rows = ""
    for st in plan[:10]:
        pct = st.get("cumulative_pct", 0)
        rows += (f'<tr><td class="num">{st.get("rank")}</td><td><b>{_esc(st.get("label"))}</b>'
                 f'<div class="small muted">{_esc(st.get("edge_type") or st.get("kind"))} &middot; {_esc((st.get("path_type") or "").replace("_", " "))}</div></td>'
                 f'<td class="num r">{st.get("newly_broken", 0)}</td>'
                 f'<td class="w25">{_meter(pct, "#54D98C")}<div class="small r">{pct}% of paths closed</div></td></tr>')
    hard = ck.get("hardening_items") or []
    hard_rows = "".join(
        f'<tr><td>{_badge(h.get("severity", "Low"))}</td><td>{_esc(h.get("label"))}</td>'
        f'<td class="num r">{len(h.get("affected") or [])}</td></tr>'
        for h in sorted(hard, key=lambda h: SEV_ORDER.index(h.get("severity", "Low")) if h.get("severity") in SEV_ORDER else 9)[:8])
    body = ""
    if rows:
        body += (f'<p class="small muted">{totals.get("coverable", 0)} of {totals.get("paths", 0)} attack paths can be closed by changing '
                 f'permissions or memberships; the rest start from built-in privileged accounts. Applying the fixes in this order '
                 f'closes the most paths soonest.</p>'
                 f'<table class="data"><thead><tr><th>#</th><th>Fix</th><th class="r">Paths closed</th><th>Running total</th></tr></thead>'
                 f'<tbody>{rows}</tbody></table>')
    if hard_rows:
        body += ('<h3>Hardening changes</h3><table class="data"><thead><tr><th>Severity</th><th>Change</th>'
                 f'<th class="r">Objects</th></tr></thead><tbody>{hard_rows}</tbody></table>')
    if not body:
        body = '<p class="muted">No fixable attack paths or hardening changes were identified.</p>'
    body += ('<p class="note">Each fix can be tried safely in LurkHound\'s Remediation Simulator first, which recalculates '
             'the attack paths and risk score with the change applied.</p>')
    return _section("actions", 2, "Priority actions",
                    "The few changes that remove the most risk, in the order to make them.", body)


def _findings(findings, finding_controls) -> str:
    if not findings:
        return _section("findings", 3, "Findings", "Misconfigurations found in the directory.",
                        '<p class="muted">No findings were detected.</p>')
    fw_label = {"iso27001": "ISO 27001", "nist_800_53": "NIST 800-53", "cis_v8": "CIS v8"}
    groups: "OrderedDict[str, List[Dict]]" = OrderedDict((s, []) for s in SEV_ORDER)
    for f in findings:
        groups.setdefault(f.get("severity", "Low"), []).append(f)

    # index
    idx_rows = ""
    n = 0
    numbering = {}
    for sev, items in groups.items():
        for f in items:
            n += 1
            numbering[id(f)] = n
            idx_rows += (f'<tr><td class="num">F{n:02d}</td><td>{_badge(sev)}</td><td><a href="#f{n}">{_esc(f.get("title"))}</a></td>'
                         f'<td class="num r">{len(f.get("affected_objects") or [])}</td></tr>')
    body = (f'<table class="data index"><thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th class="r">Objects</th></tr></thead>'
            f'<tbody>{idx_rows}</tbody></table>')

    for sev, items in groups.items():
        if not items:
            continue
        body += f'<h3 class="sev-h" style="color:{_sev_color(sev)}">{sev} &middot; {len(items)}</h3>'
        for f in items:
            n = numbering[id(f)]
            c = _sev_color(sev)
            affected = f.get("affected_objects") or []
            aff = " ".join(_chip(a, "chip mono") for a in affected[:12])
            if len(affected) > 12:
                aff += f' <span class="muted small">+{len(affected) - 12} more</span>'
            mitre = " ".join(
                f'<a class="tech" href="{_esc(t.get("url"))}">{_esc(t.get("id"))}</a> <span class="small muted">{_esc(t.get("name"))}</span>'
                for t in (f.get("mitre_techniques") or [])[:4])
            ctrls = finding_controls.get(f.get("id"), {}) if finding_controls else {}
            ctrl_html = " ".join(
                f'<span class="ctrl"><b>{fw_label.get(fw, fw)}</b> {_esc(", ".join(ids))}</span>'
                for fw, ids in ctrls.items() if ids)
            steps = _remediation_steps(f.get("remediation", ""))
            rem = ("<ol>" + "".join(f"<li>{_esc(s)}</li>" for s in steps) + "</ol>") if steps else ""
            ps = f'<pre class="ps">{_esc(f["powershell_fix"])}</pre>' if f.get("powershell_fix") else ""
            reduction = (f'<p class="small"><b>Risk reduction:</b> {_esc(f.get("risk_reduction"))}</p>'
                         if f.get("risk_reduction") else "")
            fix_block = (f'<div class="fix"><div class="fix-label">Remediation</div>{rem}{reduction}{ps}</div>'
                         if (rem or ps) else "")
            body += f"""
<div class="card" id="f{n}" style="border-left-color:{c}">
  <div class="card-head"><span class="fid">F{n:02d}</span>{_badge(sev)}<span class="card-title">{_esc(f.get('title'))}</span></div>
  <p>{_esc(f.get('description'))}</p>
  {f'<p class="small"><b>Why it matters:</b> {_esc(f.get("explanation"))}</p>' if f.get('explanation') else ''}
  {f'<p class="small"><b>Impact:</b> {_esc(f.get("impact"))}</p>' if f.get('impact') else ''}
  {f'<p class="small"><b>Affected ({len(affected)}):</b> {aff}</p>' if affected else ''}
  {f'<p class="small"><b>MITRE ATT&amp;CK:</b> {mitre}</p>' if mitre else ''}
  {f'<p class="small"><b>Controls:</b> {ctrl_html}</p>' if ctrl_html else ''}
  {fix_block}
</div>"""
    return _section("findings", 3, "Findings",
                    f"{_plural(len(findings), 'misconfiguration')} found in the directory, worst first.", body)


def _paths(session, paths) -> str:
    if not paths:
        return _section("paths", 4, "Attack paths", "Routes from ordinary accounts to privileged objects.",
                        '<p class="muted">No attack paths were discovered.</p>')
    ordered = sorted(enumerate(paths), key=lambda ip: (SEV_ORDER.index(ip[1].get("severity", "Low")) if ip[1].get("severity") in SEV_ORDER else 9,
                                                        ip[1].get("exploit_cost", 99)))
    rows = ""
    for n, (_, p) in enumerate(ordered[:40], 1):
        mitre = " ".join(_chip(t.get("id", ""), "tech") for t in (p.get("mitre_techniques") or [])[:3])
        rows += (f'<tr><td class="num">P{n:02d}</td><td>{_badge(p.get("severity", "Low"))}</td>'
                 f'<td><div class="chain">{_chain(p)}</div><div class="small muted">{_esc(p.get("description", ""))}</div></td>'
                 f'<td style="color:{EASE_COLOR.get(p.get("ease"), "#A3A3AE")}">{_esc(p.get("ease", ""))}</td>'
                 f'<td>{mitre}</td></tr>')
    more = (f'<p class="small muted">Showing 40 of {len(paths)} paths. All of them are in the JSON export and the dashboard.</p>'
            if len(paths) > 40 else "")
    body = (f'<table class="data paths"><thead><tr><th>ID</th><th>Severity</th><th>Chain</th><th>Ease</th><th>ATT&amp;CK</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>{more}')
    body += _safe(lambda: _walkthroughs(session, ordered))
    return _section("paths", 4, "Attack paths",
                    f"{_plural(len(paths), 'route')} an attacker could follow to privileged objects, worst and easiest first.", body)


def _walkthroughs(session, ordered, limit: int = 5) -> str:
    from walkthrough import build_walkthrough
    chosen = [(i, p) for i, p in ordered if p.get("severity") in ("Critical", "High") and p.get("edges")][:limit]
    if not chosen:
        return ""
    out = ('<h3>Step-by-step walkthroughs</h3><p class="small muted">How the most serious paths unfold, what each step leaves '
           'in the logs and how to stop it. Difficulty and noise are documented heuristics, not measurements.</p>')
    for i, p in chosen:
        wt = build_walkthrough(p, index=i, G=session.get("_graph_obj"))
        s = wt["summary"]
        steps = ""
        for st in wt["steps"]:
            ev = st["detection"]["events"]
            events = " ".join(f'<span class="chip mono" title="{_esc(e["name"])}">{_esc(e["id"])}</span>' for e in ev) or '<span class="muted">none</span>'
            vis = {"high": ("Well visible", "#54D98C"), "medium": ("Partly visible", "#F5B941")}.get(st["visibility"], ("Hard to see", "#FF4D5E"))
            steps += f"""
<tr><td class="num">{st['number']}</td>
<td><b>{_esc(st['title'])}</b><div class="small">{_esc(st['summary'])}</div>
<div class="small muted"><b>Gains:</b> {_esc(st['gains'])}</div></td>
<td class="small">{_esc(st['tactic'])}<div class="muted">{_esc(st['difficulty']['label'])} &middot; {_esc(st['noise']['label'])} noise</div></td>
<td class="small">{events}<div style="color:{vis[1]}">{vis[0]}</div></td>
<td class="small fixcell">{_esc(st['fix']['text'])}</td></tr>"""
        out += f"""
<div class="card wt" style="border-left-color:{_sev_color(wt.get('severity', 'High'))}">
  <div class="card-head">{_badge(wt.get('severity', 'High'))}<span class="card-title mono">{_esc(wt['source'])} &rarr; {_esc(wt['target'])}</span></div>
  <p class="small muted">{_plural(s['steps'], 'step')} &middot; ease: <b style="color:{EASE_COLOR.get(s['ease'], '#A3A3AE')}">{_esc(s['ease'])}</b>
  &middot; loudest step: {_esc(s['noise_label'])} &middot; {s['visible_steps']}/{s['steps']} steps leave useful log events</p>
  <table class="data steps"><thead><tr><th>#</th><th>Step</th><th>Tactic / effort</th><th>Log events</th><th>Stop it here</th></tr></thead>
  <tbody>{steps}</tbody></table>
</div>"""
    return out



def _tiering(session, paths) -> str:
    from tiering import analyze_tiering
    t = analyze_tiering(session.get("users", []), session.get("groups", []), session.get("computers", []),
                        session.get("_graph_obj"), paths)
    counts = t.get("counts") or {}
    viol = t.get("violations") or []
    tier_desc = {"0": "Controls the domain: DCs, Domain/Enterprise Admins and anything that can take them over",
                 "1": "Servers and the accounts that administer them", "2": "Workstations and ordinary users"}
    cells = "".join(
        f'<td class="kpi"><div class="kpi-val">{counts.get(k, counts.get(int(k), 0))}</div><div class="kpi-lbl">Tier {k}</div>'
        f'<div class="small muted">{tier_desc[k]}</div></td>' for k in ("0", "1", "2"))
    rows = "".join(
        f'<tr><td>{_badge(v.get("severity", "Low"))}</td><td class="mono">{_esc(v.get("source"))} <span class="muted">(T{v.get("source_tier")})</span></td>'
        f'<td class="mono">{_esc(v.get("target"))} <span class="muted">(T{v.get("target_tier")})</span></td>'
        f'<td class="small muted">{_esc((v.get("path_type") or "").replace("_", " "))}</td></tr>' for v in viol[:15])
    tier0 = (t.get("tiers") or {}).get("0") or (t.get("tiers") or {}).get(0) or []
    t0 = " ".join(_chip(o.get("name"), "chip mono") for o in tier0[:24])
    body = (f'<table class="kpis">{"<tr>" + cells + "</tr>"}</table>'
            + (f'<p class="small"><b>Tier 0 objects:</b> {t0}{" &hellip;" if len(tier0) > 24 else ""}</p>' if t0 else "")
            + (f'<h3>Tier violations ({len(viol)})</h3><p class="small muted">Paths that let a lower tier take control of Tier 0. '
               f'In a well-tiered domain there are none.</p><table class="data"><thead><tr><th>Severity</th><th>From</th><th>To</th><th>Type</th></tr></thead>'
               f'<tbody>{rows}</tbody></table>' if viol else '<p class="note ok">No path lets a lower tier take control of Tier 0.</p>'))
    return _section("tiering", 5, "Privilege tiering",
                    "Which objects belong to which administrative tier, and where the tiers leak.", body)


def _compliance(compliance) -> str:
    fws = compliance.get("frameworks") or {}
    body = '<table class="cols"><tr>'
    for fw_id in FRAMEWORK_ORDER:
        fw = fws.get(fw_id)
        if not fw:
            continue
        total = max(1, fw.get("total", 0))
        passed = fw.get("passed", 0)
        pct = passed * 100 / total
        failed = [c for c in fw.get("controls", []) if c.get("status") == "fail"]
        failed.sort(key=lambda c: SEV_ORDER.index(c.get("max_severity")) if c.get("max_severity") in SEV_ORDER else 9)
        items = "".join(
            f'<li><span class="mono">{_esc(c.get("id"))}</span> {_esc(c.get("name"))} '
            f'<span style="color:{_sev_color(c.get("max_severity", "Low"))}">&#9679;</span></li>' for c in failed[:8])
        body += (f'<td class="col3"><div class="fw">{_esc(fw.get("label"))} <span class="muted small">{_esc(fw.get("version", ""))}</span></div>'
                 f'<div class="kpi-val">{passed}<span class="muted small">/{fw.get("total", 0)} controls clear</span></div>'
                 f'{_meter(pct, "#54D98C")}<ul class="ctl">{items}</ul>'
                 f'{"<p class=small muted>+" + str(len(failed) - 8) + " more</p>" if len(failed) > 8 else ""}</td>')
    body += "</tr></table>"
    body += ('<p class="note">This maps findings onto controls to show where evidence of a gap exists. '
             'A clear control means no finding pointed at it, not that it has been audited.</p>')
    return _section("compliance", 6, "Compliance mapping",
                    "Findings mapped to ISO/IEC 27001:2022, NIST SP 800-53 r5 and CIS Controls v8.", body)


def _adcs(session) -> str:
    adcs = session.get("adcs") or {}
    if not adcs or not adcs.get("checked"):
        return ""
    cas = adcs.get("cas") or []
    tpls = adcs.get("templates") or []
    ca_rows = "".join(
        f'<tr><td class="mono">{_esc(c.get("name"))}</td><td class="small">{_esc(c.get("dns_hostname"))}</td>'
        f'<td>{"<b class=bad>Yes</b>" if c.get("user_specified_san_enabled") else "No"}</td>'
        f'<td>{"<b class=bad>Yes</b>" if c.get("web_enrollment") else "No"}</td></tr>' for c in cas)
    risky = [t for t in tpls if t.get("enabled") and (t.get("enrollee_supplies_subject") or t.get("enrollment_agent_eku"))]
    tpl_rows = "".join(
        f'<tr><td class="mono">{_esc(t.get("name"))}</td><td>{"Yes" if t.get("enrollee_supplies_subject") else "No"}</td>'
        f'<td>{"Yes" if t.get("authentication_eku") else "No"}</td><td>{"Yes" if t.get("requires_manager_approval") else "No"}</td></tr>'
        for t in risky[:15])
    body = (f'<p class="small muted">{_plural(len(cas), "certificate authority", "certificate authorities")} and '
            f'{_plural(len(tpls), "template")} examined. AD CS findings (ESC1&ndash;ESC8) are listed with the other findings in section 03.</p>'
            f'<table class="data"><thead><tr><th>CA</th><th>Host</th><th>Requester-supplied SAN</th><th>Web enrollment</th></tr></thead>'
            f'<tbody>{ca_rows or "<tr><td colspan=4 class=muted>No CAs found.</td></tr>"}</tbody></table>')
    if tpl_rows:
        body += ('<h3>Templates worth reviewing</h3><table class="data"><thead><tr><th>Template</th><th>Enrollee supplies subject</th>'
                 f'<th>Client auth</th><th>Manager approval</th></tr></thead><tbody>{tpl_rows}</tbody></table>')
    return _section("adcs", 7, "Certificate services (AD CS)", "Certificate authorities and templates that can be abused.", body)


def _domain_config(session, summary) -> str:
    di = session.get("domain_info") or {}
    labels = {"machine_account_quota": "MachineAccountQuota", "functional_level": "Domain functional level",
              "krbtgt_password_age_days": "krbtgt password age (days)", "lockout_threshold": "Lockout threshold",
              "min_password_length": "Minimum password length"}
    rows = "".join(f'<tr><td>{_esc(labels.get(k, k.replace("_", " ").capitalize()))}</td><td class="mono r">{_esc(v)}</td></tr>'
                   for k, v in di.items() if not isinstance(v, (dict, list)))
    pols = session.get("password_policies") or []
    pol_rows = ""
    for p in pols[:6]:
        pol_rows += (f'<tr><td class="mono">{_esc(p.get("name") or p.get("dn") or "Default")}</td>'
                     f'<td class="r">{_esc(p.get("min_length", p.get("minPwdLength", "")))}</td>'
                     f'<td class="r">{_esc(p.get("lockout_threshold", p.get("lockoutThreshold", "")))}</td>'
                     f'<td class="r">{_esc(p.get("max_age_days", p.get("maxPwdAge", "")))}</td></tr>')
    trusts = session.get("trusts") or []
    trust_rows = "".join(
        f'<tr><td class="mono">{_esc(t.get("name") or t.get("target") or t.get("trust_partner"))}</td>'
        f'<td>{_esc(t.get("direction", ""))}</td><td>{_esc(t.get("type", t.get("trust_type", "")))}</td>'
        f'<td>{_esc(t.get("sid_filtering", ""))}</td></tr>' for t in trusts[:10])
    body = f'<table class="data narrow"><tbody>{rows or "<tr><td class=muted>No domain settings collected.</td></tr>"}</tbody></table>'
    if pol_rows:
        body += ('<h3>Password policies</h3><table class="data"><thead><tr><th>Policy</th><th class="r">Min length</th>'
                 f'<th class="r">Lockout</th><th class="r">Max age</th></tr></thead><tbody>{pol_rows}</tbody></table>')
    body += ('<h3>Trusts</h3>' + (f'<table class="data"><thead><tr><th>Partner</th><th>Direction</th><th>Type</th><th>SID filtering</th></tr></thead>'
                                    f'<tbody>{trust_rows}</tbody></table>' if trust_rows else '<p class="muted small">No domain trusts found.</p>'))
    return _section("config", 8, "Domain configuration", "Settings that shape how easy the domain is to attack.", body)


def _appendix(session, summary, findings, paths) -> str:
    tech: Dict[str, Dict[str, Any]] = {}
    for item in list(findings) + list(paths):
        for t in item.get("mitre_techniques") or []:
            e = tech.setdefault(t.get("id"), {"t": t, "n": 0})
            e["n"] += 1
    rows = "".join(
        f'<tr><td><a class="tech" href="{_esc(e["t"].get("url"))}">{_esc(tid)}</a></td><td>{_esc(e["t"].get("name"))}</td>'
        f'<td class="small muted">{_esc(e["t"].get("tactic"))}</td><td class="num r">{e["n"]}</td></tr>'
        for tid, e in sorted(tech.items(), key=lambda kv: -kv[1]["n"]))
    edges = (session.get("graph") or {}).get("edges") or []
    inferred = sum(1 for e in edges if e.get("inferred"))
    source = summary.get("dc_ip") or ""
    collected = "SharpHound import" in str(source) or any(e.get("type") == "HasSession" for e in edges)
    data_note = (f"Sessions and local administrator rights come from SharpHound collection."
                 if collected else
                 f"Local administrator rights were inferred from group names because no SharpHound data was imported "
                 f"({_plural(inferred, 'inferred edge')}). Import SharpHound output for collected sessions and admin rights.")
    body = (f'<h3>MITRE ATT&amp;CK techniques observed ({len(tech)})</h3>'
            f'<table class="data"><thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th class="r">Seen in</th></tr></thead>'
            f'<tbody>{rows or "<tr><td colspan=4 class=muted>None.</td></tr>"}</tbody></table>'
            '<h3>Methodology</h3><ul class="plainlist">'
            '<li>Read-only LDAP enumeration of users, groups, computers, OUs, GPOs, trusts and security descriptors over an encrypted channel.</li>'
            '<li>A permission graph is built from memberships, ACL rights (GenericAll, WriteDACL, DCSync and others), delegation and sessions.</li>'
            '<li>Attack paths are searched from every principal to Tier 0 targets and ranked by documented exploit difficulty.</li>'
            '<li>Findings are matched to MITRE ATT&amp;CK and to compliance controls; remediation is generated per finding.</li>'
            '<li>No exploitation was performed. Credentials used for collection are not stored.</li></ul>'
            f'<h3>Data and limitations</h3><ul class="plainlist"><li>{_esc(data_note)}</li>'
            '<li>Difficulty, noise and log visibility are heuristics based on public tradecraft, not measurements in this environment.</li>'
            '<li>Log events assume the matching Windows audit policies are enabled.</li>'
            '<li>This report reflects the directory at collection time; re-scan after changes.</li></ul>')
    return _section("appendix", 9, "Appendix", "Techniques, how the assessment works and what it cannot see.", body)


# ── PDF compatibility ────────────────────────────────────────────────────────
# xhtml2pdf (the PDF engine on Windows) understands far less CSS than a browser: no var(),
# calc(), gradients or @media, and it misreads #rgb and #rrggbbaa colours. The PDF therefore
# gets the light print palette written out literally and every colour as plain #rrggbb.
import re as _re

PRINT_VARS = {"--bg": "#ffffff", "--card": "#ffffff", "--raised": "#f7f7f9", "--border": "#e3e3e8",
              "--line": "#eeeef2", "--ink": "#111114", "--sub": "#2a2a31", "--muted": "#55555f",
              "--faint": "#6b6b76", "--accent": "#e0283b", "--ok": "#14804a"}


def _blend(r: int, g: int, b: int, a: float) -> str:
    """Colour with alpha, flattened onto a white page."""
    a = max(0.0, min(1.0, a))
    return "#%02x%02x%02x" % tuple(round(c * a + 255 * (1 - a)) for c in (r, g, b))


def _strip_blocks(css: str, at_rule: str) -> str:
    """Remove every `@media ... { ... }` (nested braces included)."""
    out, i = [], 0
    while True:
        j = css.find(at_rule, i)
        if j == -1:
            out.append(css[i:]); break
        out.append(css[i:j])
        k = css.find("{", j); depth = 0
        while k < len(css):
            depth += css[k] == "{"; depth -= css[k] == "}"
            k += 1
            if depth == 0:
                break
        i = k
    return "".join(out)


def _pdf_colours(text: str) -> str:
    text = _re.sub(r"rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([\d.]+)\s*\)",
                   lambda m: _blend(int(m[1]), int(m[2]), int(m[3]), float(m[4])), text)
    text = _re.sub(r"#([0-9a-fA-F]{6})([0-9a-fA-F]{2})\b",
                   lambda m: _blend(*(int(m[1][k:k + 2], 16) for k in (0, 2, 4)), int(m[2], 16) / 255), text)
    text = _re.sub(r"#([0-9a-fA-F])([0-9a-fA-F])([0-9a-fA-F])\b(?![0-9a-fA-F])",
                   lambda m: "#" + "".join(c * 2 for c in m.groups()), text)
    return text


def _pdf_css(css: str) -> str:
    css = _strip_blocks(css, "@media")
    css = _re.sub(r":root\{[^}]*\}", "", css)
    css = _re.sub(r"var\((--[a-z]+)\)", lambda m: PRINT_VARS.get(m[1], "#888888"), css)
    # drop declarations xhtml2pdf cannot evaluate
    css = _re.sub(r"[a-z-]+:[^;{}]*(?:gradient|calc\(|color-mix)[^;{}]*;?", "", css)
    css = _re.sub(r"[^{}]*:(?:before|after|hover)\{[^}]*\}", "", css)
    # the print overrides (normally inside @media print) applied directly
    css += ("body{padding:0;font-size:11px;background:#ffffff}"
            ".callout{background:#fff3f4}.ps{background:#f7f7f9;color:#11663a}.fixcell{color:#11663a}"
            ".node.tgt{color:#c81e30}.tech{color:#c81e30}.fix{background:#f1faf4}.note.warn{color:#9a6b00}"
            ".sec{page-break-before:always}#summary{page-break-before:auto}")
    return _pdf_colours(css)


# ── document ────────────────────────────────────────────────────────────────

FONT_LINKS = ('<link rel="preconnect" href="https://fonts.googleapis.com">'
              '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700'
              '&family=JetBrains+Mono:wght@400;600;700&display=swap" rel="stylesheet">')

CSS = """
:root{--bg:#070709;--card:#0D0D12;--raised:#15151B;--border:#1D1D24;--line:#17171D;--ink:#ECECF1;--sub:#C9C9D2;--muted:#A3A3AE;--faint:#8B8B97;--accent:#FF4D5E;--ok:#54D98C}
*{margin:0;padding:0;box-sizing:border-box}
html{background:var(--bg)}
body{font-family:Inter,'Segoe UI',system-ui,-apple-system,Arial,sans-serif;background:var(--bg);color:var(--sub);line-height:1.55;font-size:13.5px;padding:32px 20px 48px}
.wrap{max-width:1080px;margin:0 auto}
a{color:inherit;text-decoration:none}
h1{font-family:'Space Grotesk',Inter,sans-serif;font-size:30px;line-height:1.2;color:var(--ink);font-weight:700;letter-spacing:-.01em}
h2{font-family:'Space Grotesk',Inter,sans-serif;font-size:20px;color:var(--ink);font-weight:600}
h3{font-size:11px;font-weight:700;letter-spacing:.16em;text-transform:uppercase;color:var(--muted);margin:22px 0 10px}
p{margin:0 0 8px}
.mono,.num,.chip.mono,.fid,.tech,.node,.edge{font-family:'JetBrains Mono',Consolas,monospace}
.small{font-size:12px}.muted{color:var(--faint)}.r{text-align:right}.bad{color:var(--accent)}
.cover{border:1px solid var(--border);background:var(--card);border-radius:14px;padding:28px 30px;position:relative;overflow:hidden;margin-bottom:18px}
.cover:before{content:"";position:absolute;left:0;right:0;top:0;height:2px;background:linear-gradient(90deg,transparent,var(--accent),transparent)}
.brand{font-family:'Space Grotesk',Inter,sans-serif;font-weight:700;letter-spacing:.22em;color:var(--accent);font-size:12px}
.brand span{color:var(--faint);letter-spacing:.16em;font-weight:500}
.cover h1{margin:14px 0 6px}
.meta td{padding:6px 22px 0 0;vertical-align:top}
.meta .k{font-size:10.5px;letter-spacing:.16em;text-transform:uppercase;color:var(--faint)}
.meta .v{font-family:'JetBrains Mono',Consolas,monospace;color:var(--ink);font-size:13px}
.conf{display:inline-block;margin-top:16px;border:1px solid rgba(255,77,94,.4);color:var(--accent);background:rgba(255,77,94,.08);font-size:10.5px;font-weight:700;letter-spacing:.18em;padding:3px 9px;border-radius:6px}
.toc{border:1px solid var(--border);background:var(--card);border-radius:14px;padding:16px 22px;margin-bottom:18px}
.toc table{width:100%;table-layout:fixed}.toc td{padding:4px 0;font-size:13px}.toc .n{display:inline-block;font-family:'JetBrains Mono',monospace;color:var(--accent);width:30px}
.toc a:hover{color:var(--ink)}
.sec{border:1px solid var(--border);background:var(--card);border-radius:14px;padding:24px 26px;margin-bottom:18px}
.sec-head{display:block;margin-bottom:4px}.sec-num{font-family:'JetBrains Mono',monospace;color:var(--accent);font-weight:700;margin-right:12px;font-size:14px}
.sec-head h2{display:inline}
.lead{color:var(--muted);margin-bottom:16px}
table{border-collapse:collapse;width:100%}
.hero td{vertical-align:middle}
.hero-score{width:230px;padding:18px 22px;background:var(--raised);border:1px solid var(--border);border-radius:12px}
.score{font-family:'Space Grotesk',Inter,sans-serif;font-size:56px;font-weight:700;line-height:1}
.score span{font-size:16px;color:var(--faint);margin-left:4px}
.level{font-weight:700;text-transform:uppercase;letter-spacing:.14em;font-size:12px;margin:6px 0 10px}
.hero-text{padding-left:22px}
.verdict{font-size:16px;color:var(--ink);line-height:1.5}
.meter{background:var(--line);border-radius:99px;overflow:hidden;width:100%}
.meter div{border-radius:99px}
.kpis{margin:16px 0 6px;border-collapse:separate;border-spacing:8px;margin-left:-8px;width:calc(100% + 16px)}
.kpi{background:var(--raised);border:1px solid var(--border);border-radius:10px;padding:12px 14px;vertical-align:top}
.kpi-val{font-family:'Space Grotesk',Inter,sans-serif;font-size:24px;font-weight:600;color:var(--ink);line-height:1.15}
.kpi-val.crit{color:var(--accent)}
.kpi-lbl{font-size:10.5px;letter-spacing:.14em;text-transform:uppercase;color:var(--faint);margin-top:2px}
.callout{border:1px solid rgba(255,77,94,.32);background:#160B0E;border-radius:12px;padding:14px 16px;margin:14px 0}
.callout-label{font-size:10.5px;letter-spacing:.16em;text-transform:uppercase;color:var(--accent);font-weight:700;margin-bottom:8px}
.chain{line-height:2.1}
.node{display:inline-block;border:1px solid var(--border);background:var(--raised);color:var(--ink);border-radius:6px;padding:1px 7px;font-size:11.5px}
.node.tgt{border-color:rgba(255,77,94,.5);color:#FF6B79;background:rgba(255,77,94,.08)}
.edge{display:inline-block;color:#F5B941;font-size:10.5px;margin:0 4px}
.edge:before{content:"\\2500 ";color:var(--faint)}.edge:after{content:" \\2192";color:var(--faint)}
.arrow{color:var(--faint);margin:0 6px}
.spread{height:10px;border-radius:99px;overflow:hidden;table-layout:auto}
.spread td{height:10px;padding:0}
.legend-row{margin:8px 0 4px}
.legend{display:inline-block;margin-right:16px;font-size:12px;color:var(--muted)}
.legend i{display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.legend b{color:var(--ink);margin-left:3px}
.cols>tbody>tr>td,.cols>tr>td{vertical-align:top}
.col{width:50%;padding-right:18px}.col+.col{padding-right:0;padding-left:18px}
.col3{width:33.3%;padding:0 14px 0 0;vertical-align:top}
.plain td{padding:6px 0;vertical-align:middle}.plain .w30{width:34%;color:var(--sub)}.plain td.r{width:44px}
.w25{width:24%}
.data{font-size:12.5px;margin:4px 0 8px}
.data th{text-align:left;font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--faint);font-weight:700;padding:8px 10px;border-bottom:1px solid var(--border);background:var(--raised)}
.data td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top;color:var(--sub)}
.data tr:last-child td{border-bottom:none}
.data.narrow{width:auto;min-width:50%}
.data.index a:hover{color:var(--ink)}
.badge{display:inline-block;border:1px solid;border-radius:6px;padding:1px 7px;font-size:10.5px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;white-space:nowrap}
.chip{display:inline-block;border:1px solid var(--border);background:var(--raised);border-radius:6px;padding:0 6px;font-size:11px;color:var(--sub);margin:1px 2px 1px 0}
.tech{display:inline-block;border:1px solid rgba(255,77,94,.32);background:rgba(255,77,94,.08);color:#FF6B79;border-radius:6px;padding:0 6px;font-size:11px;margin:1px 2px 1px 0}
.ctrl{display:inline-block;margin-right:12px;font-size:11.5px}.ctrl b{color:var(--muted);font-weight:600}
.card{border:1px solid var(--border);border-left:3px solid var(--accent);background:var(--raised);border-radius:10px;padding:14px 16px;margin:10px 0;page-break-inside:avoid}
.card-head{margin-bottom:8px}.card-head .badge{margin-right:8px}
.fid{color:var(--faint);font-size:11.5px;margin-right:8px}
.card-title{color:var(--ink);font-weight:600;font-size:14.5px}
.card p{color:var(--sub)}
.fix{border:1px solid rgba(84,217,140,.3);background:rgba(84,217,140,.06);border-radius:8px;padding:10px 12px;margin-top:10px}
.fix-label{font-size:10.5px;letter-spacing:.16em;text-transform:uppercase;color:var(--ok);font-weight:700;margin-bottom:4px}
.fix ol{padding-left:20px;margin:4px 0 6px}.fix li{margin:2px 0}
.ps{font-family:'JetBrains Mono',Consolas,monospace;font-size:11.5px;background:var(--bg);border:1px solid var(--border);color:#7FE3A8;border-radius:8px;padding:10px 12px;white-space:pre-wrap;word-break:break-word;margin-top:8px}
.sev-h{margin-top:26px}
.steps td{font-size:12px}.fixcell{color:#9FE3BC}
.note{border:1px solid var(--border);background:var(--raised);border-radius:8px;padding:9px 12px;font-size:12px;color:var(--muted);margin-top:12px}
.note.warn{border-color:rgba(245,185,65,.35);color:#F5B941}.note.ok{border-color:rgba(84,217,140,.35);color:var(--ok)}
.fw{color:var(--ink);font-weight:600;margin-bottom:4px}
.ctl{list-style:none;margin-top:10px;font-size:12px}.ctl li{padding:3px 0;border-bottom:1px solid var(--line)}
.plainlist{padding-left:18px;font-size:12.5px}.plainlist li{margin:3px 0}
.foot{text-align:center;color:var(--faint);font-size:11px;margin-top:22px}
@media (max-width:760px){.hero td,.cols td,.col,.col3{display:block;width:100%!important;padding:0 0 14px 0!important}.hero-text{padding-left:0}}
@page{size:A4;margin:16mm 14mm}
@media print{
 :root{--bg:#fff;--card:#fff;--raised:#F7F7F9;--border:#E3E3E8;--line:#EEEEF2;--ink:#111114;--sub:#2A2A31;--muted:#55555F;--faint:#6B6B76}
 body{padding:0;font-size:11.5px}
 .cover,.sec,.toc{border-color:#E3E3E8;page-break-inside:auto}
 .sec{page-break-before:always}
 #summary{page-break-before:auto}
 .callout{background:#FFF3F4}.ps{background:#F7F7F9;color:#11663A}.fixcell{color:#11663A}
 .node.tgt{color:#C81E30}.tech{color:#C81E30}
 a{color:inherit}
}
"""


def generate_html_report(session_data: Dict[str, Any], for_pdf: bool = False) -> str:
    """Generate a self-contained HTML security assessment report.

    for_pdf=True leaves out the web-font link: PDF engines (xhtml2pdf in particular) try to
    download and embed those fonts and fail on the woff2 files; system fonts are used instead.
    """
    summary = session_data.get("summary", {}) or {}
    findings = session_data.get("findings", []) or []
    attack_paths = session_data.get("attack_paths", []) or []
    domain = summary.get("domain", "Unknown")
    source = summary.get("dc_ip", "")
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    compliance: Dict[str, Any] = {}
    try:
        from compliance import build_compliance
        compliance = build_compliance(findings)
    except Exception:
        compliance = {}

    sections = [
        ("summary", "Executive summary", _safe(lambda: _executive(session_data, summary, findings, attack_paths))),
        ("actions", "Priority actions", _safe(lambda: _priority_actions(session_data, attack_paths, findings))),
        ("findings", "Findings", _safe(lambda: _findings(findings, compliance.get("finding_controls", {})))),
        ("paths", "Attack paths", _safe(lambda: _paths(session_data, attack_paths))),
        ("tiering", "Privilege tiering", _safe(lambda: _tiering(session_data, attack_paths))),
        ("compliance", "Compliance mapping", _safe(lambda: _compliance(compliance)) if compliance else ""),
        ("adcs", "Certificate services (AD CS)", _safe(lambda: _adcs(session_data))),
        ("config", "Domain configuration", _safe(lambda: _domain_config(session_data, summary))),
        ("appendix", "Appendix", _safe(lambda: _appendix(session_data, summary, findings, attack_paths))),
    ]
    present = [(sid, title, body) for sid, title, body in sections if body]
    cells = [f'<td><span class="n">{i:02d}</span><a href="#{sid}">{_esc(title)}</a></td>'
             for i, (sid, title, _) in enumerate(present, 1)]
    per_col = (len(cells) + 2) // 3
    toc = "".join("<tr>" + "".join(cells[r + c * per_col] if r + c * per_col < len(cells) else "<td></td>"
                                   for c in range(3)) + "</tr>" for r in range(per_col))
    # Renumber section headings to match the table of contents when optional ones are missing.
    bodies = []
    for i, (_, _, body) in enumerate(present, 1):
        start = body.find('<span class="sec-num">')
        if start != -1:
            end = body.find("</span>", start)
            body = body[:start] + f'<span class="sec-num">{i:02d}' + body[end:]
        bodies.append(body)

    sev = Counter(f.get("severity") for f in findings)
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LurkHound AD Security Assessment: {_esc(domain)}</title>
{"" if for_pdf else FONT_LINKS}
<style>{_pdf_css(CSS) if for_pdf else CSS}</style>
</head>
<body>
<div class="wrap">
<header class="cover">
  <div class="brand">LURKHOUND <span>&middot; ACTIVE DIRECTORY ATTACK-PATH ASSESSMENT</span></div>
  <h1>Security assessment for {_esc(domain)}</h1>
  <p class="muted">{_plural(len(findings), 'finding')} ({sev.get('Critical', 0)} critical, {sev.get('High', 0)} high) and
  {_plural(len(attack_paths), 'attack path')}, with a prioritised plan to fix them.</p>
  <table class="meta"><tr>
    <td><div class="k">Domain</div><div class="v">{_esc(domain)}</div></td>
    <td><div class="k">Source</div><div class="v">{_esc(source) or '&ndash;'}</div></td>
    <td><div class="k">Generated</div><div class="v">{ts}</div></td>
    <td><div class="k">Risk</div><div class="v" style="color:{_sev_color(summary.get('risk_level', 'Low'))}">{_esc(summary.get('risk_score', 0))} &middot; {_esc(summary.get('risk_level', ''))}</div></td>
  </tr></table>
  <span class="conf">CONFIDENTIAL &middot; AUTHORISED RECIPIENTS ONLY</span>
</header>
<nav class="toc"><h3 style="margin-top:0">Contents</h3><table>{toc}</table></nav>
{''.join(bodies)}
<p class="foot">Generated by LurkHound &middot; {ts} &middot; This report describes security weaknesses; store and share it accordingly.</p>
</div>
</body>
</html>"""
    return _pdf_colours(doc) if for_pdf else doc


def generate_json_report(session_data: Dict[str, Any]) -> Dict:
    """Generate a structured JSON report."""
    summary = session_data.get("summary", {})
    findings = session_data.get("findings", [])
    paths = session_data.get("attack_paths", [])
    out: Dict[str, Any] = {
        "report_type": "AD Security Assessment",
        "generator": "LurkHound",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "findings": findings,
        "attack_paths": paths,
        "trusts": session_data.get("trusts", []),
        "password_policies": session_data.get("password_policies", []),
        "domain_info": session_data.get("domain_info", {}),
        "statistics": {
            "total_findings": len(findings),
            "findings_by_severity": dict(Counter(f.get("severity", "Low") for f in findings)),
            "total_paths": len(paths),
            "paths_by_severity": dict(Counter(p.get("severity", "Low") for p in paths)),
            "total_users": len(session_data.get("users", [])),
            "total_groups": len(session_data.get("groups", [])),
            "total_computers": len(session_data.get("computers", [])),
        },
    }
    try:
        from compliance import build_compliance
        comp = build_compliance(findings)
        out["compliance"] = {k: {"label": v.get("label"), "failed": v.get("failed"), "passed": v.get("passed"), "total": v.get("total")}
                             for k, v in (comp.get("frameworks") or {}).items()}
    except Exception:
        pass
    try:
        from simulation import chokepoints
        out["priority_actions"] = chokepoints(paths, G=session_data.get("_graph_obj"), findings=findings,
                                              users=session_data.get("users", []), groups=session_data.get("groups", []),
                                              computers=session_data.get("computers", []),
                                              domain_info=session_data.get("domain_info", {})).get("plan", [])
    except Exception:
        pass
    return out
