#!/usr/bin/env bash
# lib/report_html.sh - Self-contained HTML report renderer
#
# Produces a single HTML file with inline CSS and SVG score gauge.
# No external dependencies — works air-gapped.
# Usage:  render_html > reports/audit-<host>-<ts>.html

render_html() {
    local score pass warn fail skip
    score="$(compute_score)"
    pass="$(count_pass)"
    warn="$(count_warn)"
    fail="$(count_fail)"
    skip="$(count_skip)"

    # Score gauge color based on posture
    local gauge_color
    if   [[ $score -ge 90 ]]; then gauge_color="#16a34a"
    elif [[ $score -ge 75 ]]; then gauge_color="#65a30d"
    elif [[ $score -ge 60 ]]; then gauge_color="#d97706"
    elif [[ $score -ge 40 ]]; then gauge_color="#ea580c"
    else                          gauge_color="#dc2626"
    fi

    # SVG score gauge (ring)
    local radius=80 circumference
    circumference=$(( 2 * 314159 / 100 ))   # ~2πr with r=50 → use 2π*50≈314.16
    local dash=$(( (score * 314) / 100 ))
    local gap=$(( 314 - dash ))

    cat <<HTMLHEAD
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RHEL Security Audit Report - $(hostname_get)</title>
<style>
:root{
  --crit:#dc2626; --high:#ea580c; --med:#d97706; --low:#2563eb;
  --pass:#16a34a; --warn:#d97706; --fail:#dc2626; --skip:#6b7280;
  --bg:#0f172a; --panel:#1e293b; --text:#e2e8f0; --muted:#94a3b8;
  --border:#334155; --accent:#3b82f6;
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Oxygen,Ubuntu,sans-serif;line-height:1.6;padding:24px}
.container{max-width:1200px;margin:0 auto}
header{text-align:center;margin-bottom:32px;padding-bottom:24px;border-bottom:1px solid var(--border)}
h1{font-size:2rem;font-weight:700;background:linear-gradient(135deg,#3b82f6,#8b5cf6);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.subtitle{color:var(--muted);font-size:.95rem;margin-top:8px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-top:24px}
.meta div{background:var(--panel);padding:14px 18px;border-radius:10px;border:1px solid var(--border)}
.meta span{display:block;font-size:.7rem;text-transform:uppercase;color:var(--muted);letter-spacing:.5px}
.meta b{font-size:1rem;font-weight:600}
.score-section{display:flex;align-items:center;gap:32px;background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:32px;margin:24px 0}
.gauge{position:relative;width:200px;height:200px;flex-shrink:0}
.gauge svg{transform:rotate(-90deg)}
.gauge .pct{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);text-align:center}
.gauge .pct b{font-size:2.4rem;display:block}
.gauge .pct small{color:var(--muted);font-size:.8rem}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;flex:1}
.tile{background:rgba(255,255,255,.03);border-radius:10px;padding:20px;text-align:center;border:1px solid var(--border)}
.tile b{font-size:2rem;display:block}
.tile span{color:var(--muted);font-size:.75rem;text-transform:uppercase;letter-spacing:.5px}
.tile.pass b{color:var(--pass)} .tile.warn b{color:var(--warn)} .tile.fail b{color:var(--fail)} .tile.skip b{color:var(--skip)}
nav{position:sticky;top:0;background:var(--bg);z-index:10;padding:12px 0;margin-bottom:24px;border-bottom:1px solid var(--border);display:flex;flex-wrap:wrap;gap:6px}
nav a{color:var(--muted);text-decoration:none;font-size:.78rem;padding:5px 12px;border-radius:6px;transition:all .15s}
nav a:hover{background:var(--panel);color:var(--accent)}
.module{background:var(--panel);border:1px solid var(--border);border-radius:12px;margin-bottom:24px;overflow:hidden}
.module>header{padding:18px 24px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;cursor:pointer}
.module>header h2{font-size:1.15rem}
.module>header .mscore{font-weight:700;padding:4px 12px;border-radius:6px;background:rgba(255,255,255,.05)}
.findings{padding:0}
.finding{padding:16px 24px;border-bottom:1px solid var(--border);display:flex;gap:14px;align-items:flex-start}
.finding:last-child{border-bottom:none}
.finding .badge{flex-shrink:0;width:70px;text-align:center;padding:4px 0;border-radius:5px;font-size:.7rem;font-weight:700;letter-spacing:.5px}
.badge.PASS{background:rgba(22,163,74,.15);color:var(--pass)} .badge.WARN{background:rgba(217,119,6,.15);color:var(--warn)}
.badge.FAIL{background:rgba(220,38,38,.15);color:var(--fail)} .badge.SKIP{background:rgba(107,114,128,.15);color:var(--skip)}
.badge.INFO{background:rgba(59,130,246,.15);color:var(--accent)}
.finding .body{flex:1}
.finding .title{font-weight:600;margin-bottom:4px}
.finding .meta-line{font-size:.85rem;color:var(--muted);margin:2px 0}
.finding .meta-line b{color:var(--text);font-weight:500}
.finding .sev{font-size:.7rem;text-transform:uppercase;padding:2px 8px;border-radius:4px;margin-left:8px;font-weight:600}
.sev.CRITICAL{background:rgba(220,38,38,.2);color:#fca5a5} .sev.HIGH{background:rgba(234,88,12,.2);color:#fdba74}
.sev.MEDIUM{background:rgba(217,119,6,.2);color:#fcd34d} .sev.LOW{background:rgba(37,99,235,.2);color:#93c5fd}
footer{text-align:center;color:var(--muted);font-size:.8rem;margin-top:40px;padding-top:24px;border-top:1px solid var(--border)}
.collapsible .findings{display:block}
.collapsible.collapsed .findings{display:none}
@media(max-width:768px){.score-section{flex-direction:column}.tiles{width:100%}}
</style>
</head>
<body>
<div class="container">
<header>
  <h1>RHEL Security Audit Report</h1>
  <div class="subtitle">Read-only configuration assessment · CIS / DISA STIG / Red Hat aligned</div>
</header>

<div class="meta">
  <div><span>Hostname</span><b>$(html_escape "$(hostname_get)")</b></div>
  <div><span>Kernel</span><b>$(html_escape "$(kernel_get)")</b></div>
  <div><span>OS</span><b>$(html_escape "$(distro_banner)")</b></div>
  <div><span>Generated</span><b>$(date -u +'%Y-%m-%d %H:%M UTC')</b></div>
</div>

<div class="score-section">
  <div class="gauge">
    <svg width="200" height="200" viewBox="0 0 200 200">
      <circle cx="100" cy="100" r="50" fill="none" stroke="#334155" stroke-width="14"/>
      <circle cx="100" cy="100" r="50" fill="none" stroke="${gauge_color}" stroke-width="14"
        stroke-dasharray="${dash} ${gap}" stroke-linecap="round"/>
    </svg>
    <div class="pct"><b>${score}</b><small>of 100</small></div>
  </div>
  <div class="tiles">
    <div class="tile pass"><b>${pass}</b><span>Pass</span></div>
    <div class="tile warn"><b>${warn}</b><span>Warning</span></div>
    <div class="tile fail"><b>${fail}</b><span>Fail</span></div>
    <div class="tile skip"><b>${skip}</b><span>Skip</span></div>
  </div>
</div>

<nav>
HTMLHEAD

    # Nav links per module
    local m
    for m in "${MODULE_ORDER[@]}"; do
        local anchor
        anchor="${m//[^a-zA-Z0-9]/-}"
        printf '<a href="#%s">%s</a>\n' "$anchor" "$m"
    done
    printf '</nav>\n'

    # Per-module sections
    for m in "${MODULE_ORDER[@]}"; do
        local anchor
        anchor="${m//[^a-zA-Z0-9]/-}"
        local e t pct
        e=${MODULE_EARNED[$m]:-0}
        t=${MODULE_TOTAL[$m]:-0}
        [[ $t -gt 0 ]] && pct=$(( (e * 100) / t )) || pct=0

        printf '<div class="module collapsible" id="%s">\n' "$anchor"
        printf '  <header onclick="this.parentElement.classList.toggle(%scollapsed%s)">\n' "'" "'"
        printf '    <h2>%s</h2><span class="mscore">%s%%</span>\n' \
            "$(html_escape "$m")" "$pct"
        printf '  </header>\n  <div class="findings">\n'

        # Findings for this module
        local row
        for row in "${FINDINGS[@]}"; do
            local fm fse fst fti fcu fre frf
            IFS='|' read -r fm fse fst fti fcu fre frf <<<"$row"
            [[ "$fm" != "$m" ]] && continue

            local esc_ti esc_cu esc_re esc_rf
            esc_ti="$(html_escape "$fti")"
            esc_cu="$(html_escape "$fcu")"
            esc_re="$(html_escape "$fre")"
            esc_rf="$(html_escape "$frf")"

            printf '    <div class="finding"><div class="badge %s">%s</div><div class="body">\n' "$fst" "$fst"
            printf '      <div class="title">%s<span class="sev %s">%s</span></div>\n' "$esc_ti" "$fse" "$fse"
            [[ -n "$fcu" ]] && printf '      <div class="meta-line"><b>Current:</b> %s</div>\n' "$esc_cu"
            [[ -n "$fre" ]] && printf '      <div class="meta-line"><b>Recommendation:</b> %s</div>\n' "$esc_re"
            [[ -n "$frf" ]] && printf '      <div class="meta-line"><b>Reference:</b> %s</div>\n' "$esc_rf"
            printf '    </div></div>\n'
        done
        printf '  </div>\n</div>\n'
    done

    cat <<HTMLFOOT
<footer>
  Generated by RHEL Security Audit Framework · $(date -u +'%Y-%m-%d %H:%M UTC')<br>
  Total controls: ${#FINDINGS[@]} · Report is read-only — no system was modified
</footer>
</div>
</body>
</html>
HTMLFOOT
}
