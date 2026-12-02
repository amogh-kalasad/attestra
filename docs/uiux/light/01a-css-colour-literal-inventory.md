# Appendix 01a — every colour literal in attestra.css outside :root (Worker 1)

Generated 2026-12-03 IST from the laptop copy of `attestra/web/static/attestra.css` (?v=21). 155 declarations. *Class*: dark-surface/border = carbon/graphite surfaces and borders; light-on-dark = white overlays and light text that assume a dark canvas; accent = lime literals; status = status/severity tints and inks; shadow/scrim = black shadows and overlays. Line numbers are from that file and move once Phase 3 starts; use the selector as the anchor.

| Line | Section | Selector | Property | Value | Class |
|---:|---|---|---|---|---|
| 144 | BASE A: formerly the inline <style> in _ | `.flash.ok` | border-color | `rgba(52,211,153,.35)` | status |
| 145 | BASE A: formerly the inline <style> in _ | `.flash.err` | border-color | `rgba(248,113,113,.4)` | status |
| 146 | BASE A: formerly the inline <style> in _ | `.warn` | border | `1px solid rgba(251,146,60,.4)` | status |
| 170 | BASE A: formerly the inline <style> in _ | `input:focus, select:focus, textarea:focus` | box-shadow | `0 0 0 4px rgba(163,230,53,.22)` | accent |
| 186 | BASE A: formerly the inline <style> in _ | `button.danger` | border | `1px solid rgba(248,113,113,.4)` | status |
| 188 | BASE A: formerly the inline <style> in _ | `.confirm-backdrop` | background | `rgba(8,8,8,.7)` | dark-surface/border |
| 190 | BASE A: formerly the inline <style> in _ | `.confirm-dialog` | box-shadow | `0 20px 50px rgba(0,0,0,.4)` | shadow/scrim |
| 196 | BASE A: formerly the inline <style> in _ | `.btn.ghost.danger, button.ghost.danger` | border-color | `rgba(248,113,113,.4)` | status |
| 263 | BASE A: formerly the inline <style> in _ | `.card` | scrollbar-color | `#444444 transparent` | dark-surface/border |
| 272 | BASE B: formerly attestra.css "Option M" | `.menu-pop` | box-shadow | `0 12px 32px rgba(0,0,0,.4)` | shadow/scrim |
| 384 | BASE B: formerly attestra.css "Option M" | `input:focus, select:focus, textarea:focus` | box-shadow | `0 0 0 4px rgba(163,230,53,.22)` | accent |
| 395 | BASE B: formerly attestra.css "Option M" | `button.danger` | border | `1px solid rgba(248,113,113,.4) !important` | status |
| 398 | BASE B: formerly attestra.css "Option M" | `.flash.ok` | border-color | `rgba(52,211,153,.35) !important` | status |
| 399 | BASE B: formerly attestra.css "Option M" | `.flash.err` | border-color | `rgba(248,113,113,.4) !important` | status |
| 400 | BASE B: formerly attestra.css "Option M" | `.warn` | border-color | `rgba(251,146,60,.4) !important` | status |
| 479 | BASE B: formerly attestra.css "Option M" | `.ev.ev-annotated` | border-color | `rgba(248,113,113,.4)` | status |
| 481 | BASE B: formerly attestra.css "Option M" | `.ev-fail` | border | `1px solid rgba(248,113,113,.4)` | status |
| 532 | BASE B: formerly attestra.css "Option M" | `.asel-trigger:focus-visible, .asel.is-open .asel-trigger` | box-shadow | `0 0 0 4px rgba(163,230,53,.22) !important` | accent |
| 538 | BASE B: formerly attestra.css "Option M" | `.asel-pop` | box-shadow | `0 14px 40px rgba(0,0,0,.4), 0 2px 6px rgba(0,0,0,.4)` | shadow/scrim |
| 613 | BASE B: formerly attestra.css "Option M" | `input:focus, select:focus, textarea:focus` | box-shadow | `0 0 0 3px rgba(163,230,53,.22)` | accent |
| 711 | BASE B: formerly attestra.css "Option M" | `.atip` | background | `#121212` | dark-surface/border |
| 711 | BASE B: formerly attestra.css "Option M" | `.atip` | box-shadow | `0 8px 24px rgba(0,0,0,.4)` | shadow/scrim |
| 713 | BASE B: formerly attestra.css "Option M" | `.atip::after` | background | `#121212` | dark-surface/border |
| 762 | BASE B: formerly attestra.css "Option M" | `.ov-kpi-met` | --k | `#6ee7b7` | status |
| 763 | BASE B: formerly attestra.css "Option M" | `.ov-kpi-no_exceptions` | --k | `#bef264` | accent |
| 764 | BASE B: formerly attestra.css "Option M" | `.ov-kpi-partial` | --k | `#fdba74` | status |
| 765 | BASE B: formerly attestra.css "Option M" | `.ov-kpi-not_met` | --k | `#fca5a5` | status |
| 766 | BASE B: formerly attestra.css "Option M" | `.ov-kpi-not_assessed` | --k | `#a3a3a3` | light-on-dark |
| 815 | BASE B: formerly attestra.css "Option M" | `.gridbg` | background-image | `linear-gradient(to right, rgba(255,255,255,.035) 1px, transparent 1px), linear-gradient(to` | light-on-dark |
| 824 | BASE B: formerly attestra.css "Option M" | `.cmd-slot .p-cmd` | background | `#111` | dark-surface/border |
| 824 | BASE B: formerly attestra.css "Option M" | `.cmd-slot .p-cmd` | border | `1px solid #3f3f3f` | dark-surface/border |
| 827 | BASE B: formerly attestra.css "Option M" | `.p-cmd kbd` | background | `#1c1c1c` | dark-surface/border |
| 827 | BASE B: formerly attestra.css "Option M" | `.p-cmd kbd` | border | `1px solid #3f3f3f` | dark-surface/border |
| 828 | BASE B: formerly attestra.css "Option M" | `.cmd-slot .p-cmd:hover, .cmd-slot .p-cmd[aria-expanded=true]` | background | `#111` | dark-surface/border |
| 838 | BASE B: formerly attestra.css "Option M" | `.dock` | background | `rgba(18,18,18,.92)` | dark-surface/border |
| 838 | BASE B: formerly attestra.css "Option M" | `.dock` | border | `1px solid #333` | dark-surface/border |
| 843 | BASE B: formerly attestra.css "Option M" | `.dock-btn[aria-current=page], .dock-menu.is-current > .dock-btn, .dock-menu[open] > .dock-` | box-shadow | `0 0 0 1px var(--accent-line), 0 0 16px rgba(163,230,53,.25)` | accent |
| 848 | BASE B: formerly attestra.css "Option M" | `.dock-sep` | background | `#444` | dark-surface/border |
| 855 | BASE B: formerly attestra.css "Option M" | `.dock-avatar` | background | `linear-gradient(135deg, #65a30d, #a3e635)` | accent |
| 856 | BASE B: formerly attestra.css "Option M" | `.dock-menu[open] > .dock-avatar` | box-shadow | `0 0 0 1px var(--accent-line), 0 0 0 3px rgba(163,230,53,.22)` | accent |
| 870 | BASE B: formerly attestra.css "Option M" | `.menu-pop .menu-signout:hover` | color | `#fecaca` | status |
| 875 | BASE B: formerly attestra.css "Option M" | `.cmdk-back` | background | `rgba(8,8,8,.62)` | dark-surface/border |
| 876 | BASE B: formerly attestra.css "Option M" | `.cmdk-box` | box-shadow | `0 30px 80px rgba(0,0,0,.55)` | shadow/scrim |
| 880 | BASE B: formerly attestra.css "Option M" | `.cmdk-q kbd` | background | `#1c1c1c` | dark-surface/border |
| 880 | BASE B: formerly attestra.css "Option M" | `.cmdk-q kbd` | border | `1px solid #3f3f3f` | dark-surface/border |
| 886 | BASE B: formerly attestra.css "Option M" | `.cmdk-item:hover, .cmdk-item.is-active, .cmdk-item[aria-selected=true]` | background | `rgba(163,230,53,.16)` | accent |
| 893 | BASE B: formerly attestra.css "Option M" | `.confirm-backdrop` | background | `rgba(8,8,8,.7)` | dark-surface/border |
| 895 | BASE B: formerly attestra.css "Option M" | `.confirm-dialog` | background | `#121212` | dark-surface/border |
| 895 | BASE B: formerly attestra.css "Option M" | `.confirm-dialog` | border | `1px solid #444` | dark-surface/border |
| 895 | BASE B: formerly attestra.css "Option M" | `.confirm-dialog` | box-shadow | `0 20px 50px rgba(0,0,0,.55)` | shadow/scrim |
| 901 | BASE B: formerly attestra.css "Option M" | `.atip` | background | `#121212` | dark-surface/border |
| 901 | BASE B: formerly attestra.css "Option M" | `.atip` | border | `1px solid #444` | dark-surface/border |
| 901 | BASE B: formerly attestra.css "Option M" | `.atip` | box-shadow | `0 12px 32px rgba(0,0,0,.45)` | shadow/scrim |
| 902 | BASE B: formerly attestra.css "Option M" | `.atip::after` | background | `#121212` | dark-surface/border |
| 902 | BASE B: formerly attestra.css "Option M" | `.atip::after` | border-right | `1px solid #444` | dark-surface/border |
| 902 | BASE B: formerly attestra.css "Option M" | `.atip::after` | border-bottom | `1px solid #444` | dark-surface/border |
| 903 | BASE B: formerly attestra.css "Option M" | `.atip.below::after` | border-left | `1px solid #444` | dark-surface/border |
| 903 | BASE B: formerly attestra.css "Option M" | `.atip.below::after` | border-top | `1px solid #444` | dark-surface/border |
| 932 | Carbon Mono components (Phase 4) — state | `::selection` | background | `rgba(163,230,53,.35)` | accent |
| 944 | Carbon Mono components (Phase 4) — state | `button.secondary, .btn.secondary` | background | `rgba(255,255,255,.08)` | light-on-dark |
| 944 | Carbon Mono components (Phase 4) — state | `button.secondary, .btn.secondary` | border | `1px solid rgba(255,255,255,.18)` | light-on-dark |
| 945 | Carbon Mono components (Phase 4) — state | `button.secondary:hover, .btn.secondary:hover` | background | `rgba(255,255,255,.14)` | light-on-dark |
| 946 | Carbon Mono components (Phase 4) — state | `button.danger, .btn.danger` | background | `rgba(248,113,113,.14)` | status |
| 946 | Carbon Mono components (Phase 4) — state | `button.danger, .btn.danger` | color | `#fecaca` | status |
| 946 | Carbon Mono components (Phase 4) — state | `button.danger, .btn.danger` | border | `1px solid rgba(248,113,113,.35) !important` | status |
| 947 | Carbon Mono components (Phase 4) — state | `button.danger:hover, .btn.danger:hover` | background | `rgba(248,113,113,.22)` | status |
| 947 | Carbon Mono components (Phase 4) — state | `button.danger:hover, .btn.danger:hover` | color | `#fecaca` | status |
| 948 | Carbon Mono components (Phase 4) — state | `button.ghost, .btn.ghost` | border | `1px solid #444` | dark-surface/border |
| 950 | Carbon Mono components (Phase 4) — state | `.btn.ghost.danger, button.ghost.danger` | border-color | `rgba(248,113,113,.35) !important` | status |
| 958 | Carbon Mono components (Phase 4) — state | `input, select, textarea` | border | `1px solid #444` | dark-surface/border |
| 962 | Carbon Mono components (Phase 4) — state | `input:focus, select:focus, textarea:focus` | box-shadow | `0 0 0 3px rgba(163,230,53,.22)` | accent |
| 968 | Carbon Mono components (Phase 4) — state | `[aria-invalid=true], input:user-invalid, textarea:user-invalid` | box-shadow | `0 0 0 3px rgba(248,113,113,.18) !important` | status |
| 974 | Carbon Mono components (Phase 4) — state | `input[type=file]::file-selector-button` | border | `1px solid rgba(255,255,255,.18)` | light-on-dark |
| 974 | Carbon Mono components (Phase 4) — state | `input[type=file]::file-selector-button` | background | `rgba(255,255,255,.08)` | light-on-dark |
| 975 | Carbon Mono components (Phase 4) — state | `input[type=file]::file-selector-button:hover` | background | `rgba(255,255,255,.14)` | light-on-dark |
| 979 | Carbon Mono components (Phase 4) — state | `.asel-trigger` | border | `1px solid #444 !important` | dark-surface/border |
| 981 | Carbon Mono components (Phase 4) — state | `.asel-pop` | background | `rgba(18,18,18,.98)` | dark-surface/border |
| 981 | Carbon Mono components (Phase 4) — state | `.asel-pop` | border | `1px solid #444` | dark-surface/border |
| 1003 | Carbon Mono components (Phase 4) — state | `.pill.info` | color | `#d4d4d4` | light-on-dark |
| 1009 | Carbon Mono components (Phase 4) — state | `.env-staging, .env-uat` | background | `rgba(190,242,100,.14)` | accent |
| 1009 | Carbon Mono components (Phase 4) — state | `.env-staging, .env-uat` | color | `#d9f99d` | status |
| 1023 | Carbon Mono components (Phase 4) — state | `.swatch.sw-crit, .swatch.sw-overdue` | background | `rgba(248,113,113,.16)` | status |
| 1023 | Carbon Mono components (Phase 4) — state | `.swatch.sw-crit, .swatch.sw-overdue` | border-color | `#f87171` | status |
| 1024 | Carbon Mono components (Phase 4) — state | `.swatch.sw-med, .swatch.sw-due` | background | `rgba(251,146,60,.16)` | status |
| 1024 | Carbon Mono components (Phase 4) — state | `.swatch.sw-med, .swatch.sw-due` | border-color | `#fb923c` | status |
| 1025 | Carbon Mono components (Phase 4) — state | `.swatch.sw-ok, .swatch.sw-done` | background | `rgba(52,211,153,.16)` | status |
| 1025 | Carbon Mono components (Phase 4) — state | `.swatch.sw-ok, .swatch.sw-done` | border-color | `#34d399` | status |
| 1026 | Carbon Mono components (Phase 4) — state | `.swatch.sw-neu` | border-color | `#737373` | status |
| 1030 | Carbon Mono components (Phase 4) — state | `.card, .tile, .md-list` | border | `1px solid #2a2a2a` | dark-surface/border |
| 1046 | Carbon Mono components (Phase 4) — state | `td` | border-bottom | `1px solid rgba(68,68,68,.45)` | dark-surface/border |
| 1047 | Carbon Mono components (Phase 4) — state | `tbody tr:hover > td` | background | `rgba(163,230,53,.08)` | accent |
| 1062 | Carbon Mono components (Phase 4) — state | `.flash.ok, .flash.success` | background | `rgba(52,211,153,.16)` | status |
| 1062 | Carbon Mono components (Phase 4) — state | `.flash.ok, .flash.success` | color | `#6ee7b7` | status |
| 1062 | Carbon Mono components (Phase 4) — state | `.flash.ok, .flash.success` | border-color | `rgba(52,211,153,.35)` | status |
| 1063 | Carbon Mono components (Phase 4) — state | `.flash.err, .flash.error` | border-color | `rgba(248,113,113,.4)` | status |
| 1064 | Carbon Mono components (Phase 4) — state | `.flash.warn` | border-color | `rgba(251,146,60,.4)` | status |
| 1081 | Carbon Mono components (Phase 4) — state | `*` | scrollbar-color | `#444444 transparent` | dark-surface/border |
| 1083 | Carbon Mono components (Phase 4) — state | `::-webkit-scrollbar-thumb` | background | `#444444` | dark-surface/border |
| 1115 | Phase 7 integration fixes (Lead) | `.gridbg` | background-image | `linear-gradient(to right,rgba(255,255,255,.035) 1px,transparent 1px),linear-gradient(to bo` | light-on-dark |
| 1119 | A.3 Carbon Mono overrides on the base st | `.card,.wiz,.stat-card,.stat,.md-list,.tile` | border-color | `#2a2a2a!important` | dark-surface/border |
| 1120 | A.3 Carbon Mono overrides on the base st | `.p-cmd,.dock` | border-color | `#333!important` | dark-surface/border |
| 1121 | A.3 Carbon Mono overrides on the base st | `.p-cmd` | background | `#111!important` | dark-surface/border |
| 1121 | A.3 Carbon Mono overrides on the base st | `.p-cmd` | color | `#a3a3a3!important` | light-on-dark |
| 1121 | A.3 Carbon Mono overrides on the base st | `.p-cmd` | border | `1px solid #3f3f3f!important` | dark-surface/border |
| 1122 | A.3 Carbon Mono overrides on the base st | `.p-cmd:hover` | border-color | `#a3e635!important` | accent |
| 1122 | A.3 Carbon Mono overrides on the base st | `.p-cmd:hover` | color | `#fafafa!important` | light-on-dark |
| 1123 | A.3 Carbon Mono overrides on the base st | `.p-cmd kbd` | background | `#1c1c1c!important` | dark-surface/border |
| 1123 | A.3 Carbon Mono overrides on the base st | `.p-cmd kbd` | border | `1px solid #3f3f3f!important` | dark-surface/border |
| 1123 | A.3 Carbon Mono overrides on the base st | `.p-cmd kbd` | color | `#a3e635!important` | accent |
| 1141 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.ov-kpi-met` | --k | `#6ee7b7` | status |
| 1141 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.ov-kpi-no_exceptions` | --k | `#bef264` | accent |
| 1141 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.ov-kpi-partial` | --k | `#fdba74` | status |
| 1142 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.ov-kpi-not_met` | --k | `#fca5a5` | status |
| 1142 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.ov-kpi-not_assessed` | --k | `#a3a3a3` | light-on-dark |
| 1144 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.asel-trigger:hover` | border-color | `var(--quiet-2, #737373) !important` | status |
| 1145 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.asel-trigger:focus-visible, .asel.is-open .asel-trigger` | box-shadow | `0 0 0 3px rgba(163,230,53,.22) !important` | accent |
| 1147 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.confirm-dialog` | background | `#121212 !important` | dark-surface/border |
| 1147 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.confirm-dialog` | box-shadow | `0 20px 50px rgba(0,0,0,.55)` | shadow/scrim |
| 1157 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.flash, .flash.ok` | border-color | `rgba(52,211,153,.35) !important` | status |
| 1158 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.flash.err, .flash.error` | border-color | `rgba(248,113,113,.4) !important` | status |
| 1159 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.flash.warn` | border-color | `rgba(251,146,60,.4) !important` | status |
| 1165 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.swatch[style*="FEE4E2"]` | background | `rgba(248,113,113,.16) !important` | status |
| 1165 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.swatch[style*="FEE4E2"]` | border-color | `#f87171 !important` | status |
| 1166 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.swatch[style*="FEF0C7"]` | background | `rgba(251,146,60,.16) !important` | status |
| 1166 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.swatch[style*="FEF0C7"]` | border-color | `#fb923c !important` | status |
| 1167 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.swatch[style*="DCFAE6"]` | background | `rgba(52,211,153,.16) !important` | status |
| 1167 | A.4 Corrections F1-F9 (PDF pp.254-255) | `.swatch[style*="DCFAE6"]` | border-color | `#34d399 !important` | status |
| 1180 | A.4 Corrections F1-F9 (PDF pp.254-255) | `body.cm-public` | background-image | `linear-gradient(to right, rgba(255,255,255,.035) 1px, transparent 1px), linear-gradient(to` | light-on-dark |
| 1189 | Public chrome (no shell): grid backgroun | `.cm-public .lp-logo` | box-shadow | `0 0 28px rgba(163,230,53,.35)` | accent |
| 1219 | P01 Sign in (.login-p) | `.pg-login .lp-trust li` | border | `1px solid #2a2a2a` | dark-surface/border |
| 1227 | P02 Register (.reg-c: 1fr 440, gap 28, p | `.pg-register .reg-story` | border | `1px solid #2a2a2a` | dark-surface/border |
| 1234 | P02 Register (.reg-c: 1fr 440, gap 28, p | `.pg-register .reg-get` | border-color | `#262626` | dark-surface/border |
| 1299 | Public pages: P03 share, P04 verify (+ i | `.pg-public .kv > div` | border-top | `1px solid rgba(68,68,68,.45)` | dark-surface/border |
| 1514 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wiz` | border | `1px solid #2a2a2a` | dark-surface/border |
| 1519 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wrail` | background | `rgba(8,8,8,.28)` | dark-surface/border |
| 1523 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wstep-link:hover` | background | `rgba(255,255,255,.04)` | light-on-dark |
| 1526 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wstep-link.done:not(.on) b` | background | `rgba(52,211,153,.28)` | status |
| 1526 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wstep-link.done:not(.on) b` | color | `#a7f3d0` | status |
| 1559 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wiz-err` | background | `rgba(248,113,113,.16)` | status |
| 1559 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wiz-err` | color | `#fecaca` | status |
| 1559 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wiz-err` | border | `1px solid rgba(248,113,113,.4)` | status |
| 1561 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .asel:has(> select[aria-invalid=true]) .asel-trigger` | box-shadow | `0 0 0 3px rgba(248,113,113,.22) !important` | status |
| 1562 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .checks:has(input[aria-invalid=true]) label` | border-color | `rgba(248,113,113,.55)` | status |
| 1595 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wtarget` | border | `1px solid #2a2a2a` | dark-surface/border |
| 1595 | New-engagement wizard (P09–P18) — main.p | `.pg-wiz .wtarget` | background | `rgba(8,8,8,.28)` | dark-surface/border |
| 1673 | Page layer W-C (merged from carbon-pages | `.pg-eng .steps` | border | `1px solid #2a2a2a !important` | dark-surface/border |
| 1865 | Page layer W-C (merged from carbon-pages | `.pg-eng .ov-client > #edit > summary` | background | `rgba(255,255,255,.08)` | light-on-dark |
| 1865 | Page layer W-C (merged from carbon-pages | `.pg-eng .ov-client > #edit > summary` | border | `1px solid rgba(255,255,255,.18)` | light-on-dark |
| 1867 | Page layer W-C (merged from carbon-pages | `.pg-eng .ov-client > #edit > summary:hover` | background | `rgba(255,255,255,.14)` | light-on-dark |
| 1961 | P33–P36 Finding detail (.pg-find) | `.pg-find .wf .wf-step.cur::before` | box-shadow | `0 0 0 1px var(--accent-line), 0 0 10px rgba(190,242,100,.35)` | accent |
| 2135 | P30 AI drafts on (.pg-ai) and off (.pg-a | `.pg-ai .ai-finding-row.ai-finding-approved` | background | `rgba(52,211,153,.10)` | status |
| 2135 | P30 AI drafts on (.pg-ai) and off (.pg-a | `.pg-ai .ai-finding-row.ai-finding-approved` | border-left-color | `#34d399` | status |
| 2136 | P30 AI drafts on (.pg-ai) and off (.pg-a | `.pg-ai .ai-finding-row.ai-finding-approved:hover` | background | `rgba(52,211,153,.16)` | status |
| 2168 | X04 Scan detail (.pg-scan) | `.pg-scan .kv-table th` | border-bottom | `1px solid rgba(68,68,68,.45)` | dark-surface/border |
| 2178 | X03 Auth coverage (.pg-authcov) + _auth_ | `.pg-authcov .cov-strip .sev-card` | border | `1px solid #2a2a2a` | dark-surface/border |
