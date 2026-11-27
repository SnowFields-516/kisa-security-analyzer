import json
import os
import time
import webbrowser

from gemini_analyzer import generate_security_report
from threat_analyzer import enrich_notices_with_threat_intel


def build_dashboard(
    output_path: str = "index_v2.html",
    limit: int = 10,
    force_refresh: bool = False,
    generate_all_reports: bool = False,
) -> str:
    """
    1. KISA 스크래핑 및 3대 위협 지표(CVSS, EPSS, KEV) 교차 분석 실행
    2. 사각지대(최우선 경보) 및 고위험 공지에 대해 Gemini AI 대응 리포트 생성
    3. 분석 데이터를 내장한 단독 실행형 보안 관제 대시보드(output_path) 빌드
    """
    print("[1/3] KISA 보안공지 및 글로벌 위협 지표 데이터를 로드합니다...")
    notices = enrich_notices_with_threat_intel(limit=limit, force_refresh=force_refresh)

    if not notices:
        print("[ERROR] 분석할 공지 데이터가 없습니다.")
        return ""

    print("[2/3] Gemini AI 보안 대응 리포트를 준비합니다...")
    for idx, notice in enumerate(notices, start=1):
        is_priority = notice["category"] in ("보안 사각지대 (최우선 경보)", "긴급 대응 이슈 (고위험·고관심)")
        if generate_all_reports or is_priority:
            print(f"  -> ({idx}/{len(notices)}) AI 리포트 로드/생성 중: {notice['title'][:35]}...")
            notice["ai_report"] = generate_security_report(notice)
        else:
            notice["ai_report"] = (
                "### 일반 모니터링 및 저위험 공지 안내\n"
                "- 본 공지는 현재 글로벌 실제 악용(CISA KEV) 또는 초고위험 임계치에 해당하지 않아 자동 AI 상세 분석 대상에서 제외되었습니다.\n"
                "- 필요 시 `dashboard_builder.py`에서 `generate_all_reports=True` 옵션으로 전체 리포트를 생성할 수 있습니다."
            )

    print(f"[3/3] HTML 보안 관제 대시보드({output_path})를 생성합니다...")
    generated_at = time.strftime("%Y-%m-%d %H:%M:%S")
    # HTML <script> 태그가 조기 종료되지 않도록 '</' 문자열을 안전하게 이스케이프
    notices_json = json.dumps(notices, ensure_ascii=False).replace("</", "<\\/")

    html_content = rf"""<!DOCTYPE html>
<html lang="ko">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>KISA 보안공지 사각지대 위협 인텔리전스 대시보드</title>
  <style>
    :root {{
      --bg-main: #0b1120;
      --bg-card: #111827;
      --bg-card-hover: #1e293b;
      --border: #1f2937;
      --text-main: #f3f4f6;
      --text-muted: #9ca3af;
      --accent-blue: #38bdf8;
      --danger: #ef4444;
      --danger-bg: rgba(239, 68, 68, 0.14);
      --warning: #f59e0b;
      --warning-bg: rgba(245, 158, 11, 0.14);
      --purple: #a855f7;
      --purple-bg: rgba(168, 85, 247, 0.14);
      --safe: #10b981;
      --safe-bg: rgba(16, 185, 129, 0.14);
    }}

    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: 'Pretendard', -apple-system, BlinkMacSystemFont, 'Malgun Gothic', sans-serif;
      background-color: var(--bg-main);
      color: var(--text-main);
      line-height: 1.6;
      padding: 24px;
    }}

    .container {{ max-width: 1440px; margin: 0 auto; }}

    header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      border-bottom: 1px solid var(--border);
      padding-bottom: 18px;
      margin-bottom: 24px;
      flex-wrap: wrap;
      gap: 12px;
    }}
    header h1 {{ font-size: 1.65rem; font-weight: 700; color: #ffffff; letter-spacing: -0.02em; }}
    header p {{ color: var(--text-muted); font-size: 0.92rem; margin-top: 4px; }}
    .meta-badge {{
      background: #1e293b;
      border: 1px solid #334155;
      padding: 6px 12px;
      border-radius: 6px;
      font-size: 0.82rem;
      color: var(--accent-blue);
    }}

    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }}
    .kpi-card {{
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px 20px;
    }}
    .kpi-label {{ font-size: 0.85rem; color: var(--text-muted); margin-bottom: 6px; }}
    .kpi-value {{ font-size: 1.85rem; font-weight: 700; }}
    .kpi-sub {{ font-size: 0.8rem; color: var(--text-muted); margin-top: 4px; }}

    .matrix-section {{
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 24px;
    }}
    .section-title {{
      font-size: 1.05rem;
      font-weight: 600;
      margin-bottom: 12px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
    }}
    .legend {{ display: flex; gap: 14px; font-size: 0.8rem; color: var(--text-muted); flex-wrap: wrap; }}
    .legend span {{ display: inline-flex; align-items: center; gap: 6px; }}
    .dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; }}

    .main-grid {{
      display: grid;
      grid-template-columns: 1.15fr 0.85fr;
      gap: 20px;
      align-items: start;
    }}
    @media (max-width: 1080px) {{
      .main-grid {{ grid-template-columns: 1fr; }}
    }}

    .panel {{
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px;
    }}

    .filters {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }}
    .filter-btn {{
      background: #1f2937;
      color: var(--text-muted);
      border: 1px solid #374151;
      padding: 6px 12px;
      border-radius: 6px;
      font-size: 0.82rem;
      cursor: pointer;
      transition: all 0.15s;
    }}
    .filter-btn:hover, .filter-btn.active {{
      background: var(--accent-blue);
      color: #0f172a;
      border-color: var(--accent-blue);
      font-weight: 600;
    }}

    .notice-list {{ display: flex; flex-direction: column; gap: 10px; }}
    .notice-item {{
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      cursor: pointer;
      transition: all 0.15s;
      background: #0f172a;
    }}
    .notice-item:hover {{ background: var(--bg-card-hover); border-color: #334155; }}
    .notice-item.selected {{
      border-color: var(--accent-blue);
      background: rgba(56, 189, 248, 0.08);
    }}
    .notice-top {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 6px;
    }}
    .badge {{
      font-size: 0.75rem;
      font-weight: 600;
      padding: 3px 8px;
      border-radius: 4px;
    }}
    .badge-blindspot {{ background: var(--danger-bg); color: var(--danger); border: 1px solid rgba(239,68,68,0.3); }}
    .badge-urgent {{ background: var(--warning-bg); color: var(--warning); border: 1px solid rgba(245,158,11,0.3); }}
    .badge-overheat {{ background: var(--purple-bg); color: var(--purple); border: 1px solid rgba(168,85,247,0.3); }}
    .badge-normal {{ background: var(--safe-bg); color: var(--safe); border: 1px solid rgba(16,185,129,0.3); }}

    .notice-title {{ font-size: 0.98rem; font-weight: 600; color: #f9fafb; margin-bottom: 8px; }}
    .metrics-row {{
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      font-size: 0.8rem;
      color: var(--text-muted);
    }}
    .metric-pill {{
      background: #1e293b;
      padding: 2px 8px;
      border-radius: 4px;
    }}
    .kev-true {{ color: #fca5a5; font-weight: 700; }}

    .detail-sticky {{ position: sticky; top: 20px; }}
    .detail-header {{ border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 16px; }}
    .detail-header h2 {{ font-size: 1.15rem; margin: 8px 0; color: #fff; }}
    .detail-link {{ color: var(--accent-blue); font-size: 0.84rem; text-decoration: none; }}
    .detail-link:hover {{ text-decoration: underline; }}

    .cve-box {{
      background: #0f172a;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      margin-bottom: 16px;
      max-height: 180px;
      overflow-y: auto;
    }}
    .cve-box-title {{ font-size: 0.82rem; font-weight: 600; color: var(--text-muted); margin-bottom: 8px; }}
    .cve-row {{
      font-size: 0.82rem;
      padding: 6px 0;
      border-bottom: 1px solid #1e293b;
      display: flex;
      justify-content: space-between;
      gap: 8px;
    }}
    .cve-row:last-child {{ border-bottom: none; }}

    .ai-report-box {{
      background: #0f172a;
      border: 1px solid #1e3a5f;
      border-radius: 8px;
      padding: 16px;
      font-size: 0.9rem;
      color: #e5e7eb;
      max-height: 540px;
      overflow-y: auto;
    }}
    .ai-report-box h3 {{ color: var(--accent-blue); font-size: 0.98rem; margin: 14px 0 6px; }}
    .ai-report-box h3:first-child {{ margin-top: 0; }}
    .ai-report-box ul, .ai-report-box ol {{ padding-left: 20px; margin-bottom: 8px; }}
    .ai-report-box li {{ margin-bottom: 4px; }}
    .ai-report-box strong {{ color: #ffffff; }}
    .ai-report-box hr {{ border: 0; border-top: 1px solid #1f2937; margin: 12px 0; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>🛡️ KISA 보안공지 사각지대 위협 인텔리전스 대시보드</h1>
        <p>국내 보안공지 관심도(조회수) × 글로벌 3대 위협 지표(NVD CVSS · FIRST EPSS · CISA KEV) 교차 분석 및 Gemini AI 대응 가이드</p>
      </div>
      <div class="meta-badge">분석 기준 시각: {generated_at}</div>
    </header>

    <section class="kpi-grid" id="kpiGrid"></section>

    <section class="matrix-section">
      <div class="section-title">
        <span>📊 보안 사각지대 매트릭스 (국내 조회수 vs 글로벌 위협 점수) — 점을 클릭하면 상세 리포트가 열립니다</span>
        <div class="legend">
          <span><i class="dot" style="background:#ef4444"></i>보안 사각지대 (고위험·저관심)</span>
          <span><i class="dot" style="background:#f59e0b"></i>긴급 대응 이슈 (고위험·고관심)</span>
          <span><i class="dot" style="background:#a855f7"></i>이슈 과열형 (저위험·고관심)</span>
          <span><i class="dot" style="background:#10b981"></i>일반 모니터링</span>
        </div>
      </div>
      <svg id="matrixChart" viewBox="0 0 900 320" style="width:100%; height:auto; background:#0f172a; border-radius:8px; border:1px solid #1f2937;"></svg>
    </section>

    <div class="main-grid">
      <section class="panel">
        <div class="section-title">
          <span>📋 분석된 KISA 보안 권고 목록 (우선순위 정렬)</span>
        </div>
        <div class="filters" id="filterBar">
          <button class="filter-btn active" data-filter="ALL">전체 보기</button>
          <button class="filter-btn" data-filter="보안 사각지대 (최우선 경보)">🚨 보안 사각지대</button>
          <button class="filter-btn" data-filter="긴급 대응 이슈 (고위험·고관심)">🔥 긴급 대응 이슈</button>
          <button class="filter-btn" data-filter="이슈 과열형 (저위험·고관심)">📢 이슈 과열형</button>
          <button class="filter-btn" data-filter="일반 모니터링">✅ 일반 모니터링</button>
        </div>
        <div class="notice-list" id="noticeList"></div>
      </section>

      <aside class="panel detail-sticky" id="detailPanel"></aside>
    </div>
  </div>

  <script>
    const NOTICES = {notices_json};
    let currentFilter = "ALL";
    let selectedIndex = 0;

    function getCategoryStyle(cat) {{
      if (cat.includes("사각지대")) return {{ badge: "badge-blindspot", color: "#ef4444" }};
      if (cat.includes("긴급")) return {{ badge: "badge-urgent", color: "#f59e0b" }};
      if (cat.includes("과열")) return {{ badge: "badge-overheat", color: "#a855f7" }};
      return {{ badge: "badge-normal", color: "#10b981" }};
    }}

    function renderKPIs() {{
      const total = NOTICES.length;
      const blindspots = NOTICES.filter(n => n.category.includes("사각지대")).length;
      const kevCount = NOTICES.filter(n => n.is_cisa_kev).length;
      const avgViews = total ? Math.round(NOTICES.reduce((acc, n) => acc + n.views, 0) / total) : 0;

      document.getElementById("kpiGrid").innerHTML = `
        <div class="kpi-card">
          <div class="kpi-label">전수 분석 보안 권고</div>
          <div class="kpi-value" style="color:#38bdf8">${{total}}건</div>
          <div class="kpi-sub">총 ${{NOTICES.reduce((a, n) => a + n.cve_details.length, 0)}}개 고유 CVE 교차 검증</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">🚨 보안 사각지대 (최우선 경보)</div>
          <div class="kpi-value" style="color:#ef4444">${{blindspots}}건</div>
          <div class="kpi-sub">고위험 취약점이나 국내 조회수 평균 미달</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">💥 CISA KEV 실제 악용 확인</div>
          <div class="kpi-value" style="color:#f59e0b">${{kevCount}}건</div>
          <div class="kpi-sub">해외 실제 침해사고 악용 공식 등재</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">📊 게시판 평균 조회수</div>
          <div class="kpi-value" style="color:#10b981">${{avgViews.toLocaleString()}}회</div>
          <div class="kpi-sub">국내 관심도 판단 기준선</div>
        </div>
      `;
    }}

    function renderMatrix() {{
      const svg = document.getElementById("matrixChart");
      const width = 900, height = 320;
      const padL = 65, padR = 45, padT = 38, padB = 50;
      const plotW = width - padL - padR;
      const plotH = height - padT - padB;

      const maxViews = Math.max(...NOTICES.map(n => n.views), 10000) * 1.12;
      const avgViews = NOTICES.length ? NOTICES[0].avg_board_views : 0;

      const scaleX = (v) => padL + (v / maxViews) * plotW;
      const scaleY = (score) => padT + plotH - (score / 100) * plotH;

      const avgX = scaleX(avgViews);
      const midY = scaleY(40);

      let html = `
        <rect x="${{padL}}" y="${{padT}}" width="${{Math.max(avgX - padL, 0)}}" height="${{midY - padT}}" fill="rgba(239, 68, 68, 0.08)" />
        <text x="${{padL + 10}}" y="${{padT + 18}}" fill="#fca5a5" font-size="11" font-weight="bold">🚨 보안 사각지대 영역 (고위험 · 저관심)</text>

        <line x1="${{padL}}" y1="${{padT + plotH}}" x2="${{width - padR}}" y2="${{padT + plotH}}" stroke="#334155" />
        <line x1="${{padL}}" y1="${{padT}}" x2="${{padL}}" y2="${{padT + plotH}}" stroke="#334155" />
        <line x1="${{avgX}}" y1="${{padT}}" x2="${{avgX}}" y2="${{padT + plotH}}" stroke="#38bdf8" stroke-dasharray="4,4" />
        <line x1="${{padL}}" y1="${{midY}}" x2="${{width - padR}}" y2="${{midY}}" stroke="#475569" stroke-dasharray="4,4" />

        <text x="${{avgX + 6}}" y="${{padT + plotH + 16}}" fill="#38bdf8" font-size="10.5">평균 조회수 (${{Math.round(avgViews).toLocaleString()}})</text>
        <text x="${{width / 2}}" y="${{height - 10}}" fill="#9ca3af" font-size="11" text-anchor="middle">국내 KISA 공지 조회수 (관심도)</text>
        <text x="18" y="${{height / 2}}" fill="#9ca3af" font-size="11" text-anchor="middle" transform="rotate(-90, 18, ${{height / 2}})">글로벌 위협점수</text>
      `;

      const points = NOTICES.map((n, idx) => ({{
        n,
        idx,
        cx: scaleX(n.views),
        cy: scaleY(n.threat_score),
        label: n.title.replace(" 제품 보안 업데이트 권고", "").slice(0, 14)
      }}));

      const occupiedBoxes = points.map(p => ({{
        x1: p.cx - 10,
        y1: p.cy - 10,
        x2: p.cx + 10,
        y2: p.cy + 10
      }}));

      function isOverlapping(box) {{
        if (box.x1 < padL - 5 || box.x2 > width - 10 || box.y1 < 12 || box.y2 > height - 24) {{
          return true;
        }}
        return occupiedBoxes.some(b =>
          !(box.x2 + 4 < b.x1 || box.x1 - 4 > b.x2 || box.y2 + 3 < b.y1 || box.y1 - 3 > b.y2)
        );
      }}

      const candidateOffsets = [
        {{ dx: 11, dy: 4, align: "start", needsLeader: false }},
        {{ dx: 18, dy: -22, align: "start", needsLeader: true }},
        {{ dx: 18, dy: 26, align: "start", needsLeader: true }},
        {{ dx: -18, dy: -22, align: "end", needsLeader: true }},
        {{ dx: -18, dy: 26, align: "end", needsLeader: true }},
        {{ dx: 26, dy: -42, align: "start", needsLeader: true }},
        {{ dx: 26, dy: 46, align: "start", needsLeader: true }},
        {{ dx: -26, dy: -42, align: "end", needsLeader: true }},
        {{ dx: -26, dy: 46, align: "end", needsLeader: true }},
        {{ dx: 35, dy: -62, align: "start", needsLeader: true }},
        {{ dx: 35, dy: 64, align: "start", needsLeader: true }}
      ];

      let leaderLayer = "";
      let pointLayer = "";
      let labelLayer = "";

      points.forEach((p) => {{
        const style = getCategoryStyle(p.n.category);
        const isSelected = p.idx === selectedIndex;
        const textW = p.label.length * 6.8 + 6;

        let chosen = candidateOffsets[0];
        let finalBox = null;

        for (const cand of candidateOffsets) {{
          const tx = p.cx + cand.dx;
          const ty = p.cy + cand.dy;
          const box = cand.align === "start"
            ? {{ x1: tx, y1: ty - 11, x2: tx + textW, y2: ty + 3 }}
            : {{ x1: tx - textW, y1: ty - 11, x2: tx, y2: ty + 3 }};

          if (!isOverlapping(box)) {{
            chosen = cand;
            finalBox = box;
            break;
          }}
        }}

        if (!finalBox) {{
          const fallbackDy = (p.idx % 2 === 0) ? -32 : 34;
          chosen = {{ dx: 20, dy: fallbackDy, align: "start", needsLeader: true }};
          const tx = p.cx + chosen.dx;
          const ty = p.cy + chosen.dy;
          finalBox = {{ x1: tx, y1: ty - 11, x2: tx + textW, y2: ty + 3 }};
        }}

        occupiedBoxes.push(finalBox);

        const tx = p.cx + chosen.dx;
        const ty = p.cy + chosen.dy;

        if (chosen.needsLeader) {{
          const elbowX = p.cx + (chosen.dx > 0 ? 12 : -12);
          const lineY = ty + 3;
          const endX = chosen.align === "start" ? tx + Math.min(textW, 55) : tx - Math.min(textW, 55);
          const strokeColor = isSelected ? "#ffffff" : style.color;

          leaderLayer += `
            <polyline points="${{p.cx}},${{p.cy}} ${{elbowX}},${{lineY}} ${{endX}},${{lineY}}"
                      fill="none" stroke="${{strokeColor}}" stroke-width="1.2" stroke-opacity="0.85" />
          `;
        }}

        pointLayer += `
          <g style="cursor:pointer" onclick="selectNotice(${{p.idx}})">
            <circle cx="${{p.cx}}" cy="${{p.cy}}" r="${{isSelected ? 9 : 6.5}}"
                    fill="${{style.color}}" stroke="${{isSelected ? '#ffffff' : '#0f172a'}}" stroke-width="2" />
          </g>
        `;

        labelLayer += `
          <g style="cursor:pointer" onclick="selectNotice(${{p.idx}})">
            <text x="${{tx}}" y="${{ty}}" text-anchor="${{chosen.align}}"
                  fill="${{isSelected ? '#ffffff' : '#e5e7eb'}}"
                  font-weight="${{isSelected ? '700' : '500'}}"
                  font-size="11">${{p.label}}</text>
          </g>
        `;
      }});

      svg.innerHTML = html + leaderLayer + pointLayer + labelLayer;
    }}

    function simpleMarkdownToHtml(md) {{
      if (!md) return "";
      return md
        .replace(/^### (.*$)/gim, "<h3>$1</h3>")
        .replace(/^---$/gim, "<hr>")
        .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
        .replace(/^\- \[ \] (.*$)/gim, "<li>☐ $1</li>")
        .replace(/^\- (.*$)/gim, "<li>$1</li>")
        .replace(/^\d+\. (.*$)/gim, "<li>$1</li>")
        .replace(/\n/g, "<br>");
    }}

    function renderNoticeList() {{
      const listEl = document.getElementById("noticeList");
      const filtered = NOTICES.map((n, idx) => ({{ ...n, originalIdx: idx }}))
        .filter(n => currentFilter === "ALL" || n.category === currentFilter);

      listEl.innerHTML = filtered.map(n => {{
        const style = getCategoryStyle(n.category);
        const isSel = n.originalIdx === selectedIndex ? "selected" : "";
        return `
          <div class="notice-item ${{isSel}}" onclick="selectNotice(${{n.originalIdx}})">
            <div class="notice-top">
              <span class="badge ${{style.badge}}">${{n.category}}</span>
              <span style="font-size:0.8rem; color:#9ca3af">No.${{n.notice_num}} | ${{n.date}}</span>
            </div>
            <div class="notice-title">${{n.title}}</div>
            <div class="metrics-row">
              <span class="metric-pill">👁️ 조회수: <strong>${{n.views.toLocaleString()}}</strong></span>
              <span class="metric-pill">🔥 CVSS: <strong>${{n.max_cvss}}</strong></span>
              <span class="metric-pill">📈 EPSS: <strong>${{n.max_epss}}%</strong></span>
              <span class="metric-pill ${{n.is_cisa_kev ? 'kev-true' : ''}}">🛡️ KEV: ${{n.is_cisa_kev ? '등재(악용확인)' : '미등재'}}</span>
              <span class="metric-pill">⚡ 위협점수: <strong>${{n.threat_score}}</strong></span>
            </div>
          </div>
        `;
      }}).join("");
    }}

    function renderDetail() {{
      const n = NOTICES[selectedIndex];
      if (!n) return;
      const style = getCategoryStyle(n.category);

      const cveRows = n.cve_details.length
        ? n.cve_details.map(c => `
            <div class="cve-row">
              <span><strong>${{c.cve_id}}</strong> (${{c.severity}})</span>
              <span>CVSS ${{c.cvss_score}} | EPSS ${{c.epss_percent}}% | ${{c.is_cisa_kev ? '<strong style="color:#ef4444">KEV 악용</strong>' : 'KEV 미등재'}}</span>
            </div>
          `).join("")
        : `<div class="cve-row">추출된 개별 CVE 번호가 없습니다.</div>`;

      document.getElementById("detailPanel").innerHTML = `
        <div class="detail-header">
          <span class="badge ${{style.badge}}">${{n.category}}</span>
          <h2>${{n.title}}</h2>
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
            <span style="font-size:0.82rem; color:#9ca3af;">게시일: ${{n.date}} · 조회수: ${{n.views.toLocaleString()}}회 (시간당 ${{n.views_per_hour}}회)</span>
            <a class="detail-link" href="${{n.url}}" target="_blank" rel="noopener">KISA 원문 공지 열기 ↗</a>
          </div>
        </div>

        <div class="cve-box">
          <div class="cve-box-title">🔍 추출된 CVE 전수 교차 검증 목록 (${{n.cve_details.length}}건)</div>
          ${{cveRows}}
        </div>

        <div style="font-size:0.88rem; font-weight:600; color:#38bdf8; margin-bottom:8px;">🤖 Gemini AI 맞춤형 보안 대응 리포트</div>
        <div class="ai-report-box">
          ${{simpleMarkdownToHtml(n.ai_report)}}
        </div>
      `;
    }}

    function selectNotice(idx) {{
      selectedIndex = idx;
      renderMatrix();
      renderNoticeList();
      renderDetail();
    }}

    document.getElementById("filterBar").addEventListener("click", (e) => {{
      if (!e.target.classList.contains("filter-btn")) return;
      document.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
      e.target.classList.add("active");
      currentFilter = e.target.dataset.filter;
      renderNoticeList();
    }});

    renderKPIs();
    renderMatrix();
    renderNoticeList();
    renderDetail();
  </script>
</body>
</html>
"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    abs_path = os.path.abspath(output_path)
    print(f"[SUCCESS] 대시보드 생성 완료: {abs_path}")
    return abs_path


if __name__ == "__main__":
    html_file = build_dashboard(
        output_path="index_v2.html",
        limit=10,
        force_refresh=False,
        generate_all_reports=False,
    )
    if html_file:
        webbrowser.open(f"file://{html_file}")