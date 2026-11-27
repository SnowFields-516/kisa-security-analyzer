import json
import os
from dotenv import load_dotenv
from google import genai

from threat_analyzer import enrich_notices_with_threat_intel

load_dotenv()

REPORT_CACHE_PATH = os.path.join("data", "gemini_reports_cache.json")


def load_report_cache() -> dict[str, str]:
    if not os.path.exists(REPORT_CACHE_PATH):
        return {}
    try:
        with open(REPORT_CACHE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def save_report_cache(cache: dict[str, str]) -> None:
    os.makedirs(os.path.dirname(REPORT_CACHE_PATH), exist_ok=True)
    with open(REPORT_CACHE_PATH, "w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False, indent=2)


def generate_security_report(notice: dict, force_regenerate: bool = False) -> str:
    """
    단일 보안 공지 데이터(KISA 본문 + CVSS/EPSS/KEV 지표)를 바탕으로
    Gemini API를 호출해 실무 대응 가이드를 생성하고 캐싱합니다.
    """
    cache_key = str(notice.get("notice_num", notice.get("title", "")))
    cache = load_report_cache()

    if not force_regenerate and cache_key in cache:
        return cache[cache_key]

    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return "[오류] .env 파일에 GEMINI_API_KEY가 설정되지 않았습니다."

    client = genai.Client(api_key=api_key)

    # CVE 상세 요약 텍스트 구성 (상위 5개 CVE 상세 설명 전달)
    cve_summaries = []
    for c in notice.get("cve_details", [])[:5]:
        kev_tag = "실제 악용 확인됨(CISA KEV)" if c["is_cisa_kev"] else "KEV 미등재"
        cve_summaries.append(
            f"- {c['cve_id']}: CVSS {c['cvss_score']} ({c['severity']}), "
            f"EPSS {c['epss_percent']}%, {kev_tag}\n  설명: {c['en_description'][:250]}"
        )
    cve_block = "\n".join(cve_summaries) if cve_summaries else "추출된 CVE 상세 정보 없음"

    prompt = f"""
당신은 대한민국 기업의 보안관제(SOC) 및 취약점 대응 총괄 전문가입니다.
아래의 KISA 보안공지 원문과 글로벌 위협 지표 교차 분석 결과를 바탕으로, 보안 담당자가 즉시 경영진 보고 및 실무 패치에 활용할 수 있는 핵심 대응 리포트를 한국어로 작성해 주세요.

[분석 대상 정보]
- 공지 제목: {notice.get('title')}
- 게시일 / 국내 조회수: {notice.get('date')} / {notice.get('views')}회 (게시판 평균: {notice.get('avg_board_views')}회)
- 사각지대 분류 결과: {notice.get('category')} (종합 위협점수: {notice.get('threat_score')}/100)
- 최고 CVSS: {notice.get('max_cvss')} | 최고 EPSS(30일 내 악용확률): {notice.get('max_epss')}% | CISA KEV 등재 여부: {notice.get('is_cisa_kev')} | 랜섬웨어 악용 연관성: {notice.get('ransomware_linked')}

[주요 CVE 글로벌 위협 상세]
{cve_block}

[KISA 공지 본문 발췌]
{notice.get('content', '')[:1200]}

[출력 형식 - 반드시 아래 4개 항목으로 간결하고 명확하게 작성]
1. **비전문가용 3줄 요약:** (경영진이나 일반 개발자도 이해할 수 있는 핵심 위험 요약)
2. **위험성 및 사각지대 진단:** (글로벌 공격 추세 대비 국내 관심도 수준과 방치 시 위험성)
3. **예상 공격 시나리오:** (공격자가 해당 취약점을 악용하는 구체적 방식)
4. **긴급 대응 및 우회 조치 체크리스트:** (패치 적용 방법 및 즉시 패치가 어려울 경우의 임시 완화 방안 2~3가지)
"""

    try:
        response = client.models.generate_content(
            model="gemini-3.8-flash",
            contents=prompt,
        )
        report_text = response.text.strip()
        cache[cache_key] = report_text
        save_report_cache(cache)
        return report_text
    except Exception as e:
        return f"[Gemini API 호출 오류] {e}"


if __name__ == "__main__":
    analyzed_list = enrich_notices_with_threat_intel(limit=10, force_refresh=False)
    if analyzed_list:
        top_blindspot = analyzed_list[0]
        print(f"=== AI 대응 리포트 생성 테스트: {top_blindspot['title']} ===\n")
        report = generate_security_report(top_blindspot)
        print(report)