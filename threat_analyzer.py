import json
import os
import time
from datetime import datetime

import requests

from kisa_scraper import get_kisa_notices

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

CISA_CACHE_PATH = os.path.join("data", "cisa_kev_cache.json")
NVD_CACHE_PATH = os.path.join("data", "nvd_cve_cache.json")
ANALYZED_CACHE_PATH = os.path.join("data", "analyzed_notices.json")

CISA_CACHE_TTL = 86400  # CISA KEV 피드 캐시: 24시간

HEADERS = {
    "User-Agent": "KISA-Security-Blindspot-Analyzer/1.0",
    "Accept": "application/json",
}


def load_json_file(path: str, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default


def save_json_file(path: str, payload) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)


def fetch_cisa_kev_map() -> dict[str, dict]:
    """CISA KEV 전체 피드를 조회하여 {CVE_ID: 상세정보} 딕셔너리로 반환합니다."""
    cached = load_json_file(CISA_CACHE_PATH, None)
    if cached and (time.time() - cached.get("updated_at", 0) < CISA_CACHE_TTL):
        print("[INFO] 로컬 캐시에서 CISA KEV 목록을 불러옵니다.")
        return cached.get("kev_map", {})

    print("[INFO] CISA KEV 공식 JSON 피드를 다운로드합니다...")
    try:
        resp = requests.get(CISA_KEV_URL, headers=HEADERS, timeout=15)
        resp.raise_for_status()
        data = resp.json()
        kev_map = {}
        for item in data.get("vulnerabilities", []):
            cve_id = item.get("cveID", "").upper()
            if cve_id:
                kev_map[cve_id] = {
                    "date_added": item.get("dateAdded", ""),
                    "ransomware_use": item.get("knownRansomwareCampaignUse", "Unknown"),
                    "required_action": item.get("requiredAction", ""),
                }
        save_json_file(CISA_CACHE_PATH, {"updated_at": time.time(), "kev_map": kev_map})
        print(f"[INFO] CISA KEV 로드 완료 (총 {len(kev_map)}건)")
        return kev_map
    except requests.RequestException as e:
        print(f"[WARN] CISA KEV 조회 실패: {e}")
        return cached.get("kev_map", {}) if cached else {}


def fetch_epss_batch(cve_ids: list[str]) -> dict[str, dict]:
    """FIRST EPSS API에 여러 CVE를 쉼표로 묶어 1회 일괄 조회합니다."""
    if not cve_ids:
        return {}

    unique_cves = list(dict.fromkeys(c.upper() for c in cve_ids))
    epss_map = {}

    # URL 길이 제한 방지를 위해 최대 50개씩 청크 분할 호출
    chunk_size = 50
    for i in range(0, len(unique_cves), chunk_size):
        chunk = unique_cves[i : i + chunk_size]
        print(f"[INFO] FIRST EPSS API 일괄 조회 중 ({len(chunk)}개 CVE)...")
        try:
            resp = requests.get(
                FIRST_EPSS_URL,
                params={"cve": ",".join(chunk)},
                headers=HEADERS,
                timeout=15,
            )
            resp.raise_for_status()
            for row in resp.json().get("data", []):
                cve = row.get("cve", "").upper()
                epss_map[cve] = {
                    "epss": round(float(row.get("epss", 0.0)) * 100, 2),  # 백분율(%) 변환
                    "percentile": round(float(row.get("percentile", 0.0)) * 100, 1),
                }
        except requests.RequestException as e:
            print(f"[WARN] FIRST EPSS API 조회 실패: {e}")

    return epss_map


def fetch_nvd_cvss_map(cve_ids: list[str]) -> dict[str, dict]:
    """NVD API 2.0에서 CVSS 점수를 조회하며, 이미 조회된 CVE는 로컬 캐시를 재사용합니다."""
    nvd_cache = load_json_file(NVD_CACHE_PATH, {})
    unique_cves = list(dict.fromkeys(c.upper() for c in cve_ids))
    updated = False

    for cve in unique_cves:
        if cve in nvd_cache:
            continue

        print(f"  -> NVD API 조회 중: {cve}")
        try:
            resp = requests.get(
                NVD_API_URL,
                params={"cveId": cve},
                headers=HEADERS,
                timeout=15,
            )
            if resp.status_code == 429:
                print("  [WARN] NVD 요청 한도 초과, 6초 대기 후 재시도...")
                time.sleep(6)
                resp = requests.get(
                    NVD_API_URL,
                    params={"cveId": cve},
                    headers=HEADERS,
                    timeout=15,
                )
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])

            cvss_score = 0.0
            severity = "NONE"
            en_description = ""

            if vulns:
                cve_obj = vulns[0].get("cve", {})
                # 영문 공식 설명 추출 (추후 Gemini 분석 보조 자료)
                for desc in cve_obj.get("descriptions", []):
                    if desc.get("lang") == "en":
                        en_description = desc.get("value", "")
                        break

                metrics = cve_obj.get("metrics", {})
                for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if metric_key in metrics and metrics[metric_key]:
                        cvss_data = metrics[metric_key][0].get("cvssData", {})
                        cvss_score = float(cvss_data.get("baseScore", 0.0))
                        severity = cvss_data.get(
                            "baseSeverity",
                            metrics[metric_key][0].get("baseSeverity", "UNKNOWN"),
                        )
                        break

            nvd_cache[cve] = {
                "cvss_score": cvss_score,
                "severity": severity,
                "en_description": en_description[:600],
            }
            updated = True
            # NVD 비인증 Rate Limit(30초당 5건) 준수를 위한 안전 대기
            time.sleep(1.5)
        except requests.RequestException as e:
            print(f"  [WARN] NVD 조회 실패 ({cve}): {e}")
            nvd_cache[cve] = {"cvss_score": 0.0, "severity": "ERROR", "en_description": ""}

    if updated:
        save_json_file(NVD_CACHE_PATH, nvd_cache)

    return nvd_cache


def calculate_views_per_hour(date_str: str, views: int) -> float:
    """게시일로부터 경과 시간을 계산해 시간당 조회수(관심 속도)를 산출합니다."""
    if not date_str:
        return float(views)
    try:
        posted_dt = datetime.strptime(date_str, "%Y-%m-%d")
        elapsed_hours = max((datetime.now() - posted_dt).total_seconds() / 3600.0, 24.0)
        return round(views / elapsed_hours, 2)
    except ValueError:
        return float(views)


def classify_blindspot(
    is_kev: bool,
    max_cvss: float,
    max_epss: float,
    views: int,
    avg_views: float,
) -> tuple[str, float]:
    """
    글로벌 위협도와 국내 관심도(조회수)를 교차 분석해 사각지대 유형과 종합 위협 점수를 반환합니다.
    """
    # 글로벌 위협 점수 (0 ~ 100 환산)
    threat_score = (max_cvss * 5.0) + (max_epss * 0.3) + (20.0 if is_kev else 0.0)
    threat_score = round(min(threat_score, 100.0), 1)

    high_global_threat = is_kev or (max_cvss >= 8.0) or (max_epss >= 20.0)
    low_domestic_attention = views < avg_views

    if high_global_threat and low_domestic_attention:
        category = "보안 사각지대 (최우선 경보)"
    elif high_global_threat and not low_domestic_attention:
        category = "긴급 대응 이슈 (고위험·고관심)"
    elif not high_global_threat and not low_domestic_attention:
        category = "이슈 과열형 (저위험·고관심)"
    else:
        category = "일반 모니터링"

    return category, threat_score


def enrich_notices_with_threat_intel(limit: int = 10, force_refresh: bool = False) -> list[dict]:
    """KISA 공지 목록에 CVSS, EPSS, CISA KEV 및 사각지대 분류 결과를 결합합니다."""
    notices = get_kisa_notices(limit=limit, force_refresh=force_refresh)
    if not notices:
        return []

    all_cves = [cve for n in notices for cve in n.get("cve_ids", [])]

    kev_map = fetch_cisa_kev_map()
    epss_map = fetch_epss_batch(all_cves)
    nvd_map = fetch_nvd_cvss_map(all_cves)

    avg_views = sum(n.get("views", 0) for n in notices) / len(notices)
    enriched_results = []

    for notice in notices:
        cve_details = []
        max_cvss = 0.0
        max_epss = 0.0
        any_kev = False
        ransomware_linked = False

        for cve in notice.get("cve_ids", []):
            nvd_info = nvd_map.get(cve, {"cvss_score": 0.0, "severity": "NONE", "en_description": ""})
            epss_info = epss_map.get(cve, {"epss": 0.0, "percentile": 0.0})
            kev_info = kev_map.get(cve)

            is_kev = kev_info is not None
            if is_kev:
                any_kev = True
                if kev_info.get("ransomware_use") == "Known":
                    ransomware_linked = True

            max_cvss = max(max_cvss, nvd_info["cvss_score"])
            max_epss = max(max_epss, epss_info["epss"])

            cve_details.append(
                {
                    "cve_id": cve,
                    "cvss_score": nvd_info["cvss_score"],
                    "severity": nvd_info["severity"],
                    "epss_percent": epss_info["epss"],
                    "epss_percentile": epss_info["percentile"],
                    "is_cisa_kev": is_kev,
                    "kev_info": kev_info,
                    "en_description": nvd_info["en_description"],
                }
            )

        views = notice.get("views", 0)
        category, threat_score = classify_blindspot(
            is_kev=any_kev,
            max_cvss=max_cvss,
            max_epss=max_epss,
            views=views,
            avg_views=avg_views,
        )

        enriched_notice = {
            **notice,
            "views_per_hour": calculate_views_per_hour(notice.get("date", ""), views),
            "avg_board_views": round(avg_views, 1),
            "max_cvss": max_cvss,
            "max_epss": max_epss,
            "is_cisa_kev": any_kev,
            "ransomware_linked": ransomware_linked,
            "threat_score": threat_score,
            "category": category,
            "cve_details": cve_details,
        }
        enriched_results.append(enriched_notice)

    # 사각지대 우선순위 및 위협 점수 내림차순 정렬
    enriched_results.sort(
        key=lambda x: (x["category"] == "보안 사각지대 (최우선 경보)", x["threat_score"]),
        reverse=True,
    )

    save_json_file(ANALYZED_CACHE_PATH, enriched_results)
    return enriched_results


if __name__ == "__main__":
    analyzed = enrich_notices_with_threat_intel(limit=10, force_refresh=False)
    print("\n=== 4차원 위협 교차 분석 및 사각지대 판별 결과 ===")
    for idx, item in enumerate(analyzed, start=1):
        print(f"{idx}. [{item['category']}] {item['title']}")
        print(
            f"   - 조회수: {item['views']} (게시판 평균: {item['avg_board_views']}) | "
            f"최고 CVSS: {item['max_cvss']} | 최고 EPSS: {item['max_epss']}% | "
            f"CISA KEV: {item['is_cisa_kev']} | 위협점수: {item['threat_score']}"
        )