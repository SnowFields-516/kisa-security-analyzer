import json
import os
import random
import re
import time
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

BASE_URL = "https://krcert.or.kr"
LIST_URL = "https://krcert.or.kr/kr/bbs/list.do?menuNo=205020&bbsId=B0000133"
CACHE_PATH = os.path.join("data", "kisa_cache.json")
CACHE_TTL_SECONDS = 3600  # 캐시 유효 시간: 1시간

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/130.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
}


def load_cache() -> list[dict] | None:
    """유효 시간 내의 로컬 JSON 캐시가 존재하면 불러옵니다."""
    if not os.path.exists(CACHE_PATH):
        return None

    try:
        with open(CACHE_PATH, "r", encoding="utf-8") as f:
            cache_data = json.load(f)

        updated_at = cache_data.get("updated_at", 0)
        if time.time() - updated_at < CACHE_TTL_SECONDS:
            print("[INFO] 유효한 로컬 캐시(kisa_cache.json)에서 데이터를 불러옵니다.")
            return cache_data.get("notices", [])
    except (json.JSONDecodeError, OSError) as e:
        print(f"[WARN] 캐시 파일 읽기 실패, 새로 수집을 진행합니다: {e}")

    return None


def save_cache(notices: list[dict]) -> None:
    """수집된 공지 데이터를 로컬 JSON 파일로 저장합니다."""
    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    cache_payload = {
        "updated_at": time.time(),
        "updated_at_readable": time.strftime("%Y-%m-%d %H:%M:%S"),
        "count": len(notices),
        "notices": notices,
    }
    with open(CACHE_PATH, "w", encoding="utf-8") as f:
        json.dump(cache_payload, f, ensure_ascii=False, indent=2)
    print(f"[INFO] 로컬 캐시 저장 완료: {CACHE_PATH} (총 {len(notices)}건)")


def fetch_notice_detail(detail_url: str) -> dict:
    """개별 공지 상세 페이지에 접근해 본문 텍스트와 CVE 번호 목록을 추출합니다."""
    delay = random.uniform(1.2, 2.2)
    time.sleep(delay)

    response = requests.get(detail_url, headers=HEADERS, timeout=10)
    response.raise_for_status()
    soup = BeautifulSoup(response.text, "html.parser")

    content_area = (
        soup.select_one("div.content")
        or soup.select_one("div.board_view")
        or soup.select_one("td.content")
        or soup.select_one("div.dbdata")
        or soup.select_one("div#content")
    )

    if content_area:
        raw_text = content_area.get_text(separator="\n", strip=True)
    else:
        raw_text = soup.get_text(separator="\n", strip=True)

    clean_text = re.sub(r"\n{2,}", "\n", raw_text)

    found_cves = re.findall(r"CVE-\d{4}-\d{4,7}", clean_text, flags=re.IGNORECASE)
    unique_cves = list(dict.fromkeys(cve.upper() for cve in found_cves))

    return {
        "content": clean_text[:2000],
        "cve_ids": unique_cves,
    }


def fetch_notice_list(limit: int = 10) -> list[dict]:
    """KISA 보안공지 게시판 목록에서 상단 고정 '공지'를 제외하고 번호가 매겨진 게시글만 스크래핑합니다."""
    print("[INFO] KISA 보안공지 목록 페이지에 요청을 보냅니다...")
    response = requests.get(LIST_URL, headers=HEADERS, timeout=10)
    response.raise_for_status()

    soup = BeautifulSoup(response.text, "html.parser")
    rows = soup.select("table tbody tr")

    notices = []
    for row in rows:
        if len(notices) >= limit:
            break

        cells = [td.get_text(strip=True) for td in row.find_all("td")]
        if not cells:
            continue

        # 첫 번째 열(번호)이 순수 숫자인 게시글만 수집 (상단 '공지' 배지 제외)
        notice_num_str = cells[0].replace(",", "")
        if not notice_num_str.isdigit():
            continue

        link_tag = row.find("a")
        if not link_tag or not link_tag.get("href"):
            continue

        notice_num = int(notice_num_str)
        title = link_tag.get_text(strip=True)
        detail_url = urljoin(BASE_URL, link_tag["href"])

        posted_date = ""
        views = 0

        for cell_text in cells:
            if re.match(r"^\d{4}[-.]\d{2}[-.]\d{2}$", cell_text):
                posted_date = cell_text.replace(".", "-")

        # 번호 열(cells[0])을 제외한 나머지 열에서 뒤에서부터 조회수 탐색
        for cell_text in reversed(cells[1:]):
            numeric_str = cell_text.replace(",", "")
            if numeric_str.isdigit():
                views = int(numeric_str)
                break

        print(f"  -> [No.{notice_num}] 상세 수집 중: {title[:35]}... (조회수: {views})")
        try:
            detail_data = fetch_notice_detail(detail_url)
        except requests.RequestException as e:
            print(f"  [WARN] 상세 페이지 수집 실패 ({detail_url}): {e}")
            detail_data = {"content": "", "cve_ids": []}

        notices.append(
            {
                "notice_num": notice_num,
                "title": title,
                "date": posted_date,
                "views": views,
                "url": detail_url,
                "cve_ids": detail_data["cve_ids"],
                "content": detail_data["content"],
            }
        )

    return notices


def get_kisa_notices(limit: int = 10, force_refresh: bool = False) -> list[dict]:
    """캐시가 유효하면 캐시를 반환하고, 없거나 강제 새로고침 시 새로 스크래핑합니다."""
    if not force_refresh:
        cached = load_cache()
        if cached is not None:
            return cached

    notices = fetch_notice_list(limit=limit)
    if notices:
        save_cache(notices)
    return notices


if __name__ == "__main__":
    # 기존에 상단 공지만 담긴 캐시가 있다면 새로 덮어쓰기 위해 force_refresh=True로 1회 테스트
    results = get_kisa_notices(limit=10, force_refresh=True)
    print("\n=== 수집 결과 요약 ===")
    for idx, item in enumerate(results, start=1):
        print(f"{idx}. [No.{item['notice_num']} | {item['date']}] {item['title']}")
        print(f"   - 조회수: {item['views']} | 추출된 CVE: {item['cve_ids']}")