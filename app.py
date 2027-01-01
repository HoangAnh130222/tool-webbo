import base64
import csv
import datetime
import hashlib
import hmac
import html as html_lib
import os
import re
import threading
import time
import urllib.request
import uuid
from io import StringIO
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

import httpx
from bs4 import BeautifulSoup
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

LICENSE_CSV_URL = os.environ.get(
    "LICENSE_CSV_URL",
    "https://docs.google.com/spreadsheets/d/1BSKOIAazt_OWCq-qg10Xtlb3L-j6OqpL1saFwBv5InI/export?format=csv&gid=0",
)
APPS_SCRIPT_URL = os.environ.get("APPS_SCRIPT_URL", "").strip()
APPS_SCRIPT_SECRET = os.environ.get("APPS_SCRIPT_SECRET", "").strip()
DEFAULT_MAX_ACC_PER_KEY = int(os.environ.get("DEFAULT_MAX_ACC_PER_KEY", "2"))
DEFAULT_EXPIRES = os.environ.get("DEFAULT_EXPIRES", "31/12/2050").strip()
HEARTBEAT_SEC = 60
NETWORK_GRACE = 3
MAX_CONCURRENT_JOBS = int(os.environ.get("MAX_CONCURRENT_JOBS", "20"))
MAX_ATTEMPT = 3
DONE_RATE = 100

BASE_URL = "https://hive.cju.ac.kr"
LOGIN_URL = f"{BASE_URL}/security/login"
CLASSROOM_URL = f"{BASE_URL}/usr/classroom/main.do"
ITEM_LIST_URL = f"{BASE_URL}/usr/lcms/organization/item/list/json.do"
INIT_URL = f"{BASE_URL}/learning/api/simple/initialize.do"
COMMIT_URL = f"{BASE_URL}/learning/api/simple/commit.do"
TERMINATE_URL = f"{BASE_URL}/learning/api/simple/terminate.do"

COURSES = {
    "[300시간] TOPIK 1급": f"{BASE_URL}/usr/classroom/main.do?currentMenuId=&courseApplySeq=11779329&courseActiveSeq=141449",
    "[300시간] TOPIK 2급": f"{BASE_URL}/usr/classroom/main.do?currentMenuId=&courseApplySeq=11780241&courseActiveSeq=141451",
    "[300시간] TOPIK 3급": f"{BASE_URL}/usr/classroom/main.do?currentMenuId=&courseApplySeq=11781153&courseActiveSeq=141453",
}


def _is_expired(raw: str) -> bool:
    s = (raw or "").strip()
    if not s:
        return False
    token = s.replace("/", "-").split()[0]
    for fmt in ("%d-%m-%Y", "%Y-%m-%d"):
        try:
            d = datetime.datetime.strptime(token, fmt).date()
            return datetime.date.today() > d
        except ValueError:
            continue
    return False


def _license_error_message(res: Dict[str, Any]) -> str:
    st = res.get("status", "notfound")
    if st == "blocked":
        return "Key đã bị khóa hoặc thu hồi"
    if st == "expired":
        return f"Key đã hết hạn ({res.get('expires', '')})"
    if st == "limit_reached":
        return f"Key đã đạt giới hạn {res.get('used', 0)}/{res.get('max', DEFAULT_MAX_ACC_PER_KEY)} tài khoản HIVE"
    if st == "unauthorized":
        return "Lỗi xác thực cấu hình APPS_SCRIPT_SECRET trên server"
    if st == "error":
        return f"Lỗi kiểm tra Key: {res.get('message', 'unknown')}"
    return "Key không tồn tại hoặc không hợp lệ"


def _call_apps_script(payload: Dict[str, Any], timeout: int = 15) -> Dict[str, Any]:
    body = dict(payload)
    body["secret"] = APPS_SCRIPT_SECRET
    with httpx.Client(
        follow_redirects=True,
        timeout=timeout,
        limits=httpx.Limits(max_keepalive_connections=0),
    ) as client:
        resp = client.post(APPS_SCRIPT_URL, json=body)
        resp.raise_for_status()
        data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Phản hồi Apps Script không hợp lệ")
    return data


def _job_crypto_key() -> bytes:
    seed = APPS_SCRIPT_SECRET or APPS_SCRIPT_URL or "cju-hive-active-job-fallback"
    return hashlib.sha256(seed.encode("utf-8")).digest()


def _encrypt_job_password(password: str) -> str:
    enc_key = _job_crypto_key()
    nonce = os.urandom(16)
    plain = password.encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(plain):
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        stream.extend(block)
        counter += 1
    ct = bytes(a ^ b for a, b in zip(plain, stream[: len(plain)]))
    tag = hmac.new(enc_key, nonce + ct, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")


def _decrypt_job_password(token: str) -> Optional[str]:
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        if len(raw) < 32:
            return None
        nonce, tag, ct = raw[:16], raw[16:32], raw[32:]
        enc_key = _job_crypto_key()
        expected = hmac.new(enc_key, nonce + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expected):
            return None
        stream = bytearray()
        counter = 0
        while len(stream) < len(ct):
            block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
            stream.extend(block)
            counter += 1
        plain = bytes(a ^ b for a, b in zip(ct, stream[: len(ct)]))
        return plain.decode("utf-8")
    except Exception:
        return None


def _save_active_job_remote(job: "JobState", password: str, course_url: str) -> None:
    if not APPS_SCRIPT_URL:
        return
    try:
        _call_apps_script({
            "action": "save_active_job",
            "job_id": job.job_id,
            "key": job.key,
            "username": job.username,
            "payload": _encrypt_job_password(password),
            "course_url": course_url,
        })
    except Exception:
        pass


def _remove_active_job_remote(job_id: str) -> None:
    if not APPS_SCRIPT_URL or not job_id:
        return
    try:
        _call_apps_script({
            "action": "remove_active_job",
            "job_id": job_id,
        })
    except Exception:
        pass


def check_or_bind_license(key: str, username: str = "", action: str = "check") -> Dict[str, Any]:
    target_key = key.strip()
    user_norm = username.strip().upper()

    if APPS_SCRIPT_URL:
        data = _call_apps_script({
            "action": action,
            "key": target_key,
            "username": user_norm,
        })
        if "status" not in data:
            raise ValueError("Phản hồi Apps Script không hợp lệ")
        data.setdefault("max", DEFAULT_MAX_ACC_PER_KEY)
        data.setdefault("expires", DEFAULT_EXPIRES)
        return data

    # Fallback: chỉ đọc CSV nếu chưa cấu hình APPS_SCRIPT_URL
    req = urllib.request.Request(LICENSE_CSV_URL, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=12) as resp:
        raw = resp.read().decode("utf-8", "ignore")
    rows = list(csv.reader(StringIO(raw)))
    target = target_key.upper()
    for i, row in enumerate(rows):
        if not row:
            continue
        row_key = (row[0] or "").strip().upper()
        if i == 0 and row_key in ("KEY", "MA KEY", "MÃ KEY", "LICENSE", "LICENSE_KEY"):
            continue
        if row_key != target:
            continue
        st = (row[1] if len(row) > 1 else "").strip().lower()
        raw_acc = (row[2] if len(row) > 2 else "").strip()
        accounts = [s.strip().upper() for s in raw_acc.split(",") if s.strip()]
        try:
            max_acc = int((row[3] if len(row) > 3 else "").strip())
            if max_acc <= 0:
                max_acc = DEFAULT_MAX_ACC_PER_KEY
        except ValueError:
            max_acc = DEFAULT_MAX_ACC_PER_KEY
        expires = (row[4] if len(row) > 4 else "").strip() or DEFAULT_EXPIRES

        if st not in ("active", "ok", "1", "duoc"):
            return {"ok": False, "status": "blocked", "used": len(accounts), "max": max_acc, "expires": expires}
        if _is_expired(expires):
            return {"ok": False, "status": "expired", "used": len(accounts), "max": max_acc, "expires": expires}
        if not user_norm:
            return {"ok": True, "status": "active", "used": len(accounts), "max": max_acc, "expires": expires}
        if user_norm in accounts:
            return {"ok": True, "status": "active", "bound": True, "used": len(accounts), "max": max_acc, "expires": expires}
        if len(accounts) >= max_acc:
            return {"ok": False, "status": "limit_reached", "used": len(accounts), "max": max_acc, "expires": expires}
        return {"ok": True, "status": "active", "bound": False, "used": len(accounts), "max": max_acc, "expires": expires}

    return {"ok": False, "status": "notfound", "used": 0, "max": DEFAULT_MAX_ACC_PER_KEY, "expires": DEFAULT_EXPIRES}


def fetch_license_status(key: str) -> str:
    return str(check_or_bind_license(key, action="check").get("status", "notfound"))


def course_sequence(start_course_url: str) -> List[str]:
    urls = list(COURSES.values())
    if start_course_url not in urls:
        return []
    idx = urls.index(start_course_url)
    return urls[idx:] + urls[:idx]


class JobState:
    def __init__(self, job_id: str, key: str, username: str, license_info: Dict[str, Any] = None):
        self.job_id = job_id
        self.key = key.strip()
        self.key_norm = key.strip().upper()
        self.username = username.strip()
        self.username_norm = username.strip().upper()
        self.bound = False
        self.license_info: Dict[str, Any] = dict(license_info or {})
        self.status = "running"
        self.finished_at: Optional[float] = None
        self.stop_event = threading.Event()
        self.logs: List[str] = []
        self.progress: Dict[str, Any] = {}
        self._lock = threading.Lock()

    def mark_finished(self, status: str) -> None:
        with self._lock:
            self.status = status
            self.finished_at = time.time()

    def set_progress(self, **kwargs: Any) -> None:
        with self._lock:
            self.progress.update(kwargs)
            self.progress["updated_at"] = time.time()

    def set_license_info(self, res: Dict[str, Any]) -> None:
        with self._lock:
            self.license_info = {
                "used": res.get("used", 0),
                "max": res.get("max", DEFAULT_MAX_ACC_PER_KEY),
                "expires": res.get("expires", DEFAULT_EXPIRES),
            }

    def log(self, message: str) -> None:
        line = time.strftime("[%H:%M:%S] ") + str(message)
        with self._lock:
            self.logs.append(line)
            if len(self.logs) > 200:
                self.logs = self.logs[-200:]


JOBS: Dict[str, JobState] = {}
JOBS_LOCK = threading.Lock()
JOB_RETENTION_SEC = 24 * 3600


def _cleanup_old_jobs_locked() -> None:
    now = time.time()
    stale_ids = [
        jid for jid, j in JOBS.items()
        if j.status != "running" and j.finished_at is not None and (now - j.finished_at) > JOB_RETENTION_SEC
    ]
    for jid in stale_ids:
        JOBS.pop(jid, None)


def _authorize_job(job: JobState, provided_key: str) -> None:
    if not provided_key or not hmac.compare_digest(job.key_norm, provided_key.strip().upper()):
        raise HTTPException(status_code=403, detail="Không có quyền truy cập phiên chạy này")


def heartbeat_worker(job: JobState) -> None:
    net_fail = 0
    while not job.stop_event.is_set():
        if job.stop_event.wait(HEARTBEAT_SEC):
            break
        try:
            res = check_or_bind_license(job.key, job.username, action="check")
            net_fail = 0
        except Exception:
            net_fail += 1
            job.log(f"[TIM] Lỗi mạng kiểm tra Key ({net_fail}/{NETWORK_GRACE}).")
            if net_fail >= NETWORK_GRACE:
                job.log("[TIM] Mất kết nối server kiểm tra Key -> dừng tool.")
                job.stop_event.set()
            continue
        if not res.get("ok"):
            job.log(f"[TIM] Key không còn hiệu lực ({_license_error_message(res)}) -> dừng tool.")
            job.stop_event.set()
            break
        job.set_license_info(res)
        if job.bound and not res.get("bound", True):
            job.log("[TIM] Tài khoản đã bị gỡ khỏi Key trên Google Sheet -> dừng tool.")
            job.stop_event.set()
            break


def parse_lessons_from_html(html: str) -> List[Dict]:
    soup = BeautifulSoup(html, "html.parser")
    out = []
    for btn in soup.find_all("button"):
        oc = btn.get("onclick") or ""
        m = re.search(r"doStudy(?:Popup|PopupResume)\s*\(\s*['\"]?(\d+)", oc)
        if not m:
            continue
        parent = btn.find_parent("li") or btn.find_parent(class_="top") or btn.find_parent(class_="lst") or btn.parent
        rate = -1
        title = ""
        if parent:
            txt = parent.get_text(" ", strip=True)
            mm = re.search(r"(\d{1,3})\s*%", txt)
            if mm:
                rate = int(mm.group(1))
            # Tách tên ngắn của bài (vd "1교시 1강"), bỏ phần nút bấm & thống kê phía sau
            head = re.split(r"온라인\s*학습|학습자료|진도율|출결|체크횟수|학습횟수|학습시간|\d{1,3}\s*%", txt)[0]
            head = re.sub(r"\s+", " ", head).strip(" -|:")
            if head and len(head) <= 35:
                title = head
        out.append({"id": m.group(1), "rate": rate, "num": len(out) + 1, "title": title})
    return out


def hive_login(client: httpx.Client, username: str, password: str, job: JobState) -> bool:
    job.log("Đang đăng nhập HIVE qua HTTP API...")
    client.get(f"{BASE_URL}/common/login/loginpage.do", timeout=20)
    resp = client.post(
        LOGIN_URL,
        data={
            "loginType": "1",
            "loginKind": "1",
            "type": "http",
            "j_username": username,
            "j_password": password,
            "currentMenuId": "900001",
        },
        follow_redirects=True,
        timeout=25,
    )
    resp_url = str(resp.url)
    if "param=failure" in resp_url or "/common/login/loginpage.do" in resp_url:
        job.log("Đăng nhập thất bại: Sai tài khoản hoặc mật khẩu HIVE.")
        return False

    # HIVE trả về /common/security.jsp (redirect bằng JS), nên cần kiểm tra biến param
    # và truy cập thử trang cần đăng nhập để xác thực phiên thực sự.
    param_match = re.search(r'var\s+param\s*=\s*"([^"]*)"', resp.text)
    param_val = param_match.group(1) if param_match else ""
    if param_val in ("failure", "accessRole", "previous", "logout"):
        job.log("Đăng nhập thất bại: Sai tài khoản hoặc mật khẩu HIVE.")
        return False

    verify_resp = client.get(CLASSROOM_URL, follow_redirects=True, timeout=20)
    verify_url = str(verify_resp.url)
    if "/common/login/loginpage.do" in verify_url or "j_username" in verify_resp.text:
        if param_val == "concurrent":
            job.log("Đăng nhập thất bại: Tài khoản HIVE đang đăng nhập ở nơi khác.")
        else:
            job.log("Đăng nhập thất bại: Sai tài khoản hoặc mật khẩu HIVE.")
        return False

    job.log("Đăng nhập thành công!")
    return True


def _course_display_name(url: str, a_seq: str = "") -> str:
    for n, u in COURSES.items():
        if u == url or (a_seq and f"courseActiveSeq={a_seq}" in u):
            return n
    return f"TOPIK ({a_seq})" if a_seq else "TOPIK"


def _resolve_user_courses(client: httpx.Client, seq: List[str], job: JobState) -> List[str]:
    """Tự động lấy courseApplySeq / courseActiveSeq của chính tài khoản đang đăng nhập từ trang tổng quan HIVE."""
    try:
        dash_resp = client.get(f"{BASE_URL}/usr/member/stu/dash/detail.do", follow_redirects=True, timeout=20)
        raw_html = dash_resp.text or ""
        html = html_lib.unescape(raw_html)
    except Exception:
        return seq

    found_by_active: Dict[str, str] = {}
    found_pairs: List[tuple[str, str, str]] = []

    def _add_pair(apply_id: str, active_id: str, start: int, end: int) -> None:
        if not apply_id or not active_id:
            return
        if active_id not in found_by_active:
            found_by_active[active_id] = apply_id
        ctx = html[max(0, start - 400):min(len(html), end + 400)]
        found_pairs.append((apply_id, active_id, ctx))

    # Pattern 1: doClassroom({ courseApplySeq: '...', courseActiveSeq: '...' })
    for m in re.finditer(r"doClassroom\s*\(\s*\{([^}]+)\}", html):
        block = m.group(1)
        m_apply = re.search(r"courseApplySeq['\"]?\s*:\s*['\"]?(\d+)", block)
        m_active = re.search(r"courseActiveSeq['\"]?\s*:\s*['\"]?(\d+)", block)
        if m_apply and m_active:
            _add_pair(m_apply.group(1), m_active.group(1), m.start(), m.end())

    # Pattern 2: doClassroom('11779275', '141449', ...)
    for m in re.finditer(r"doClassroom\s*\(\s*['\"]?(\d{5,})['\"]?\s*,\s*['\"]?(\d{4,})['\"]?", html):
        _add_pair(m.group(1), m.group(2), m.start(), m.end())

    # Pattern 3: URL query params courseApplySeq=...&courseActiveSeq=...
    for m in re.finditer(
        r"(?:courseApplySeq=(\d+)[^\"'\s>]{0,80}courseActiveSeq=(\d+)|courseActiveSeq=(\d+)[^\"'\s>]{0,80}courseApplySeq=(\d+))",
        html,
    ):
        apply_id = m.group(1) or m.group(4)
        active_id = m.group(2) or m.group(3)
        _add_pair(apply_id, active_id, m.start(), m.end())

    # Pattern 4: Các cặp key-value gần nhau trong HTML/JS (vd JSON hoặc input/data-attr)
    for m in re.finditer(
        r"courseApplySeq['\"]?\s*[:=]\s*['\"]?(\d+)[\s\S]{0,120}?courseActiveSeq['\"]?\s*[:=]\s*['\"]?(\d+)",
        html,
    ):
        _add_pair(m.group(1), m.group(2), m.start(), m.end())

    if not found_pairs:
        hint = ""
        m_dbg = re.search(r"(doClassroom\s*\([^)]{0,120}\)|141449)", html)
        if m_dbg:
            s_idx = max(0, m_dbg.start() - 60)
            e_idx = min(len(html), m_dbg.end() + 80)
            hint = " | Mẫu: " + re.sub(r"\s+", " ", html[s_idx:e_idx])
        job.log(f"[MÔN HỌC] Không tự đọc được courseApplySeq trên trang tổng quan (HTML {len(html)} ký tự){hint}")
        return seq

    resolved: List[str] = []
    updated_count = 0
    for url in seq:
        params = parse_qs(urlsplit(url).query)
        orig_apply = params.get("courseApplySeq", [""])[0]
        orig_active = params.get("courseActiveSeq", [""])[0]

        new_apply = found_by_active.get(orig_active, "")
        new_active = orig_active

        # Nếu khác courseActiveSeq (khóa/kỳ khác), thử khớp theo tên TOPIK 1급 / 2급 / 3급
        if not new_apply:
            course_name = next((n for n, u in COURSES.items() if u == url), "")
            level_m = re.search(r"TOPIK\s*(\d)\s*급", course_name, re.IGNORECASE)
            if level_m:
                lvl = level_m.group(1)
                for apply_id, active_id, ctx in found_pairs:
                    if re.search(rf"TOPIK\s*{lvl}\s*급", ctx, re.IGNORECASE):
                        new_apply, new_active = apply_id, active_id
                        break

        if new_apply and (new_apply != orig_apply or new_active != orig_active):
            new_url = f"{BASE_URL}/usr/classroom/main.do?currentMenuId=&courseApplySeq={new_apply}&courseActiveSeq={new_active}"
            resolved.append(new_url)
            updated_count += 1
        else:
            resolved.append(url)

    if updated_count:
        job.log(f"Đã tự động nhận diện mã môn học riêng của tài khoản ({updated_count} mục TOPIK).")
    return resolved


def _safe_json(resp: httpx.Response, step_name: str, job: JobState) -> Optional[Dict[str, Any]]:
    text = (resp.text or "").strip()
    if not text:
        job.log(f"[API] {step_name} trả về rỗng (HTTP {resp.status_code}).")
        return None
    try:
        data = resp.json()
        return data if isinstance(data, dict) else None
    except Exception:
        snippet = re.sub(r"\s+", " ", text[:140])
        job.log(f"[API] {step_name} không trả về JSON (HTTP {resp.status_code}): {snippet}")
        return None


def _parse_dm_ms(val: Any) -> int:
    s = str(val or "").strip()
    if not s:
        return 0
    if re.fullmatch(r"\d+(?:\.\d+)?", s):
        return int(float(s))
    m = re.fullmatch(r"(\d+):(\d{1,2}):(\d{1,2}(?:\.\d+)?)", s)
    if m:
        h, mn, sec = int(m.group(1)), int(m.group(2)), float(m.group(3))
        return int((h * 3600 + mn * 60 + sec) * 1000)
    return 0


def study_lesson_api(
    client: httpx.Client,
    org_seq: str,
    course_apply_seq: str,
    course_active_seq: str,
    job: JobState,
    lesson_rate: int = -1,
    lesson_label: str = "",
) -> None:
    label = lesson_label or f"Bài {org_seq}"
    ajax_headers = {
        "X-Requested-With": "XMLHttpRequest",
        "Referer": f"{CLASSROOM_URL}?currentMenuId=&courseApplySeq={course_apply_seq}&courseActiveSeq={course_active_seq}",
    }
    item_res = client.post(
        ITEM_LIST_URL,
        data={
            "organizationSeq": org_seq,
            "itemSeq": "",
            "itemIdentifier": "",
            "courseId": course_active_seq,
            "applyId": course_apply_seq,
            "completionStatus": "",
            "callback": "doStudyReplace",
            "courseApplySeq": course_apply_seq,
            "courseActiveSeq": course_active_seq,
            "currentMenuId": "",
        },
        headers=ajax_headers,
        timeout=20,
    )
    item_data = _safe_json(item_res, "item/list/json.do", job)
    if not item_data:
        return
    if item_data.get("studyUse") and item_data.get("studyUse") != "Y":
        job.log(f"Bài {org_seq} không thể học: {item_data.get('message') or item_data.get('studyUse')}")
        return
    items = item_data.get("itemList") or []
    if not items:
        job.log(f"Không tìm thấy itemSeq cho bài {org_seq}.")
        return

    item = items[0].get("item", {})
    item_seq = str(item.get("itemSeq", ""))
    item_identifier = str(item.get("identifier", ""))
    if not item_seq:
        job.log(f"Thiếu itemSeq trong bài {org_seq}.")
        return

    # Mở popup.do trước giống trình duyệt để HIVE khởi tạo phiên học & lấy tham số thật
    popup_html = ""
    try:
        popup_res = client.post(
            f"{BASE_URL}/learning/simple/popup.do",
            data={
                "organizationSeq": org_seq,
                "itemSeq": item_seq,
                "itemIdentifier": item_identifier,
                "courseId": course_active_seq,
                "applyId": course_apply_seq,
                "completionStatus": "",
                "callback": "doStudyReplace",
                "courseApplySeq": course_apply_seq,
                "courseActiveSeq": course_active_seq,
            },
            headers={"Referer": ajax_headers["Referer"]},
            follow_redirects=True,
            timeout=20,
        )
        popup_html = popup_res.text or ""
        # Nếu popup.do chứa iframe/frame view.do thì tải luôn để lấy đầy đủ biến JS
        m_frame = re.search(r'<i?frame[^>]+src=["\']([^"\']*(?:view\.do|learning)[^"\']*)["\']', popup_html, re.IGNORECASE)
        if m_frame:
            frame_url = m_frame.group(1)
            if frame_url.startswith("/"):
                frame_url = BASE_URL + frame_url
            frame_res = client.get(frame_url, headers={"Referer": str(popup_res.url)}, follow_redirects=True, timeout=20)
            popup_html += "\n" + (frame_res.text or "")
    except Exception as exc:
        job.log(f"[API] Cảnh báo khi mở popup.do: {exc}")

    def _pick_param(name: str, default: str = "") -> str:
        m = re.search(
            rf"""(?:name=["']{re.escape(name)}["'][^>]*value=["']([^"']*)["']|['"]?{re.escape(name)}['"]?\s*[:=]\s*['"]([^'"]*)['"])""",
            popup_html,
        )
        if m:
            val = m.group(1) if m.group(1) is not None else m.group(2)
            if val:
                return val
        return default

    start_ms = int(time.time() * 1000)
    course_id_val = _pick_param("courseId", course_active_seq)
    apply_id_val = _pick_param("applyId", course_apply_seq)
    content_type_val = _pick_param("contentTypeCd", "CONTENTS_TYPE::OER")
    completion_type_val = _pick_param("completionType", "COMPLETION_TYPE::PROGRESS")
    popup_headers = {
        "X-Requested-With": "XMLHttpRequest",
        "Referer": f"{BASE_URL}/learning/simple/popup.do",
    }
    init_res = client.post(
        INIT_URL,
        data={
            "organizationSeq": org_seq,
            "itemSeq": item_seq,
            "courseId": course_id_val,
            "applyId": apply_id_val,
            "startTime": _pick_param("startTime", str(start_ms)),
            "contentTypeCd": content_type_val,
            "accessToken": _pick_param("accessToken", ""),
            "courseIdResume": _pick_param("courseIdResume", ""),
            "completionType": completion_type_val,
        },
        headers=popup_headers,
        timeout=20,
    )
    init_json = _safe_json(init_res, "initialize.do", job)
    if not init_json:
        return
    vo = init_json.get("UILcmsSimpleLearningVO") or {}
    dm = init_json.get("dataModel") or {}
    access_token = vo.get("accessToken", "")
    daily_seq = str(dm.get("etc.daily_progress_seq") or "")

    if dm.get("cmi.completion_status") == "completed":
        job.log(f"Bài {org_seq} (item {item_seq}) đã hoàn thành sẵn.")
        return

    # HIVE view.do checks 25m (1500s) -> 0.5 and 50m (3000s) -> 1.0
    target_total_ms = 50 * 60 * 1000
    dm_time_ms = max(
        _parse_dm_ms(dm.get("cmi.total_time")),
        _parse_dm_ms(dm.get("cmi.study_time")),
        _parse_dm_ms(dm.get("cmi.duration_time")),
        _parse_dm_ms(dm.get("cmi.session_time")),
    )
    pm_ms = 0
    try:
        pm_val = float(dm.get("cmi.progress_measure") or 0)
        if 0 < pm_val < 1:
            pm_ms = int(pm_val * target_total_ms)
    except (TypeError, ValueError):
        pass
    rate_ms = int((lesson_rate / 100.0) * target_total_ms) if 0 < lesson_rate < DONE_RATE else 0
    prev_session_ms = min(target_total_ms, max(dm_time_ms, pm_ms, rate_ms))

    remaining_sec = max(10, int((target_total_ms - prev_session_ms) / 1000) + 5)
    target_sec = int(target_total_ms // 1000)
    init_elapsed_sec = min(target_sec, int(prev_session_ms // 1000))
    init_pct = min(100, int(round((init_elapsed_sec / target_sec) * 100))) if target_sec > 0 else 0
    job.set_progress(
        lesson_id=org_seq,
        lesson_label=label,
        lesson_pct=init_pct,
        elapsed_sec=init_elapsed_sec,
        target_sec=target_sec,
    )
    rate_note = f" (đã có {lesson_rate}%)" if lesson_rate > 0 else ""
    job.log(f"Đang học {label}{rate_note}...")

    # Lấy toàn bộ API.learningData.* từ popup_html (nếu có)
    learning_data: Dict[str, str] = {}
    for m_ld in re.finditer(r"API\.learningData\.([A-Za-z0-9_]+)\s*=\s*['\"]([^'\"]*)['\"]", popup_html):
        learning_data[m_ld.group(1)] = m_ld.group(2)

    elapsed = 0
    while elapsed < remaining_sec and not job.stop_event.is_set():
        step = min(60, remaining_sec - elapsed)
        if job.stop_event.wait(step):
            break
        elapsed += step
        cur_duration = prev_session_ms + elapsed * 1000
        progress = "1" if cur_duration >= target_total_ms else ("0.5" if cur_duration >= 25 * 60 * 1000 else "0")

        payload: Dict[str, str] = {}
        for k_dm, v_dm in dm.items():
            payload[str(k_dm)] = "" if v_dm is None else str(v_dm)
        payload.update(learning_data)
        payload.update({
            "organizationSeq": org_seq,
            "itemSeq": item_seq,
            "courseId": course_id_val,
            "applyId": apply_id_val,
            "contentTypeCd": content_type_val,
            "completionType": completion_type_val,
            "accessToken": access_token,
            "etc.daily_progress_seq": daily_seq,
            "cmi.progress_measure": progress,
            "cmi.session_time": str(elapsed * 1000),
            "cmi.duration_time": str(cur_duration),
            "cmi.study_time": str(cur_duration),
        })
        try:
            c_res = client.post(COMMIT_URL, data=payload, headers=popup_headers, timeout=15)
            if c_res.status_code >= 400:
                ld_keys = ",".join(f"{k}={v}" for k, v in list(learning_data.items())[:12])
                dm_keys = ",".join(list(dm.keys())[:15])
                m_ex = re.search(r"(?:Exception|Error|오류|실패)[^\n<]{0,120}", c_res.text or "", re.IGNORECASE)
                ex_str = m_ex.group(0).strip() if m_ex else ""
                job.log(
                    f"[API] Commit ({elapsed}/{remaining_sec}s): HTTP {c_res.status_code} | "
                    f"ld=[{ld_keys}] | dm=[{dm_keys}] | ex={ex_str}"
                )
            else:
                cur_sec = min(target_sec, int(cur_duration // 1000))
                pct = min(100, int(round((cur_sec / target_sec) * 100))) if target_sec > 0 else 0
                job.set_progress(
                    lesson_id=org_seq,
                    lesson_label=label,
                    lesson_pct=pct,
                    elapsed_sec=cur_sec,
                    target_sec=target_sec,
                )
        except Exception as exc:
            job.log(f"[API] Lỗi commit: {exc}")

    try:
        client.post(
            TERMINATE_URL,
            data={
                "organizationSeq": org_seq,
                "itemSeq": item_seq,
                "courseId": course_id_val,
                "applyId": apply_id_val,
                "accessToken": access_token,
            },
            headers=popup_headers,
            timeout=15,
        )
        if not job.stop_event.is_set():
            job.log(f"✔ Hoàn thành {label}.")
    except Exception:
        pass


def run_job_worker(job: JobState, username: str, password: str, course_url: str) -> None:
    seq = course_sequence(course_url)
    if not seq:
        job.log("Khóa học không hợp lệ.")
        job.mark_finished("error")
        return

    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        }
        with httpx.Client(
            headers=headers,
            follow_redirects=True,
            limits=httpx.Limits(max_keepalive_connections=0),
        ) as client:
            if not hive_login(client, username, password, job):
                job.mark_finished("error")
                return

            seq = _resolve_user_courses(client, seq, job)

            if APPS_SCRIPT_URL:
                try:
                    bind_res = check_or_bind_license(job.key, username, action="bind")
                except Exception as exc:
                    job.log(f"Không thể xác nhận gắn tài khoản vào Key: {exc}")
                    job.mark_finished("error")
                    return
                if not bind_res.get("ok"):
                    job.log(f"Từ chối chạy: {_license_error_message(bind_res)}")
                    job.mark_finished("error")
                    return
                job.bound = True
                job.set_license_info(bind_res)
                if bind_res.get("added"):
                    job.log(
                        f"Đã gắn tài khoản vào Key ({bind_res.get('used')}/{bind_res.get('max')} acc | HSD: {bind_res.get('expires')})."
                    )

            _save_active_job_remote(job, password, course_url)
            threading.Thread(target=heartbeat_worker, args=(job,), daemon=True).start()

            course_pos = 0
            attempts: Dict[str, int] = {}
            idle_rounds = 0

            while not job.stop_event.is_set():
                url = seq[course_pos]
                params = parse_qs(urlsplit(url).query)
                c_seq = params.get("courseApplySeq", [""])[0]
                a_seq = params.get("courseActiveSeq", [""])[0]
                course_name = _course_display_name(url, a_seq)

                try:
                    res = client.get(url, timeout=25)
                except httpx.HTTPError as exc:
                    job.log(f"Lỗi mạng khi tải {course_name} ({exc}), thử lại sau 5s...")
                    if job.stop_event.wait(5):
                        break
                    continue
                lessons = parse_lessons_from_html(res.text)
                if not lessons:
                    job.log(f"Không đọc được danh sách bài trong {course_name}, thử lại sau 5s...")
                    if job.stop_event.wait(5):
                        break
                    continue

                todo = [
                    l for l in lessons
                    if l["rate"] < DONE_RATE and attempts.get(l["id"], 0) < MAX_ATTEMPT
                ]
                done_count = sum(1 for l in lessons if l["rate"] >= DONE_RATE)
                job.set_progress(
                    course_name=course_name,
                    course_done=done_count,
                    course_total=len(lessons),
                )
                job.log(f"Tiến độ {course_name}: Tổng {len(lessons)} | Xong {done_count} | Còn {len(todo)}")

                if not todo:
                    if done_count == len(lessons):
                        job.log(f"[TOPIK] Đã hoàn thành hết bài trong {course_name}.")
                        if course_pos + 1 >= len(seq):
                            job.log("[TOPIK] Đã kiểm tra đủ 3 mục TOPIK. Kết thúc!")
                            job.mark_finished("completed")
                            break
                        course_pos += 1
                        attempts.clear()
                        idle_rounds = 0
                        next_a_seq = parse_qs(urlsplit(seq[course_pos]).query).get("courseActiveSeq", [""])[0]
                        next_name = _course_display_name(seq[course_pos], next_a_seq)
                        job.log(f"[TOPIK] Chuyển sang {next_name}.")
                        continue

                    idle_rounds += 1
                    if idle_rounds % 3 == 0:
                        attempts.clear()
                        job.log("[CHỜ] Đã reset bộ đếm lỗi; các bài lỗi sẽ được thử lại.")
                    job.log(f"[CHỜ] Không còn bài khả dụng (vòng chờ {idle_rounds}).")
                    if job.stop_event.wait(60):
                        break
                    continue

                target = todo[0]
                attempts[target["id"]] = attempts.get(target["id"], 0) + 1
                lbl = f"Bài {target.get('num', '?')}/{len(lessons)}"
                if target.get("title"):
                    lbl += f" ({target['title']})"
                study_lesson_api(
                    client,
                    target["id"],
                    c_seq,
                    a_seq,
                    job,
                    lesson_rate=target.get("rate", -1),
                    lesson_label=lbl,
                )
                if job.stop_event.wait(2):
                    break

            if job.status == "running" and job.stop_event.is_set():
                job.mark_finished("stopped")
    except Exception as exc:
        job.log(f"Lỗi hệ thống: {exc}")
        job.mark_finished("error")
    finally:
        job.stop_event.set()
        threading.Thread(target=_remove_active_job_remote, args=(job.job_id,), daemon=True).start()


def _resume_active_jobs_on_startup() -> None:
    if not APPS_SCRIPT_URL:
        return
    time.sleep(2)
    try:
        res = _call_apps_script({"action": "list_active_jobs"}, timeout=20)
    except Exception:
        return
    items = res.get("jobs") or []
    if not isinstance(items, list):
        return

    for item in items:
        if not isinstance(item, dict):
            continue
        job_id = str(item.get("job_id") or "").strip()
        key = str(item.get("key") or "").strip()
        username = str(item.get("username") or "").strip()
        payload = str(item.get("payload") or "").strip()
        course_url = str(item.get("course_url") or "").strip()
        if not (job_id and key and username and payload and course_url in COURSES.values()):
            continue

        password = _decrypt_job_password(payload)
        if not password:
            _remove_active_job_remote(job_id)
            continue

        try:
            lic = check_or_bind_license(key, username, action="check")
        except Exception:
            lic = {"ok": True}
        if not lic.get("ok"):
            _remove_active_job_remote(job_id)
            continue

        user_norm = username.upper()
        with JOBS_LOCK:
            running_jobs = [j for j in JOBS.values() if j.status == "running"]
            if len(running_jobs) >= MAX_CONCURRENT_JOBS:
                break
            if job_id in JOBS or any(j.username_norm == user_norm for j in running_jobs):
                continue
            job = JobState(
                job_id=job_id,
                key=key,
                username=username,
                license_info={
                    "used": lic.get("used", 0),
                    "max": lic.get("max", DEFAULT_MAX_ACC_PER_KEY),
                    "expires": lic.get("expires", DEFAULT_EXPIRES),
                },
            )
            job.log("🔄 Server vừa khởi động lại — tự động tiếp tục phiên học...")
            JOBS[job_id] = job

        threading.Thread(
            target=run_job_worker,
            args=(job, username, password, course_url),
            daemon=True,
        ).start()


app = FastAPI(title="CJU HIVE Auto - Termux API Server")


@app.on_event("startup")
def _on_startup() -> None:
    threading.Thread(target=_resume_active_jobs_on_startup, daemon=True).start()
BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _index_file() -> Path:
    in_static = STATIC_DIR / "index.html"
    if in_static.is_file():
        return in_static
    in_root = BASE_DIR / "index.html"
    if in_root.is_file():
        return in_root
    raise HTTPException(status_code=404, detail="Không tìm thấy file index.html")


class KeyCheckRequest(BaseModel):
    key: str


class StartJobRequest(BaseModel):
    key: str
    username: str
    password: str
    course_url: str


def _public_base_url(request: Request) -> str:
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip() or request.url.scheme
    host = (
        request.headers.get("x-forwarded-host", "").split(",")[0].strip()
        or request.headers.get("host", "").strip()
        or request.url.netloc
    )
    return f"{proto}://{host}".rstrip("/")


@app.api_route("/", methods=["GET", "HEAD"])
def index():
    return FileResponse(str(_index_file()))


@app.api_route("/health", methods=["GET", "HEAD"])
def health():
    return {"status": "ok"}


@app.get("/sitemap.xml")
def sitemap_xml(request: Request):
    base_url = _public_base_url(request)
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        "  <url>\n"
        f"    <loc>{base_url}/</loc>\n"
        "    <changefreq>weekly</changefreq>\n"
        "    <priority>1.0</priority>\n"
        "  </url>\n"
        "</urlset>\n"
    )
    return Response(content=xml, media_type="application/xml")


@app.get("/robots.txt")
def robots_txt(request: Request):
    base_url = _public_base_url(request)
    txt = f"User-agent: *\nAllow: /\nSitemap: {base_url}/sitemap.xml\n"
    return Response(content=txt, media_type="text/plain")


@app.get("/api/courses")
def get_courses():
    return [{"name": k, "url": v} for k, v in COURSES.items()]


@app.post("/api/check-key")
def api_check_key(body: KeyCheckRequest):
    try:
        res = check_or_bind_license(body.key, action="check")
        return {
            "status": res.get("status", "notfound"),
            "valid": bool(res.get("ok")),
            "used": res.get("used", 0),
            "max": res.get("max", DEFAULT_MAX_ACC_PER_KEY),
            "expires": res.get("expires", DEFAULT_EXPIRES),
            "detail": "" if res.get("ok") else _license_error_message(res),
        }
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Lỗi kiểm tra Key: {exc}")


@app.post("/api/jobs/start")
def api_start_job(body: StartJobRequest):
    username_clean = body.username.strip()
    if not username_clean or not body.password:
        raise HTTPException(status_code=400, detail="Vui lòng nhập tài khoản và mật khẩu HIVE")
    if body.course_url not in COURSES.values():
        raise HTTPException(status_code=400, detail="Khóa học không hợp lệ")

    try:
        res = check_or_bind_license(body.key, username_clean, action="check")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Lỗi kiểm tra Key: {exc}")

    if not res.get("ok"):
        raise HTTPException(status_code=403, detail=_license_error_message(res))

    key_norm = body.key.strip().upper()
    user_norm = username_clean.upper()
    max_acc = int(res.get("max") or DEFAULT_MAX_ACC_PER_KEY)

    with JOBS_LOCK:
        _cleanup_old_jobs_locked()
        running_jobs = [j for j in JOBS.values() if j.status == "running"]
        if len(running_jobs) >= MAX_CONCURRENT_JOBS:
            raise HTTPException(status_code=429, detail="Server đang quá tải, thử lại sau.")
        if any(j.username_norm == user_norm for j in running_jobs):
            raise HTTPException(status_code=409, detail="Tài khoản HIVE này đang chạy ở một phiên khác.")
        key_running = sum(1 for j in running_jobs if j.key_norm == key_norm)
        if key_running >= max_acc:
            raise HTTPException(status_code=429, detail=f"Key này đang chạy tối đa {max_acc} tài khoản cùng lúc.")
        job_id = str(uuid.uuid4())[:8]
        job = JobState(
            job_id=job_id,
            key=body.key,
            username=username_clean,
            license_info={
                "used": res.get("used", 0),
                "max": max_acc,
                "expires": res.get("expires", DEFAULT_EXPIRES),
            },
        )
        JOBS[job_id] = job

    threading.Thread(
        target=run_job_worker,
        args=(job, username_clean, body.password, body.course_url),
        daemon=True,
    ).start()
    return {"job_id": job_id, "status": job.status}


@app.get("/api/jobs/active")
def api_active_job(username: str = "", x_license_key: str = Header(default="")):
    key_norm = x_license_key.strip().upper()
    if not key_norm:
        raise HTTPException(status_code=403, detail="Thiếu Key")
    user_norm = username.strip().upper()
    with JOBS_LOCK:
        matches = [
            j for j in JOBS.values()
            if j.status == "running" and hmac.compare_digest(j.key_norm, key_norm)
        ]
    if user_norm:
        exact = next((j for j in matches if j.username_norm == user_norm), None)
        if exact:
            return {"active": True, "job_id": exact.job_id, "username": exact.username}
    if matches:
        j = matches[0]
        return {"active": True, "job_id": j.job_id, "username": j.username}
    return {"active": False, "job_id": "", "username": ""}


@app.get("/api/jobs/{job_id}")
def api_job_status(job_id: str, x_license_key: str = Header(default="")):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Không tìm thấy phiên chạy")
    _authorize_job(job, x_license_key)
    with job._lock:
        logs = list(job.logs)
        license_info = dict(job.license_info)
        progress = dict(job.progress)
    return {"job_id": job.job_id, "status": job.status, "logs": logs, "license": license_info, "progress": progress}


@app.post("/api/jobs/{job_id}/stop")
def api_stop_job(job_id: str, x_license_key: str = Header(default="")):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Không tìm thấy phiên chạy")
    _authorize_job(job, x_license_key)
    job.stop_event.set()
    job.mark_finished("stopped")
    job.log("Đã dừng bởi người dùng.")
    threading.Thread(target=_remove_active_job_remote, args=(job.job_id,), daemon=True).start()
    return {"job_id": job.job_id, "status": job.status}
