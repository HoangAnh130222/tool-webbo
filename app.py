import csv
import os
import re
import threading
import time
import urllib.request
import uuid
from io import StringIO
from pathlib import Path
from typing import Dict, List
from urllib.parse import parse_qs, urlsplit

import httpx
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

LICENSE_CSV_URL = os.environ.get(
    "LICENSE_CSV_URL",
    "https://docs.google.com/spreadsheets/d/1lXdXGCs6ldQnYRrfGuWVyVDu236hes9bVMiZICcV8a4/export?format=csv&gid=0",
)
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
    "[300시간] TOPIK 1급 (11779329)": f"{BASE_URL}/usr/classroom/main.do?currentMenuId=&courseApplySeq=11779329&courseActiveSeq=141449",
    "[300시간] TOPIK 2급 (11780241)": f"{BASE_URL}/usr/classroom/main.do?currentMenuId=&courseApplySeq=11780241&courseActiveSeq=141451",
    "[300시간] TOPIK 3급 (11781153)": f"{BASE_URL}/usr/classroom/main.do?currentMenuId=&courseApplySeq=11781153&courseActiveSeq=141453",
}


def fetch_license_status(key: str) -> str:
    req = urllib.request.Request(LICENSE_CSV_URL, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=12) as resp:
        raw = resp.read().decode("utf-8", "ignore")
    rows = list(csv.reader(StringIO(raw)))
    target = key.strip().upper()
    for row in rows:
        if not row:
            continue
        if (row[0] or "").strip().upper() == target:
            st = (row[1] if len(row) > 1 else "").strip().lower()
            return "active" if st in ("active", "ok", "1", "duoc") else "blocked"
    return "notfound"


def course_sequence(start_course_url: str) -> List[str]:
    urls = list(COURSES.values())
    if start_course_url not in urls:
        return []
    idx = urls.index(start_course_url)
    return urls[idx:] + urls[:idx]


class JobState:
    def __init__(self, job_id: str, key: str):
        self.job_id = job_id
        self.key = key
        self.status = "running"
        self.stop_event = threading.Event()
        self.logs: List[str] = []
        self._lock = threading.Lock()

    def log(self, message: str) -> None:
        line = time.strftime("[%H:%M:%S] ") + str(message)
        with self._lock:
            self.logs.append(line)
            if len(self.logs) > 200:
                self.logs = self.logs[-200:]


JOBS: Dict[str, JobState] = {}
JOBS_LOCK = threading.Lock()


def heartbeat_worker(job: JobState) -> None:
    net_fail = 0
    while not job.stop_event.is_set():
        if job.stop_event.wait(HEARTBEAT_SEC):
            break
        try:
            st = fetch_license_status(job.key)
            net_fail = 0
        except Exception:
            net_fail += 1
            job.log(f"[TIM] Lỗi mạng kiểm tra Key ({net_fail}/{NETWORK_GRACE}).")
            if net_fail >= NETWORK_GRACE:
                job.log("[TIM] Mất kết nối server kiểm tra Key -> dừng tool.")
                job.stop_event.set()
            continue
        if st != "active":
            job.log(f"[TIM] Key không còn hiệu lực ({st}) -> dừng tool.")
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
        if parent:
            mm = re.search(r"(\d{1,3})\s*%", parent.get_text(" ", strip=True))
            if mm:
                rate = int(mm.group(1))
        out.append({"id": m.group(1), "rate": rate})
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
    if "param=failure" in str(resp.url) or "/common/login/loginpage.do" in str(resp.url):
        job.log("Đăng nhập thất bại: Sai tài khoản hoặc mật khẩu HIVE.")
        return False
    job.log("Đăng nhập thành công!")
    return True


def study_lesson_api(
    client: httpx.Client,
    org_seq: str,
    course_apply_seq: str,
    course_active_seq: str,
    job: JobState,
) -> None:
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
        timeout=20,
    )
    item_data = item_res.json()
    items = item_data.get("itemList") or []
    if not items:
        job.log(f"Không tìm thấy itemSeq cho bài {org_seq}.")
        return

    item = items[0].get("item", {})
    item_seq = str(item.get("itemSeq", ""))
    if not item_seq:
        job.log(f"Thiếu itemSeq trong bài {org_seq}.")
        return

    start_ms = int(time.time() * 1000)
    init_res = client.post(
        INIT_URL,
        data={
            "organizationSeq": org_seq,
            "itemSeq": item_seq,
            "courseId": course_active_seq,
            "applyId": course_apply_seq,
            "startTime": str(start_ms),
            "contentTypeCd": "CONTENTS_TYPE::OER",
            "accessToken": "",
            "courseIdResume": "",
            "completionType": "COMPLETION_TYPE::PROGRESS",
        },
        timeout=20,
    )
    init_json = init_res.json()
    vo = init_json.get("UILcmsSimpleLearningVO") or {}
    dm = init_json.get("dataModel") or {}
    access_token = vo.get("accessToken", "")
    prev_session_ms = int(dm.get("cmi.session_time") or 0)
    daily_seq = str(dm.get("etc.daily_progress_seq") or "")

    if dm.get("cmi.completion_status") == "completed":
        job.log(f"Bài {org_seq} (item {item_seq}) đã hoàn thành sẵn.")
        return

    # HIVE view.do checks 25m (1500s) -> 0.5 and 50m (3000s) -> 1.0
    target_total_ms = 50 * 60 * 1000
    remaining_sec = max(10, int((target_total_ms - prev_session_ms) / 1000) + 5)
    job.log(f"Đang học bài {org_seq} (item {item_seq}), cần thêm ~{remaining_sec // 60} phút...")

    elapsed = 0
    while elapsed < remaining_sec and not job.stop_event.is_set():
        step = min(60, remaining_sec - elapsed)
        if job.stop_event.wait(step):
            break
        elapsed += step
        cur_duration = prev_session_ms + elapsed * 1000
        progress = "1" if cur_duration >= target_total_ms else ("0.5" if cur_duration >= 25 * 60 * 1000 else "0")

        payload = {
            "organizationSeq": org_seq,
            "itemSeq": item_seq,
            "courseId": course_active_seq,
            "applyId": course_apply_seq,
            "accessToken": access_token,
            "etc.daily_progress_seq": daily_seq,
            "cmi.progress_measure": progress,
            "cmi.duration_time": str(cur_duration),
            "cmi.study_time": str(cur_duration),
        }
        try:
            c_res = client.post(COMMIT_URL, data=payload, timeout=15)
            job.log(f"[API] Commit ({elapsed}/{remaining_sec}s): HTTP {c_res.status_code}")
        except Exception as exc:
            job.log(f"[API] Lỗi commit: {exc}")

    try:
        client.post(
            TERMINATE_URL,
            data={
                "organizationSeq": org_seq,
                "itemSeq": item_seq,
                "courseId": course_active_seq,
                "applyId": course_apply_seq,
                "accessToken": access_token,
            },
            timeout=15,
        )
    except Exception:
        pass


def run_job_worker(job: JobState, username: str, password: str, course_url: str) -> None:
    threading.Thread(target=heartbeat_worker, args=(job,), daemon=True).start()
    seq = course_sequence(course_url)
    if not seq:
        job.log("Khóa học không hợp lệ.")
        job.status = "error"
        return

    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        }
        with httpx.Client(headers=headers, follow_redirects=True) as client:
            if not hive_login(client, username, password, job):
                job.status = "error"
                return

            course_pos = 0
            attempts: Dict[str, int] = {}
            idle_rounds = 0

            while not job.stop_event.is_set():
                url = seq[course_pos]
                params = parse_qs(urlsplit(url).query)
                c_seq = params.get("courseApplySeq", [""])[0]
                a_seq = params.get("courseActiveSeq", [""])[0]
                course_name = next(n for n, u in COURSES.items() if u == url)

                res = client.get(url, timeout=25)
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
                job.log(f"Tiến độ {course_name}: Tổng {len(lessons)} | Xong {done_count} | Còn {len(todo)}")

                if not todo:
                    if done_count == len(lessons):
                        job.log(f"[TOPIK] Đã hoàn thành hết bài trong {course_name}.")
                        if course_pos + 1 >= len(seq):
                            job.log("[TOPIK] Đã kiểm tra đủ 3 mục TOPIK. Kết thúc!")
                            job.status = "completed"
                            break
                        course_pos += 1
                        attempts.clear()
                        idle_rounds = 0
                        next_name = next(n for n, u in COURSES.items() if u == seq[course_pos])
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
                job.log(f"Đang học bài ID: {target['id']} (Thử {attempts[target['id']]}/{MAX_ATTEMPT})")
                study_lesson_api(client, target["id"], c_seq, a_seq, job)
                if job.stop_event.wait(2):
                    break

            if job.status == "running" and job.stop_event.is_set():
                job.status = "stopped"
    except Exception as exc:
        job.log(f"Lỗi hệ thống: {exc}")
        job.status = "error"
    finally:
        job.stop_event.set()


app = FastAPI(title="CJU HIVE Auto - Termux API Server")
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


@app.get("/")
def index():
    return FileResponse(str(_index_file()))


@app.get("/api/courses")
def get_courses():
    return [{"name": k, "url": v} for k, v in COURSES.items()]


@app.post("/api/check-key")
def api_check_key(body: KeyCheckRequest):
    try:
        st = fetch_license_status(body.key)
        return {"status": st, "valid": st == "active"}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Lỗi kiểm tra Key: {exc}")


@app.post("/api/jobs/start")
def api_start_job(body: StartJobRequest):
    st = fetch_license_status(body.key)
    if st != "active":
        raise HTTPException(status_code=403, detail=f"Key không hợp lệ ({st})")
    if body.course_url not in COURSES.values():
        raise HTTPException(status_code=400, detail="Khóa học không hợp lệ")

    with JOBS_LOCK:
        active_count = sum(1 for j in JOBS.values() if j.status == "running")
        if active_count >= MAX_CONCURRENT_JOBS:
            raise HTTPException(status_code=429, detail="Server đang quá tải, thử lại sau.")
        job_id = str(uuid.uuid4())[:8]
        job = JobState(job_id=job_id, key=body.key)
        JOBS[job_id] = job

    threading.Thread(
        target=run_job_worker,
        args=(job, body.username.strip(), body.password, body.course_url),
        daemon=True,
    ).start()
    return {"job_id": job_id, "status": job.status}


@app.get("/api/jobs/{job_id}")
def api_job_status(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Không tìm thấy phiên chạy")
    with job._lock:
        logs = list(job.logs)
    return {"job_id": job.job_id, "status": job.status, "logs": logs}


@app.post("/api/jobs/{job_id}/stop")
def api_stop_job(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Không tìm thấy phiên chạy")
    job.stop_event.set()
    job.status = "stopped"
    job.log("Đã dừng bởi người dùng.")
    return {"job_id": job.job_id, "status": job.status}
