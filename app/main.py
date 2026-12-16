import csv
import io
import json
import tempfile
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

from . import fingerprint as fp
from . import ingest, learn, store, traffic
from .jobs import repository as jobs
from .net.proxy_pool import parse_proxy_list
from .read_models import exposure_results as exposure_views
from .read_models import exposure_runs as exposure_run_views
from .read_models import projects as project_views
from .read_models import scan_results
from .security.policy import SAFE_METHODS, cookie_secure, same_origin, session_ttl
from .security.secrets import SecretCannotDecrypt, SecretNotConfigured
from .security.sessions import SESSION_COOKIE, new_token

BASE = Path(__file__).resolve().parent.parent
DIST = BASE / "web" / "out"
if not DIST.is_dir():
    DIST = BASE / "frontend" / "dist"  # legacy Vue build (rollback path)

@asynccontextmanager
async def _lifespan(_app):
    _startup()
    try:
        yield
    finally:
        store.close_pool()


app = FastAPI(title="scan", lifespan=_lifespan)


# ---------------- auth ----------------


@app.middleware("http")
async def auth_gate(request: Request, call_next):
    p = request.url.path
    protected = (p.startswith("/api/") and p != "/api/login") or p.startswith(
        "/screenshots/"
    )
    if protected:
        authorization = request.headers.get("authorization", "")
        bearer = (
            authorization[7:].strip()
            if authorization.lower().startswith("bearer ")
            else ""
        )
        cookie = request.cookies.get(SESSION_COOKIE, "")
        token = bearer or cookie
        digest = store.validate_session(token)
        if digest is None:
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
        if (
            not bearer
            and request.method.upper() not in SAFE_METHODS
            and not same_origin(request)
        ):
            return JSONResponse({"detail": "cross-site request rejected"}, status_code=403)
        request.state.session_token = token
        request.state.session_hash = digest
    response = await call_next(request)
    if p.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
    return response


class LoginIn(BaseModel):
    password: str


@app.post("/api/login")
def login(body: LoginIn, request: Request):
    retry_after = store.login_retry_after()
    if retry_after:
        raise HTTPException(
            429,
            "too many login attempts",
            headers={"Retry-After": str(retry_after)},
        )
    if not store.verify_password(body.password):
        retry_after = store.record_login_failure()
        if retry_after:
            raise HTTPException(
                429,
                "too many login attempts",
                headers={"Retry-After": str(retry_after)},
            )
        raise HTTPException(401, "密码错误")
    store.clear_login_failures()
    token = new_token()
    ttl = session_ttl()
    store.create_session(ttl, token)
    response = JSONResponse({"ok": True})
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=ttl,
        httponly=True,
        secure=cookie_secure(request),
        samesite="lax",
        path="/",
    )
    return response


@app.get("/api/session")
def session_info():
    return {"authenticated": True}


@app.post("/api/logout")
def logout(request: Request):
    token = getattr(request.state, "session_token", "")
    store.revoke_session(token)
    response = JSONResponse({"ok": True})
    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
        secure=cookie_secure(request),
        httponly=True,
        samesite="lax",
    )
    return response


def _startup():
    store.init()
    store.password_hash()
    traffic.SHOT_DIR.mkdir(exist_ok=True)


# ---------------- projects ----------------

class ProjectIn(BaseModel):
    name: str
    description: str = ""


@app.post("/api/projects")
def create_project(body: ProjectIn):
    if not body.name.strip():
        raise HTTPException(400, "name required")
    pid = store.create_project(body.name.strip(), body.description)
    return {"id": pid}


@app.get("/api/projects")
def list_projects():
    return store.list_projects()


@app.get("/api/projects/{pid}")
def get_project(pid: int):
    p = store.get_project(pid)
    if not p:
        raise HTTPException(404)
    p["targets"] = store.list_targets(pid)
    p["latest"] = {str(k): v for k, v in store.latest_results_by_target(pid).items()}
    p["scans"] = store.list_scans(pid)
    p["running"] = store.running_scan(pid)
    return p


@app.get("/api/projects/{pid}/summary")
def get_project_summary(pid: int):
    project = project_views.summary(pid)
    if not project:
        raise HTTPException(404)
    return project


@app.get("/api/projects/{pid}/targets")
def get_project_targets_page(
    pid: int,
    cursor: str | None = None,
    limit: int = 20,
    state: str = "all",
    q: str = "",
    code: str = "",
):
    if state not in {"all", "alive", "dead", "unscanned"}:
        raise HTTPException(400, "invalid target state")
    lo, hi = _code_range(code)
    try:
        result = project_views.targets_page(
            pid,
            cursor=cursor,
            limit=limit,
            state=state,
            query=q,
            code_lo=lo,
            code_hi=hi,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not result:
        raise HTTPException(404)
    return result


class ProjectUpdate(BaseModel):
    name: str
    description: str = ""


@app.put("/api/projects/{pid}")
def update_project(pid: int, body: ProjectUpdate):
    if not store.get_project(pid):
        raise HTTPException(404)
    if not body.name.strip():
        raise HTTPException(400, "name required")
    store.update_project(pid, body.name.strip(), body.description)
    return {"ok": True}


@app.delete("/api/projects/{pid}")
def delete_project(pid: int):
    if not store.get_project(pid):
        raise HTTPException(404)
    store.delete_project(pid)
    return {"ok": True}


# ---------------- targets ----------------

class TargetsIn(BaseModel):
    urls: str


@app.post("/api/projects/{pid}/targets")
def add_targets_text(pid: int, body: TargetsIn):
    if not store.get_project(pid):
        raise HTTPException(404)
    urls = ingest.from_text(body.urls)
    res = store.add_targets(pid, urls, "text")
    res["parsed"] = len(urls)
    return res


@app.post("/api/projects/{pid}/targets/upload")
async def add_targets_file(pid: int, file: UploadFile):
    if not store.get_project(pid):
        raise HTTPException(404)
    data = await file.read()
    try:
        urls = ingest.from_file(file.filename or "", data)
    except Exception as e:
        raise HTTPException(400, f"文件解析失败：{e}")
    res = store.add_targets(pid, urls, "file", file.filename)
    res["parsed"] = len(urls)
    return res


@app.get("/api/projects/{pid}/imports")
def list_imports(pid: int):
    if not store.get_project(pid):
        raise HTTPException(404)
    return {"imports": store.list_imports(pid)}


class TargetUpdate(BaseModel):
    url: str


@app.put("/api/targets/{tid}")
def update_target(tid: int, body: TargetUpdate):
    url = ingest.normalize(body.url)
    if not url:
        raise HTTPException(400, "invalid url")
    res = store.update_target(tid, url)
    if not res["ok"]:
        raise HTTPException(409 if res["error"] == "duplicate" else 404,
                            "URL 已存在于该项目" if res["error"] == "duplicate" else "not found")
    return {"ok": True}


@app.delete("/api/targets/{tid}")
def delete_target(tid: int):
    store.delete_target(tid)
    return {"ok": True}


class IdsIn(BaseModel):
    ids: list[int]


@app.post("/api/targets/batch-delete")
def batch_delete_targets(body: IdsIn):
    return {"deleted": store.delete_targets(body.ids[:2000])}


# ---------------- scans ----------------

class ScanIn(BaseModel):
    scope: str = "all"            # all | alive (二次扫描: 仅对存活目标重扫)
    active_probe: bool = True     # 主动探测开关
    screenshot: bool = True
    fingerprint: bool = True      # 指纹识别开关
    concurrency: int = 50


@app.post("/api/projects/{pid}/scans")
async def create_scan(pid: int, body: ScanIn):
    if not store.get_project(pid):
        raise HTTPException(404)
    if store.running_scan(pid):
        raise HTTPException(409, "a scan is already running for this project")
    if body.scope not in {"all", "alive"}:
        raise HTTPException(400, "invalid scan scope")
    total = store.count_targets(pid, alive_only=body.scope == "alive")
    if total == 0:
        raise HTTPException(400, "no targets to scan")
    sid = store.create_scan(
        pid,
        kind="rescan" if body.scope == "alive" else "full",
        options=body.model_dump(),
        total=total,
    )
    if sid is None:
        raise HTTPException(409, "a scan is already running for this project")
    return {"id": sid, "total": store.get_scan(sid)["total"]}


@app.get("/api/scans/{sid}")
def get_scan(sid: int):
    s = store.get_scan(sid)
    if not s:
        raise HTTPException(404)
    s["options"] = json.loads(s["options"] or "{}")
    s["results"] = store.list_results(sid)
    return s


@app.get("/api/scans/{sid}/summary")
def get_scan_summary(sid: int):
    result = scan_results.summary(sid)
    if not result:
        raise HTTPException(404)
    return result


@app.get("/api/projects/{pid}/scans")
def get_project_scans_page(
    pid: int,
    cursor: str | None = None,
    limit: int = 20,
):
    try:
        result = project_views.scans_page(pid, cursor=cursor, limit=limit)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not result:
        raise HTTPException(404)
    return result


def _code_range(value: str) -> tuple[int | None, int | None]:
    value = value.strip()
    if not value:
        return None, None
    if len(value) == 3 and value.isdigit():
        code = int(value)
        return code, code
    if value.lower() in {"1xx", "2xx", "3xx", "4xx", "5xx"}:
        start = int(value[0]) * 100
        return start, start + 99
    parts = value.split("-", 1)
    if len(parts) == 2 and all(part.strip().isdigit() for part in parts):
        lo, hi = int(parts[0]), int(parts[1])
        if 100 <= lo <= hi <= 599:
            return lo, hi
    raise HTTPException(400, "invalid status code filter")


@app.get("/api/scans/{sid}/results")
def get_scan_results_page(
    sid: int,
    cursor: str | None = None,
    limit: int = 20,
    state: str = "all",
    q: str = "",
    code: str = "",
):
    if state not in {"all", "alive", "dead"}:
        raise HTTPException(400, "invalid result state")
    lo, hi = _code_range(code)
    try:
        result = scan_results.page(
            sid,
            cursor=cursor,
            limit=limit,
            state=state,
            query=q,
            code_lo=lo,
            code_hi=hi,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not result:
        raise HTTPException(404)
    return result


@app.post("/api/scans/{sid}/reverify")
async def reverify_scan(sid: int):
    """Re-probe every dead result once — recovery for scans whose
    confirmation pass was killed mid-flight or ran during an uplink
    outage. Revived rows are updated in place and the scan's alive
    count is recomputed."""
    scan = store.get_scan(sid)
    if not scan:
        raise HTTPException(404)
    if scan["status"] in {"queued", "running"}:
        raise HTTPException(409, "scan already running")
    dead = len(store.dead_results(sid))
    if not dead:
        return {"ok": True, "dead": 0}
    job_id = store.queue_reverify_scan(sid, f"reverify:{sid}:{uuid.uuid4().hex}")
    if job_id is None:
        raise HTTPException(409, "scan already running")
    return {"ok": True, "dead": dead}


@app.post("/api/scans/{sid}/cancel")
def cancel_scan(sid: int):
    if not store.get_scan(sid):
        raise HTTPException(404)
    job = jobs.active_for("reverify", sid) or jobs.active_for("scan", sid)
    if not job:
        raise HTTPException(409, "scan is not queued or running")
    status = jobs.request_cancel(job["id"])
    if status == jobs.CANCELLED:
        store.set_scan_status(sid, "cancelled")
    return {"ok": True, "status": status}


@app.get("/api/scans/{sid}/stats")
def scan_stats(sid: int):
    result = scan_results.stats(sid)
    if not result:
        raise HTTPException(404)
    return result


# ---------------- results ----------------

@app.get("/api/results/{rid}")
def get_result(rid: int):
    r = scan_results.result_detail(rid)
    if not r:
        raise HTTPException(404)
    r["fingerprints"] = json.loads(r["fingerprints"] or "[]")
    return r


@app.get("/api/rules")
def rules_summary():
    rules = fp.load_rules()
    return {"count": len(rules), "names": sorted({r["name"] for r in rules})}


# ---------------- overview / dashboard ----------------

@app.get("/api/overview")
def overview():
    d = store.overview()
    fp_names, fp_cats = {}, {}
    for row in d.pop("fp_rows"):
        try:
            for f in json.loads(row):
                fp_names[f["name"]] = fp_names.get(f["name"], 0) + 1
                fp_cats[f["name"]] = f["category"]
        except Exception:
            pass
    top = sorted(fp_names.items(), key=lambda x: -x[1])[:15]
    d["top_fingerprints"] = [
        {"name": n, "count": c, "category": fp_cats.get(n, "")} for n, c in top
    ]
    d["rules_count"] = len(fp.load_rules())
    return d


# ---------------- exposure (暴露面测绘) ----------------

class ExposureIn(BaseModel):
    scope: str = "alive"                 # alive | all
    kinds: list = ["js", "dir"]          # js: JS接口提取  dir: 目录爆破
    auto_deep: bool = True               # 完成后自动深扫(截图+指纹)
    deep_limit: int = 200                # 自动深扫的URL上限
    fingerprint: bool = True             # 深扫指纹识别开关
    target_ids: list[int] = []           # 非空时仅测绘所选目标


@app.post("/api/projects/{pid}/exposure")
async def create_exposure(pid: int, body: ExposureIn):
    if not store.get_project(pid):
        raise HTTPException(404)
    if body.target_ids:
        total = store.count_targets_by_ids(pid, body.target_ids)
    else:
        total = store.count_targets(pid, alive_only=body.scope == "alive")
    if total == 0:
        raise HTTPException(400, "no targets to scan")
    if store.running_exposure(pid):
        raise HTTPException(409, "an exposure scan is already running")
    rid = store.create_exposure_run(pid, body.model_dump())
    if rid is None:
        if store.running_exposure(pid):
            raise HTTPException(409, "an exposure scan is already running")
        raise HTTPException(400, "no targets to scan")
    run = store.get_exposure_run(rid)
    return {"id": rid, "total": run["total"]}


@app.get("/api/exposure")
def list_exposure_all():
    return store.list_exposure_runs()


# NOTE: must precede /api/exposure/{rid} or "stats" is parsed as an int rid
@app.get("/api/exposure/stats")
def exposure_stats():
    return store.exposure_stats()


@app.get("/api/exposure/page")
def exposure_runs_page(
    project_id: int | None = None,
    cursor: str | None = None,
    limit: int = 20,
):
    try:
        result = exposure_run_views.runs_page(
            project_id=project_id, cursor=cursor, limit=limit
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if result is None:
        raise HTTPException(404)
    return result


@app.get("/api/projects/{pid}/exposure")
def list_exposure(pid: int):
    return store.list_exposure_runs(pid)


@app.get("/api/targets/{tid}/exposure")
def target_exposure(tid: int):
    return store.list_target_exposure(tid)


@app.get("/api/targets/{tid}/exposure/summary")
def target_exposure_summary(tid: int):
    result = exposure_views.target_summary(tid)
    if not result:
        raise HTTPException(404)
    return result


@app.get("/api/targets/{tid}/exposure/results")
def target_exposure_results(
    tid: int,
    cursor: str | None = None,
    limit: int = 10,
    q: str = "",
    code: str = "",
    surface: bool = False,
    severity: list[int] = Query(default=[]),
    tag: list[str] = Query(default=[]),
):
    lo, hi = _code_range(code)
    try:
        result = exposure_views.target_page(
            tid,
            cursor=cursor,
            limit=limit,
            query=q,
            code_lo=lo,
            code_hi=hi,
            surface=surface,
            severities=severity,
            tags=tag,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not result:
        raise HTTPException(404)
    return result


@app.get("/api/exposure/{rid}/summary")
def exposure_summary(rid: int):
    result = exposure_views.summary(rid)
    if not result:
        raise HTTPException(404)
    return result


@app.get("/api/exposure/{rid}/results")
def exposure_results(
    rid: int,
    cursor: str | None = None,
    limit: int = 20,
    q: str = "",
    code: str = "",
    surface: bool = False,
    severity: list[int] = Query(default=[]),
    tag: list[str] = Query(default=[]),
):
    lo, hi = _code_range(code)
    try:
        result = exposure_views.page(
            rid,
            cursor=cursor,
            limit=limit,
            query=q,
            code_lo=lo,
            code_hi=hi,
            surface=surface,
            severities=severity,
            tags=tag,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not result:
        raise HTTPException(404)
    return result


@app.get("/api/exposure/{rid}")
def get_exposure(rid: int):
    run = store.get_exposure_run(rid)
    if not run:
        raise HTTPException(404)
    run["options"] = json.loads(run["options"] or "{}")
    run["results"] = store.list_exposure_results(rid)
    return run


class DeepScanIn(BaseModel):
    limit: int = 120                    # max discovered urls to deep-scan
    fingerprint: bool | None = None     # None -> 沿用测绘轮次保存的选项


@app.post("/api/exposure/{rid}/deepscan")
async def deep_scan_exposure(rid: int, body: DeepScanIn = None):
    run = store.get_exposure_run(rid)
    if not run:
        raise HTTPException(404)
    if run["status"] != "done":
        raise HTTPException(409, "exposure scan is still running")
    if run.get("deep_status") in {"queued", "running"}:
        raise HTTPException(409, "deep scan is already running")
    limit = min(max(1, (body.limit if body else 120)), 1000)
    job_id = store.queue_exposure_deep(
        rid,
        {"limit": limit, "fingerprint": body.fingerprint if body else None},
        f"deep:{rid}:{uuid.uuid4().hex}",
    )
    if job_id is None:
        raise HTTPException(409, "deep scan is already running")
    return {"ok": True, "job": job_id}


@app.post("/api/exposure/{rid}/cancel")
def cancel_exposure(rid: int):
    if not store.get_exposure_run(rid):
        raise HTTPException(404)
    job = jobs.active_for("deep_scan", rid) or jobs.active_for("exposure", rid)
    if not job:
        raise HTTPException(409, "exposure scan is not queued or running")
    status = jobs.request_cancel(job["id"])
    if status == jobs.CANCELLED:
        if job["kind"] == "deep_scan":
            store.set_exposure_deep_status(rid, "cancelled")
        else:
            store.set_exposure_status(rid, "cancelled")
    return {"ok": True, "status": status}


@app.get("/api/exposure/result/{row_id}/response")
def exposure_row_response(row_id: int):
    row = store.exposure_row_response(row_id)
    if not row:
        raise HTTPException(404)
    return row


@app.delete("/api/exposure/{rid}")
def delete_exposure(rid: int):
    if not store.get_exposure_run(rid):
        raise HTTPException(404)
    store.delete_exposure_run(rid)
    return {"ok": True}


def _export_row(r: dict) -> list:
    try:
        fps = ";".join(
            f"{f['name']}@{f['version']}" if f.get("version") else f["name"]
            for f in json.loads(r.get("fingerprints") or "[]"))
    except Exception:
        fps = ""
    return [r.get("url"), r.get("kind"), r.get("hint"), r.get("status_code"),
            r.get("title"), r.get("surface"), r.get("alive"),
            r.get("protection"), fps, r.get("source"), r.get("target_url"),
            r.get("final_url"), r.get("screenshot")]


_EXPORT_COLS = ["url", "kind", "hint", "status_code", "title", "surface",
                "alive", "protection", "fingerprints", "source", "target_url",
                "final_url", "screenshot"]


def _csv_export_chunks(rid: int):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(_EXPORT_COLS)

    def flush() -> bytes:
        data = buffer.getvalue().encode("utf-8")
        buffer.seek(0)
        buffer.truncate(0)
        return data

    yield b"\xef\xbb\xbf" + flush()
    for row in store.iter_exposure_results(rid):
        writer.writerow(_export_row(row))
        if buffer.tell() >= 64 * 1024:
            yield flush()
    if buffer.tell():
        yield flush()


def _xlsx_export_chunks(rid: int):
    import openpyxl

    with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b") as tmp:
        workbook = openpyxl.Workbook(write_only=True)
        sheet = workbook.create_sheet("exposure")
        sheet.append(_EXPORT_COLS)
        for row in store.iter_exposure_results(rid):
            sheet.append(_export_row(row))
        workbook.save(tmp)
        tmp.seek(0)
        while True:
            chunk = tmp.read(64 * 1024)
            if not chunk:
                break
            yield chunk


@app.get("/api/exposure/{rid}/export")
def export_exposure(rid: int, fmt: str = "csv"):
    if not store.get_exposure_run(rid):
        raise HTTPException(404)
    if fmt not in {"csv", "xlsx"}:
        raise HTTPException(400, "unsupported export format")
    fname = f"exposure_{rid}.{fmt}"
    if fmt == "xlsx":
        return StreamingResponse(
            _xlsx_export_chunks(rid),
            media_type="application/vnd.openxmlformats-officedocument."
                       "spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'})
    return StreamingResponse(
        _csv_export_chunks(rid),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.get("/api/exposure/{rid}/diff")
def exposure_diff(rid: int):
    """New / gone / changed results vs the previous completed run of the
    same project — asset-change monitoring."""
    result = exposure_views.diff(rid)
    if not result:
        raise HTTPException(404)
    return result


# ---------------- settings / system ----------------

def _mask_keys(cfg: dict) -> dict:
    """Mask *_key values for display — real keys never leave the server."""
    out = dict(cfg)
    for k in out:
        if k.endswith("_key") and out[k]:
            s = str(out[k])
            out[k] = "****" + s[-4:] if len(s) > 4 else "****"
    return out


@app.get("/api/settings")
def get_settings():
    return _mask_keys(store.get_settings())


@app.put("/api/settings")
def update_settings(body: dict):
    body = dict(body)
    if "proxy" in body:
        try:
            body["proxy"] = "\n".join(parse_proxy_list(body["proxy"]))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    new_pw = body.pop("new_password", None)
    if new_pw is not None:
        new_pw = str(new_pw).strip()
        if len(new_pw) < 12:
            raise HTTPException(400, "密码至少 12 位")
    # masked or blank key display values are not written back — only real
    # new keys (an empty *_key can never be a deliberate clear here)
    body = {k: v for k, v in body.items()
            if not (k.endswith("_key")
                    and ("****" in str(v) or not str(v).strip()))}
    try:
        store.set_settings(body)
    except SecretNotConfigured as exc:
        raise HTTPException(503, str(exc)) from exc
    except SecretCannotDecrypt as exc:
        raise HTTPException(503, str(exc)) from exc
    if new_pw is not None:
        store.set_password(new_pw)  # revokes every issued session
    return _mask_keys(store.get_settings())


@app.get("/api/system")
def system_info():
    import platform
    import sys

    rules = fp.load_rules()
    shots = list(traffic.SHOT_DIR.glob("*.png")) if traffic.SHOT_DIR.exists() else []
    shot_mb = sum(f.stat().st_size for f in shots) / 1048576
    if store.PG:
        cfg = store._PG_CFG
        db_label = f"postgresql://{cfg['host']}:{cfg['port']}/{cfg['dbname']}"
        db_mb = store.pg_size_mb()
    else:
        db_label = "sqlite"
        db_mb = (
            store.DB_PATH.stat().st_size / 1048576
            if store.DB_PATH.exists() else 0
        )
    browser = traffic._browser
    return {
        "version": "0.5.0",
        "python": sys.version.split()[0],
        "platform": platform.system(),
        "db_engine": db_label,
        "db_size_mb": round(db_mb, 1),
        "screenshots": len(shots),
        "screenshots_mb": round(shot_mb, 1),
        "rules_total": len(rules),
        "rules_custom": len(learn.load_custom()),
        "rules_disabled": len(learn.disabled_names()),
        "browser": "running" if browser and browser.is_connected() else "idle",
    }


# ---------------- fingerprint learning ----------------

class LearnIn(BaseModel):
    url: str


@app.post("/api/learn/preview")
async def learn_preview(body: LearnIn):
    """Fetch a site and extract candidate fingerprint features."""
    return await learn.extract(body.url.strip())


SIGNAL_FIELDS = ("headers", "cookies", "meta", "js", "html", "scriptSrc",
                 "scripts", "url", "xhr", "css", "robots", "favicon",
                 "dom", "probe")


@app.get("/api/rules/detail")
def rules_detail():
    out = []
    for r in fp.load_rules():
        signals = {f: (list(r[f].keys()) if isinstance(r[f], dict) else len(r[f]))
                   for f in SIGNAL_FIELDS if r.get(f)}
        out.append({
            "name": r["name"],
            "category": r.get("category", "other"),
            "file": r.get("_file"),
            "signals": signals,
            "implies": r.get("implies", []),
            "disabled": False,
        })
    # disabled rules don't reach the engine; list them so they can be re-enabled
    present = {r["name"] for r in out}
    for name in learn.disabled_names() - present:
        out.append({
            "name": name,
            "category": "-",
            "file": "custom.json",
            "signals": {},
            "implies": [],
            "disabled": True,
        })
    return out


class CustomRuleIn(BaseModel):
    name: str
    category: str = "自定义"
    selected: dict


@app.post("/api/rules/custom")
def save_custom_rule(body: CustomRuleIn):
    name = body.name.strip()
    if not name:
        raise HTTPException(400, "name required")
    rule = learn.build_rule(name, body.selected, body.category.strip() or "自定义")
    if not any(k in rule for k in SIGNAL_FIELDS):
        raise HTTPException(400, "select at least one signal")
    learn.save_custom(rule)
    return {"ok": True, "rule": rule}


@app.get("/api/rules/raw/{name}")
def rule_raw(name: str):
    """Raw editable JSON of a rule + where it comes from.

    Disabled rules are still returned for editing: prefer the custom.json
    entry when it carries signal fields; otherwise fall back to the built-in
    definition so its content can be edited (and re-enabled)."""
    custom = next(
        (r for r in learn.load_custom() if r.get("name") == name), None
    )
    disabled = bool(custom and custom.get("_disabled"))
    if custom and any(k in custom for k in SIGNAL_FIELDS):
        return {
            "name": name,
            "disabled": disabled,
            "file": "custom.json",
            "rule": custom,
        }
    for r in fp.load_rules():
        if r["name"] == name:
            return {
                "name": name,
                "disabled": False,
                "file": r.get("_file"),
                "rule": fp.raw_of(r),
            }
    raw, fname = learn.builtin_raw(name)
    if raw:
        raw = dict(raw)
        return {"name": name, "disabled": disabled, "file": fname, "rule": raw}
    if custom:
        return {"name": name, "disabled": disabled, "file": "custom.json", "rule": custom}
    raise HTTPException(404)


class RawRuleIn(BaseModel):
    rule: dict


@app.put("/api/rules/custom")
def update_custom_rule(body: RawRuleIn):
    """Save an edited rule into custom.json — overrides same-name built-in."""
    rule = body.rule
    name = (rule.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "rule.name required")
    if not any(k in rule for k in SIGNAL_FIELDS) and not rule.get("_disabled"):
        raise HTTPException(400, "rule must define at least one signal")
    rule.pop("_file", None)
    learn.save_custom(rule)
    return {"ok": True}


@app.post("/api/rules/{name}/disable")
def disable_rule(name: str):
    learn.set_disabled(name, True)
    return {"ok": True}


@app.post("/api/rules/{name}/enable")
def enable_rule(name: str):
    learn.set_disabled(name, False)
    return {"ok": True}


@app.delete("/api/rules/custom/{name}")
def delete_custom_rule(name: str):
    if not learn.delete_custom(name):
        raise HTTPException(404)
    return {"ok": True}


# ---------------- static ----------------

@app.get("/screenshots/{name}")
def shot(name: str):
    p = (traffic.SHOT_DIR / name).resolve()
    if p.parent != traffic.SHOT_DIR.resolve() or not p.exists():
        raise HTTPException(404)
    return FileResponse(p)


if DIST.exists():

    @app.api_route("/assets/{path:path}", methods=["GET", "HEAD"])
    def assets_cached(path: str):
        # hash-named build assets: safe to cache forever
        f = (DIST / "assets" / path).resolve()
        if not f.is_file() or (DIST / "assets").resolve() not in f.parents:
            raise HTTPException(404)
        return FileResponse(
            f,
            headers={"Cache-Control": "public, max-age=31536000, immutable"},
        )

    @app.api_route("/{path:path}", methods=["GET", "HEAD"])
    def spa(path: str):
        f = (DIST / path).resolve()
        if f != DIST.resolve() and DIST.resolve() not in f.parents:
            f = DIST  # traversal guard
        if f.is_dir():
            f = f / "index.html"  # trailing-slash export layout
        if not f.is_file():
            f = DIST / "index.html"
        # .html must never be cached — it pins the asset filenames
        headers = {"Cache-Control": "no-cache"} if f.suffix == ".html" else None
        return FileResponse(f, headers=headers)
