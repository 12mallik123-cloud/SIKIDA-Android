"""Private SIKIDA Androguard analysis API."""
from __future__ import annotations

import hmac
import logging
import multiprocessing
import os
import tempfile
import threading
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from fastapi import FastAPI, File, Header, HTTPException, Request, UploadFile
from starlette.responses import JSONResponse

from engine import ApkRejected, MAX_APK_BYTES, analyze_apk_file

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("sikida.androscan")

MAX_UPLOAD_BYTES = min(
    max(int(os.getenv("SIKIDA_MAX_UPLOAD_BYTES", str(MAX_APK_BYTES))), 1),
    MAX_APK_BYTES,
)
ANALYSIS_SLOT = threading.BoundedSemaphore(value=1)
ANALYSIS_TIMEOUT_SECONDS = min(max(int(os.getenv("SIKIDA_ANALYSIS_TIMEOUT_SECONDS", "90")), 15), 180)

app = FastAPI(
    title="SIKIDA Androguard API",
    version="0.1.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.middleware("http")
async def reject_oversized_requests(request: Request, call_next):
    """Reject oversized declared bodies before multipart parsing begins."""
    if request.url.path == "/v1/analyze/apk" and request.method == "POST":
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                declared_length = int(content_length)
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header."})
            # Allow a small multipart boundary/header allowance above the APK limit.
            if declared_length > MAX_UPLOAD_BYTES + 2 * 1024 * 1024:
                return JSONResponse(status_code=413, content={"detail": "APK exceeds the 50 MiB upload limit."})
    return await call_next(request)


class AnalysisTimedOut(TimeoutError):
    pass


def _analysis_child(apk_path: str, sender) -> None:
    """Run the untrusted-file parser outside the API process."""
    try:
        sender.send({"ok": True, "result": analyze_apk_file(Path(apk_path))})
    except ApkRejected as exc:
        sender.send({"ok": False, "kind": "rejected", "detail": str(exc)})
    except BaseException as exc:
        sender.send({"ok": False, "kind": "engine", "error_type": type(exc).__name__})
    finally:
        sender.close()


def _terminate_process(process) -> None:
    if process.is_alive():
        process.terminate()
        process.join(timeout=3)
    if process.is_alive():
        process.kill()
        process.join(timeout=2)


def analyze_in_isolated_process(apk_path: Path) -> dict[str, object]:
    """Run Androguard in a disposable process with a hard wall-clock limit."""
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(
        target=_analysis_child,
        args=(str(apk_path), sender),
        daemon=True,
    )

    try:
        process.start()
        sender.close()

        if not receiver.poll(ANALYSIS_TIMEOUT_SECONDS):
            _terminate_process(process)
            raise AnalysisTimedOut(
                f"APK parsing exceeded the {ANALYSIS_TIMEOUT_SECONDS}-second limit."
            )

        try:
            outcome = receiver.recv()
        except EOFError as exc:
            process.join(timeout=1)
            raise RuntimeError("The isolated Androguard worker exited without a result.") from exc

        process.join(timeout=3)
        if process.is_alive():
            _terminate_process(process)

        if not outcome.get("ok"):
            if outcome.get("kind") == "rejected":
                raise ApkRejected(outcome.get("detail", "Androguard rejected the APK."))
            raise RuntimeError(
                "The isolated Androguard worker failed: "
                + str(outcome.get("error_type", "unknown error"))
            )
        return outcome["result"]
    finally:
        receiver.close()
        try:
            sender.close()
        except Exception:
            pass
        _terminate_process(process)


def _require_auth(authorization: str | None):
    configured_token = os.getenv("SIKIDA_API_TOKEN", "")
    if not configured_token:
        raise HTTPException(status_code=503, detail="Analysis service is not configured.")
    expected = ("Bearer " + configured_token).encode("utf-8")
    supplied = authorization.encode("utf-8") if authorization is not None else b""
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Authentication required.")


def _engine_version() -> str | None:
    try:
        return version("androguard")
    except PackageNotFoundError:
        return None


@app.get("/healthz")
def healthz() -> dict[str, object]:
    return {
        "status": "ok",
        "service": "sikida-androscan",
        "engine": "Androguard",
        "engine_version": _engine_version(),
        "analysis_scope": "static_apk_metadata",
        "verdict_capability": "not_assessed",
        "authentication_required_for_analysis": True,
    }


@app.post("/v1/analyze/apk")
def analyze_apk(
    file: UploadFile = File(...),
    authorization: str | None = Header(default=None),
) -> dict[str, object]:
    _require_auth(authorization)

    raw_name = (file.filename or "uploaded.apk").replace("\\", "/")
    safe_name = raw_name.rsplit("/", 1)[-1][:128]
    if not safe_name.lower().endswith(".apk"):
        raise HTTPException(status_code=415, detail="Only .apk files are accepted.")

    if not ANALYSIS_SLOT.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="The analysis worker is busy. Try again shortly.")

    try:
        with tempfile.TemporaryDirectory(prefix="sikida-androscan-") as temp_dir:
            apk_path = Path(temp_dir) / "sample.apk"
            total_bytes = 0
            try:
                with apk_path.open("wb") as destination:
                    while True:
                        chunk = file.file.read(1024 * 1024)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > MAX_UPLOAD_BYTES:
                            raise HTTPException(status_code=413, detail="APK exceeds the 50 MiB upload limit.")
                        destination.write(chunk)
            except HTTPException:
                raise
            except Exception as exc:
                logger.info("Upload stream could not be read: %s", type(exc).__name__)
                raise HTTPException(status_code=400, detail="The uploaded file could not be read.") from exc

            if total_bytes == 0:
                raise HTTPException(status_code=400, detail="The uploaded APK is empty.")

            try:
                result = analyze_in_isolated_process(apk_path)
            except ApkRejected as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            except AnalysisTimedOut as exc:
                logger.warning("%s", str(exc))
                raise HTTPException(status_code=504, detail="APK analysis exceeded the time limit.") from exc
            except RuntimeError:
                logger.exception("Androguard engine is unavailable or the worker failed.")
                raise HTTPException(status_code=503, detail="The APK analysis engine is unavailable.")
            except Exception as exc:
                logger.exception("Unexpected APK analysis failure (%s).", type(exc).__name__)
                raise HTTPException(status_code=422, detail="Androguard could not complete this analysis.")

            result["artifact"]["file_name"] = safe_name
            result["engine"]["version"] = _engine_version()
            return result
    finally:
        ANALYSIS_SLOT.release()
        try:
            file.file.close()
        except Exception:
            pass
