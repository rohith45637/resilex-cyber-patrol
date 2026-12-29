"""Web Inspection agent: SSRF-protected passive Playwright capture inside an ephemeral Docker container."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
from typing import Any, Callable
from urllib.parse import urlparse
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from agents.correlation import correlate_domain, normalize_domain
from app.config import load_demo_hosts_config, settings
from models.inspection import Scan
from models.intake import Domain
from services.evidence import save_scan_evidence

FAILURE_CATEGORIES: tuple[str, ...] = (
    "page unavailable",
    "login required",
    "private profile",
    "account suspended",
    "access denied",
    "CAPTCHA or bot protection",
    "geo-blocked",
    "timeout",
    "domain expired",
    "DNS resolution failure",
)

SCANNER_ERROR_STATUS = "Scanner error"
_DOCKER_NOT_RUNNING_MSG = (
    "Scan could not run: Docker is not running. Start Docker Desktop and click Re-scan."
)

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_LOCAL_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "host.docker.internal",
    "gateway.docker.internal",
}


class SSRFBlockedError(ValueError):
    """Raised when a URL fails scheme, host, or resolved-IP SSRF validation."""


@dataclass(slots=True)
class InspectionTarget:
    """Validated target details ready for container inspection or DNS-failure recording."""

    original_url: str
    host: str
    scheme: str
    is_demo_mock: bool
    host_target_url: str
    container_target_url: str
    allow_demo_host: str = ""
    allow_demo_prefix: str = ""
    dns_failed: bool = False
    resolved_ips: list[str] | None = None


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def is_disallowed_ip(ip_str: str) -> bool:
    """Return True if IP is private, loopback, link-local, CGNAT, multicast, reserved, or unspecified."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped

    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or (addr.version == 4 and addr in _CGNAT_NETWORK)
    )


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        ip_str = str(info[4][0])
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def _configured_mock_site_slugs(mock_sites_dir: Path, demo_hosts: dict[str, dict[str, Any]]) -> set[str]:
    slugs = {
        str(meta.get("site") or "").strip()
        for meta in demo_hosts.values()
        if str(meta.get("site") or "").strip()
    }
    if mock_sites_dir.is_dir():
        for child in mock_sites_dir.iterdir():
            if child.is_dir():
                slugs.add(child.name)
    return slugs


def validate_url_for_inspection(
    raw_url: str,
    *,
    demo_mode: bool | None = None,
    resolver: Callable[[str, int], list[str]] | None = None,
    app_port: int | None = None,
    demo_hosts_path: Path | str | None = None,
    mock_sites_dir: Path | str | None = None,
) -> InspectionTarget:
    """Validate URL scheme, demo allowlist, DNS resolution, and SSRF IP restrictions."""
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        raise SSRFBlockedError("URL is empty.")

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Unsupported URL scheme '{scheme or 'none'}'. Only http and https are permitted.")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Credentials embedded in URL are not permitted.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFBlockedError("URL is missing a valid hostname.")

    port = parsed.port or (443 if scheme == "https" else 80)
    active_demo = settings.DEMO_MODE if demo_mode is None else bool(demo_mode)
    active_port = settings.APP_PORT if app_port is None else int(app_port)
    active_mock_dir = Path(mock_sites_dir) if mock_sites_dir is not None else settings.resolved_mock_sites_dir
    resolve_fn = resolver or _default_resolver

    if active_demo:
        demo_hosts = load_demo_hosts_config(demo_hosts_path)
        bare_host = host[4:] if host.startswith("www.") else host
        if bare_host in demo_hosts:
            mock_path = str(demo_hosts[bare_host]["mock_path"])
            if not mock_path.startswith("/mock-sites/"):
                raise SSRFBlockedError("Invalid demo mock path configuration.")
            return InspectionTarget(
                original_url=cleaned,
                host=bare_host,
                scheme=scheme,
                is_demo_mock=True,
                host_target_url=f"http://127.0.0.1:{active_port}{mock_path}",
                container_target_url=f"http://host.docker.internal:{active_port}{mock_path}",
                allow_demo_host="host.docker.internal",
                allow_demo_prefix="/mock-sites/",
                dns_failed=False,
                resolved_ips=["127.0.0.1"],
            )

        # Permit explicit localhost:<APP_PORT>/mock-sites/<slug>/... ONLY when DEMO_MODE=true
        req_path = parsed.path or "/"
        if host in {"127.0.0.1", "localhost"} and port == active_port and req_path.startswith("/mock-sites/"):
            parts = [p for p in req_path.split("/") if p]
            allowed_slugs = _configured_mock_site_slugs(active_mock_dir, demo_hosts)
            if len(parts) >= 2 and ".." not in parts and parts[1] in allowed_slugs:
                norm_path = req_path if len(parts) >= 3 else f"/mock-sites/{parts[1]}/index.html"
                return InspectionTarget(
                    original_url=cleaned,
                    host=host,
                    scheme=scheme,
                    is_demo_mock=True,
                    host_target_url=f"http://127.0.0.1:{active_port}{norm_path}",
                    container_target_url=f"http://host.docker.internal:{active_port}{norm_path}",
                    allow_demo_host="host.docker.internal",
                    allow_demo_prefix="/mock-sites/",
                    dns_failed=False,
                    resolved_ips=["127.0.0.1"],
                )
            raise SSRFBlockedError(
                f"Blocked local path '{req_path}': DEMO_MODE allows only configured /mock-sites/ pages."
            )

    # Strict SSRF checks for all non-demo URLs (and ALL local/private URLs when DEMO_MODE=false)
    if host in _LOCAL_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise SSRFBlockedError(f"SSRF protection blocked internal/local hostname '{host}'.")

    # Reject direct IP literals before DNS lookup
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if is_disallowed_ip(host):
            raise SSRFBlockedError(
                f"SSRF protection blocked private, loopback, or link-local address '{host}'."
            )

    try:
        resolved_ips = resolve_fn(host, port)
    except socket.gaierror:
        return InspectionTarget(
            original_url=cleaned,
            host=host,
            scheme=scheme,
            is_demo_mock=False,
            host_target_url=cleaned,
            container_target_url=cleaned,
            dns_failed=True,
            resolved_ips=[],
        )

    if not resolved_ips:
        return InspectionTarget(
            original_url=cleaned,
            host=host,
            scheme=scheme,
            is_demo_mock=False,
            host_target_url=cleaned,
            container_target_url=cleaned,
            dns_failed=True,
            resolved_ips=[],
        )

    for ip_str in resolved_ips:
        if is_disallowed_ip(ip_str):
            raise SSRFBlockedError(
                f"SSRF protection refused '{host}' because it resolves to disallowed address '{ip_str}'."
            )

    return InspectionTarget(
        original_url=cleaned,
        host=host,
        scheme=scheme,
        is_demo_mock=False,
        host_target_url=cleaned,
        container_target_url=cleaned,
        dns_failed=False,
        resolved_ips=resolved_ips,
    )


def build_docker_run_command(
    *,
    container_name: str,
    target: InspectionTarget,
    staging_dir: Path,
    sandbox_image: str | None = None,
    memory_limit: str | None = None,
    page_timeout_ms: int | None = None,
) -> list[str]:
    """Build hardened ephemeral `docker run --rm` command for a single passive scan."""
    image = sandbox_image or settings.SANDBOX_IMAGE
    mem = memory_limit or settings.SANDBOX_MEMORY_LIMIT
    timeout_ms = page_timeout_ms or settings.SANDBOX_PAGE_TIMEOUT_MS
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--memory",
        mem,
        "--cpus",
        "1.0",
        "--pids-limit",
        "128",
        "--shm-size",
        "256m",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--add-host",
        "host.docker.internal:host-gateway",
        "-e",
        f"TARGET_URL={target.container_target_url}",
        "-e",
        f"TIMEOUT_MS={timeout_ms}",
        "-e",
        f"ALLOW_DEMO_HOST={target.allow_demo_host}",
        "-e",
        f"ALLOW_DEMO_PREFIX={target.allow_demo_prefix}",
        "-v",
        f"{staging_dir.resolve()}:/output:rw",
        image,
    ]


def _default_page_elements() -> dict[str, Any]:
    return {
        "registration_form": False,
        "login_page": False,
        "payment_page": False,
        "contact_info": False,
        "contact_samples": [],
        "suspicious_claims": [],
        "form_count": 0,
    }


def _build_scanner_error_outcome(
    target: InspectionTarget,
    message: str,
    detail: str = "",
) -> dict[str, Any]:
    """Return a clean Scanner error outcome without stderr HTML/text or evidence files."""
    elements = {
        **_default_page_elements(),
        "scanner_error": True,
        "scanner_message": message,
    }
    if detail:
        elements["scanner_detail"] = detail[:300]
    return {
        "final_url": target.original_url,
        "scheme": target.scheme,
        "http_status": None,
        "redirects": [],
        "page_title": None,
        "visible_text": "",
        "html": "",
        "page_elements": elements,
        "failure_reason": SCANNER_ERROR_STATUS,
        "screenshot_bytes": None,
        "scanner_error": True,
        "scanner_message": message,
    }


def _classify_docker_failure_message(stderr_msg: str, returncode: int | None = None) -> str:
    low = (stderr_msg or "").lower()
    daemon_markers = (
        "cannot connect to the docker daemon",
        "is the docker daemon running",
        "dockerdesktoplinuxengine",
        "open //./pipe/docker_engine",
        "error during connect",
        "failed to connect to the docker api",
        "the system cannot find the file specified",
        "connection refused",
    )
    if any(marker in low for marker in daemon_markers):
        return _DOCKER_NOT_RUNNING_MSG
    if "unable to find image" in low or "no such image" in low or "pull access denied" in low:
        return (
            "Scan could not run: Scanner Docker image is not built locally. "
            "Build the sandbox image and click Re-scan."
        )
    if returncode and returncode != 0:
        return (
            "Scan could not run: Docker container failed to start or exited unexpectedly. "
            "Check Docker Desktop and click Re-scan."
        )
    return "Scan could not run: Scanner returned no output. Check Docker Desktop and click Re-scan."


def check_docker_status(timeout_sec: int = 5) -> dict[str, Any]:
    """Pre-check whether the Docker daemon is installed and reachable before starting a scan."""
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
    except FileNotFoundError:
        return {
            "ready": False,
            "status": "not_installed",
            "server_version": None,
            "message": "Scan could not run: Docker CLI is not installed or on PATH. Install and start Docker Desktop before scanning.",
        }
    except subprocess.TimeoutExpired:
        return {
            "ready": False,
            "status": "timeout",
            "server_version": None,
            "message": "Scan could not run: Docker daemon is not responding. Start or restart Docker Desktop and try again.",
        }
    except OSError as exc:
        return {
            "ready": False,
            "status": "error",
            "server_version": None,
            "message": f"Scan could not run: Docker check failed ({exc}). Start Docker Desktop and try again.",
        }

    if proc.returncode != 0:
        stderr_msg = (proc.stderr or "").strip()
        msg = _classify_docker_failure_message(stderr_msg, proc.returncode)
        # If docker info exits non-zero cleanly (even with empty stderr), treat as Docker not running
        if not stderr_msg or "failed to start" in msg:
            msg = _DOCKER_NOT_RUNNING_MSG
        return {
            "ready": False,
            "status": "not_running",
            "server_version": None,
            "message": msg,
        }

    version = (proc.stdout or "").strip() or None
    return {
        "ready": True,
        "status": "running",
        "server_version": version,
        "message": "Docker scanner is running and ready.",
    }


def _cleanup_container(container_name: str) -> None:
    try:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except Exception:
        pass


def run_container_inspection(
    target: InspectionTarget,
    *,
    sandbox_image: str | None = None,
    memory_limit: str | None = None,
    page_timeout_ms: int | None = None,
    container_timeout_sec: int | None = None,
) -> dict[str, Any]:
    """Execute Playwright inspection inside a fresh, destroyed-after-use Docker container."""
    container_name = f"resilex-scan-{uuid.uuid4().hex[:12]}"
    staging_dir = Path(tempfile.mkdtemp(prefix="resilex_scan_"))
    timeout_sec = container_timeout_sec or settings.SANDBOX_CONTAINER_TIMEOUT_SEC

    cmd = build_docker_run_command(
        container_name=container_name,
        target=target,
        staging_dir=staging_dir,
        sandbox_image=sandbox_image,
        memory_limit=memory_limit,
        page_timeout_ms=page_timeout_ms,
    )

    try:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            _cleanup_container(container_name)
            return {
                "final_url": target.original_url,
                "scheme": target.scheme,
                "http_status": None,
                "redirects": [],
                "page_title": None,
                "visible_text": "",
                "html": "",
                "page_elements": {
                    "registration_form": False,
                    "login_page": False,
                    "payment_page": False,
                    "contact_info": False,
                    "contact_samples": [],
                    "suspicious_claims": [],
                    "form_count": 0,
                },
                "failure_reason": "timeout",
                "screenshot_bytes": None,
            }
        except FileNotFoundError:
            return _build_scanner_error_outcome(
                target,
                "Scan could not run: Docker CLI is not installed or on PATH. "
                "Install and start Docker Desktop and click Re-scan.",
            )
        except OSError as exc:
            return _build_scanner_error_outcome(
                target,
                _DOCKER_NOT_RUNNING_MSG,
                str(exc),
            )

        stdout_lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        payload: dict[str, Any] = {}
        if stdout_lines:
            try:
                payload = json.loads(stdout_lines[-1])
            except json.JSONDecodeError:
                payload = {}

        if not payload:
            stderr_msg = (proc.stderr or "").strip()
            msg = _classify_docker_failure_message(stderr_msg, proc.returncode)
            return _build_scanner_error_outcome(target, msg, stderr_msg)

        screenshot_file = staging_dir / "screenshot.png"
        screenshot_bytes = screenshot_file.read_bytes() if screenshot_file.is_file() else None

        final_url = str(payload.get("final_url") or target.original_url)
        if target.is_demo_mock and final_url.startswith(target.container_target_url):
            final_url = target.host_target_url

        redirects = [
            (target.host_target_url if (target.is_demo_mock and r.startswith(target.container_target_url)) else r)
            for r in (payload.get("redirects") or [])
        ]

        return {
            "final_url": final_url,
            "scheme": str(payload.get("scheme") or target.scheme or "http"),
            "http_status": payload.get("http_status"),
            "redirects": redirects,
            "page_title": payload.get("page_title"),
            "visible_text": str(payload.get("visible_text") or ""),
            "html": str(payload.get("html") or ""),
            "page_elements": payload.get("page_elements") or {},
            "failure_reason": payload.get("failure_reason"),
            "screenshot_bytes": screenshot_bytes,
        }
    finally:
        _cleanup_container(container_name)
        shutil.rmtree(staging_dir, ignore_errors=True)


def _resolve_or_create_domain(db: Session, host: str) -> Domain | None:
    norm = normalize_domain(host)
    if not norm or "." not in norm:
        return None
    existing = db.execute(select(Domain).where(Domain.domain == norm)).scalar_one_or_none()
    if existing is not None:
        return existing
    correlate_domain(db, norm, persist=True)
    return db.execute(select(Domain).where(Domain.domain == norm)).scalar_one_or_none()


def inspect_url_and_save(
    db: Session,
    *,
    url: str,
    complaint_id: int | None = None,
    demo_mode: bool | None = None,
    resolver: Callable[[str, int], list[str]] | None = None,
    container_runner: Callable[[InspectionTarget], dict[str, Any]] | None = None,
    evidence_root: Path | None = None,
) -> Scan:
    """Validate URL (SSRF + demo allowlist), inspect safely in Docker Playwright, and lock evidence."""
    target = validate_url_for_inspection(url, demo_mode=demo_mode, resolver=resolver)
    domain_row = _resolve_or_create_domain(db, target.host)

    if target.dns_failed:
        scan = Scan(
            domain_id=domain_row.id if domain_row else None,
            complaint_id=complaint_id,
            url=target.original_url,
            final_url=target.original_url,
            scheme=target.scheme,
            http_status=None,
            redirects=[],
            accessed_at=_utc_now(),
            failure_reason="DNS resolution failure",
            page_title=None,
            text_path=None,
            page_elements={
                "registration_form": False,
                "login_page": False,
                "payment_page": False,
                "contact_info": False,
                "contact_samples": [],
                "suspicious_claims": [],
                "form_count": 0,
            },
            is_demo_mock=False,
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        from agents.risk import score_scan_risk

        score_scan_risk(db, scan=scan, use_llm="never", persist=True)
        db.refresh(scan)
        return scan

    runner = container_runner or run_container_inspection
    try:
        outcome = runner(target)
    except Exception as exc:
        outcome = _build_scanner_error_outcome(
            target,
            "Scan could not run: An internal scanner error occurred. Check Docker Desktop and click Re-scan.",
            str(exc),
        )

    is_scanner_error = bool(
        outcome.get("scanner_error") or outcome.get("failure_reason") == SCANNER_ERROR_STATUS
    )
    failure_reason = SCANNER_ERROR_STATUS if is_scanner_error else outcome.get("failure_reason")
    page_elements = dict(outcome.get("page_elements") or {})
    if is_scanner_error:
        page_elements["scanner_error"] = True
        page_elements.setdefault(
            "scanner_message",
            str(outcome.get("scanner_message") or _DOCKER_NOT_RUNNING_MSG),
        )

    scan = Scan(
        domain_id=domain_row.id if domain_row else None,
        complaint_id=complaint_id,
        url=target.original_url,
        final_url=str(outcome.get("final_url") or target.original_url),
        scheme=str(outcome.get("scheme") or target.scheme),
        http_status=None if is_scanner_error else outcome.get("http_status"),
        redirects=[] if is_scanner_error else list(outcome.get("redirects") or []),
        accessed_at=_utc_now(),
        failure_reason=failure_reason,
        page_title=None if is_scanner_error else outcome.get("page_title"),
        text_path=None,
        page_elements=page_elements,
        is_demo_mock=target.is_demo_mock,
    )
    db.add(scan)
    db.flush()

    if is_scanner_error:
        # Scanner errors must never write page.html/visible_text.txt/manifest.json or trigger risk scoring.
        db.commit()
        db.refresh(scan)
        return scan

    save_scan_evidence(
        db,
        scan=scan,
        screenshot_bytes=outcome.get("screenshot_bytes"),
        html_text=outcome.get("html") if outcome.get("html") is not None else "",
        visible_text=outcome.get("visible_text") if outcome.get("visible_text") is not None else "",
        evidence_root=evidence_root,
    )
    db.commit()
    db.refresh(scan)

    from agents.risk import score_scan_risk

    score_scan_risk(db, scan=scan, use_llm="never", persist=True)
    db.refresh(scan)
    return scan
