import time
from collections.abc import Callable

import httpx


def verify_deployed_endpoints(
    front_url: str,
    api_url: str,
    retries: int = 15,
    delay_sec: int = 4,
    http_client: httpx.Client | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[bool, str]:
    client = http_client or httpx.Client(timeout=10.0, follow_redirects=True)
    own_client = http_client is None
    clean_front = front_url.rstrip("/")
    clean_api = api_url.rstrip("/")
    last_error = "no response"

    try:
        for attempt in range(1, retries + 1):
            try:
                front_resp = client.get(f"{clean_front}/")
                if front_resp.status_code != 200 or "Inventory" not in front_resp.text:
                    last_error = f"Front HTTP {front_resp.status_code} (unexpected content)"
                else:
                    health_resp = client.get(f"{clean_api}/health")
                    if health_resp.status_code != 200:
                        last_error = f"API /health HTTP {health_resp.status_code}"
                    else:
                        payload = health_resp.json()
                        if payload.get("status") == "ok" and payload.get("database") == "ok":
                            return True, "Frontend (HTTP 200) and API/PostgreSQL (/health ok) verified."
                        last_error = f"API /health degraded: {payload}"
            except (httpx.HTTPError, ValueError) as exc:
                last_error = str(exc)

            if attempt < retries:
                sleep_fn(delay_sec)
    finally:
        if own_client:
            client.close()

    return False, f"Health check failed after {retries} attempts ({last_error})."
