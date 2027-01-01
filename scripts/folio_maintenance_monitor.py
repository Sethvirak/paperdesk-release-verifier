"""Read-only reconciliation for one Folio transfer. No submission or activation path."""
import time
from datetime import datetime, timedelta, timezone
from http.client import HTTPException
from urllib.error import HTTPError

from verify_folio_pilot_azure import GUID, Refusal, require


WAIT_SECONDS = 35 * 60
POLL_SECONDS = 20
TRANSIENT_HTTP = (408, 429, 500, 502, 503, 504)


def retry_read(fetch):
    """Bound transient failures on the pinned Kudu status and inventory GETs."""
    for attempt in range(3):
        try:
            return fetch()
        except (OSError, HTTPException) as error:
            if attempt == 2 or (isinstance(error, HTTPError) and error.code not in TRANSIENT_HTTP):
                raise
            time.sleep(2 ** attempt)


def snapshot(payload):
    require(not payload.get("nextLink"), "FOLIO_TRANSFER_DEPLOYMENT_LIST_INCOMPLETE")
    rows = {}
    for entry in payload["value"]:
        row = entry["properties"]
        ident = entry["name"].rsplit("/", 1)[-1]
        require(ident and row["id"] == ident and ident not in rows, "FOLIO_AMBIGUOUS_DEPLOYMENT_ID")
        rows[ident] = row
    return rows


def active_ids(rows):
    return {key for key, row in rows.items() if row.get("active") is True}


def timestamp(raw):
    value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    require(value.tzinfo == timezone.utc, "FOLIO_PROVIDER_TIME_INVALID")
    return value


def observe(fetch, before, baseline, submitted, save, *, timeout=WAIT_SECONDS):
    """Pin the only new non-temporary OneDeploy ID. SCM tracking IDs are separate."""
    deadline = time.monotonic() + timeout
    ident = None
    state = None
    while time.monotonic() < deadline:
        try:
            rows = snapshot(fetch())
        except (OSError, HTTPException) as error:
            if isinstance(error, HTTPError) and error.code not in TRANSIENT_HTTP:
                raise Refusal("FOLIO_STATUS_READ_REFUSED") from None
            print("Retrying status GET only. Do not resubmit.", flush=True)
        else:
            if time.monotonic() >= deadline:
                break
            new = [key for key in rows.keys() - before if rows[key].get("is_temp") is not True]
            require(len(new) <= 1 and (ident is None or new == [ident]),
                    "FOLIO_TRANSFER_OPERATION_AMBIGUOUS")
            active = active_ids(rows)
            require(len(active) <= 1 and active <= {baseline, *new}, "FOLIO_CONCURRENT_DEPLOYMENT")
            if new:
                ident = new[0]
                row = rows[ident]
                require(GUID.fullmatch(ident) and row["deployer"] == "OneDeploy"
                        and submitted - timedelta(seconds=30) <= timestamp(row["received_time"])
                        <= submitted + timedelta(minutes=22), "FOLIO_UNEXPECTED_DEPLOYMENT")
                status = row["status"]
                require(type(status) is int and status in range(5), "FOLIO_UNKNOWN_DEPLOYMENT_STATUS")
                current = (status, row.get("complete") is True, active == {ident})
                if state != current:
                    save(deploymentId=ident, receivedAt=row["received_time"], providerStatus=status,
                         complete=current[1], active=current[2])
                    state = current
                # SCM can report 3 while parallel rsync is still finishing. Never replay,
                # activate, or start rollback in response to this provisional observation.
                if current == (4, True, True):
                    require(timestamp(row["end_time"]) >= timestamp(row["received_time"]),
                            "FOLIO_DEPLOYMENT_TIMING_INVALID")
                    return ident
        time.sleep(max(0, min(POLL_SECONDS, deadline - time.monotonic())))
    raise Refusal("FOLIO_TRANSFER_RECONCILE_FAILURE" if state and state[0] == 3
                  else "FOLIO_TRANSFER_RECONCILE_TIMEOUT")
