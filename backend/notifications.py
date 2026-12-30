"""Authenticated local notification API and SSE stream."""
import asyncio
import json
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from backend.auth import require_admin
from ifw.ml import notification_store as store

router = APIRouter(
    prefix="/api/notifications",
    dependencies=[Depends(require_admin)],
)


class NotificationAction(BaseModel):
    through_id: int = Field(ge=0, le=9223372036854775807)


@router.get("")
def notifications():
    return store.snapshot()


@router.post("/read")
def read_all(data: NotificationAction):
    store.mark_read(data.through_id)
    return {"success": True}


@router.post("/clear")
def clear_all(data: NotificationAction):
    store.dismiss(data.through_id)
    return {"success": True}


@router.get("/stream")
async def stream(request: Request):
    async def events():
        # Bound this stream's lifetime so reconnects re-check the bearer
        # session, and a graceful backend shutdown is not held indefinitely.
        deadline = time.monotonic() + 20
        last_snapshot = None
        last_sent = time.monotonic()

        while time.monotonic() < deadline:
            if await request.is_disconnected():
                break

            data = await asyncio.to_thread(store.snapshot)
            payload = json.dumps(data, ensure_ascii=True, separators=(",", ":"))
            if payload != last_snapshot:
                yield f"event: snapshot\ndata: {payload}\n\n"
                last_snapshot = payload
                last_sent = time.monotonic()
            elif time.monotonic() - last_sent >= 8:
                yield ": heartbeat\n\n"
                last_sent = time.monotonic()

            # Local database polling, not repeated browser HTTP requests.
            await asyncio.sleep(0.75)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store",
            "X-Accel-Buffering": "no",
        },
    )
