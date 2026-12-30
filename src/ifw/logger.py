import json
import logging
import time

from logging.handlers import RotatingFileHandler
from pathlib import Path


class SafeRotatingFileHandler(RotatingFileHandler):
    """Handle temporary Windows file-lock errors."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.next_retry = 0.0

    def shouldRollover(self, record):
        if time.monotonic() < self.next_retry:
            return False

        return super().shouldRollover(record)

    def doRollover(self):
        try:
            super().doRollover()

        except PermissionError:
            # Retry rotation after 30 seconds.
            self.next_retry = time.monotonic() + 30

            if self.stream is None:
                self.stream = self._open()


class JsonOnly(logging.Filter):
    """Allow only JSON event lines into the JSONL file."""

    def filter(self, record):
        return record.getMessage().startswith("{")


def get_logger(log_file: str) -> logging.Logger:

    Path(log_file).parent.mkdir(
        parents=True,
        exist_ok=True
    )

    log = logging.getLogger("ifw")
    log.setLevel(logging.INFO)
    log.propagate = False

    if not log.handlers:

        # ---------- JSON packet logs ----------

        events = SafeRotatingFileHandler(
            log_file,
            maxBytes=5_000_000,
            backupCount=3,
            encoding="utf-8",
            delay=True
        )

        events.setFormatter(
            logging.Formatter("%(message)s")
        )

        events.addFilter(JsonOnly())
        log.addHandler(events)

        # ---------- Application logs ----------

        text_file = str(
            Path(log_file).with_name("ifw.log")
        )

        messages = SafeRotatingFileHandler(
            text_file,
            maxBytes=2_000_000,
            backupCount=2,
            encoding="utf-8",
            delay=True
        )

        messages.setFormatter(
            logging.Formatter(
                "%(asctime)s "
                "[%(levelname)s] %(message)s"
            )
        )

        log.addHandler(messages)

        # ---------- Console warnings ----------

        sh = logging.StreamHandler()

        sh.setLevel(logging.WARNING)

        sh.setFormatter(
            logging.Formatter(
                "[%(levelname)s] %(message)s"
            )
        )

        log.addHandler(sh)

    return log


def event(log: logging.Logger, **fields) -> None:

    log.info(
        json.dumps(fields, default=str)
    )