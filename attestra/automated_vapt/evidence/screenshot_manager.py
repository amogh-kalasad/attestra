"""Associate Elite screenshots with engagement / execution / test case ids."""

from __future__ import annotations

from dataclasses import dataclass

from attestra.automated_vapt.capture.browser_capture import stable_screenshot_name

# @lat: [[architecture#Elite automated security testing#Evidence visuals]]


@dataclass
class ScreenshotRecord:
    engagement_id: int
    execution_id: int
    test_case_id: str
    finding_id: int | None
    filename: str
    png_bytes: bytes
    label: str = "viewport"
    # Sprint 4: set once the record is persisted as durable Evidence (survives restarts).
    evidence_id: int | None = None
    persist_error: str = ""


class ScreenshotManager:
    """In-memory registry of screenshots for one Elite execution.

    Call :meth:`persist` to move linked records into durable, hashed, redacted Evidence
    storage (``proof.screenshot_redact.attach_redacted_screenshot`` -> ``services.add_evidence``).
    The in-memory list alone is lost on a worker restart.
    """

    def __init__(self) -> None:
        self._items: list[ScreenshotRecord] = []

    def add(
        self,
        *,
        engagement_id: int,
        execution_id: int,
        test_case_id: str,
        png_bytes: bytes,
        finding_id: int | None = None,
        label: str = "viewport",
    ) -> ScreenshotRecord:
        name = stable_screenshot_name(
            engagement_id=engagement_id,
            execution_id=execution_id,
            test_case_id=test_case_id,
            label=label,
        )
        rec = ScreenshotRecord(
            engagement_id=engagement_id,
            execution_id=execution_id,
            test_case_id=test_case_id,
            finding_id=finding_id,
            filename=name,
            png_bytes=png_bytes,
            label=label,
        )
        self._items.append(rec)
        return rec

    def list(self) -> list[ScreenshotRecord]:
        return list(self._items)

    def persist(self, s, *, actor: str, note: str = "") -> list[ScreenshotRecord]:
        """Persist records that name a finding; never raises for one bad capture.

        * the finding must belong to the record's engagement (no cross-engagement links);
        * bytes go through PNG metadata stripping / redaction before hashing and storage;
        * a failed save is recorded honestly as ``capture_failure`` evidence when possible.
        Records without a finding id stay in memory only and are skipped.
        """
        from attestra import services
        from attestra.models import Finding
        from attestra.proof.screenshot_redact import attach_redacted_screenshot

        done: list[ScreenshotRecord] = []
        for rec in self._items:
            if rec.evidence_id is not None or rec.finding_id is None:
                continue
            f = s.get(Finding, rec.finding_id)
            if f is None or int(f.engagement_id) != int(rec.engagement_id):
                rec.persist_error = "finding not found on this engagement"
                continue
            meta = (f"elite execution={rec.execution_id} test_case={rec.test_case_id} label={rec.label}"
                    + (f"\n{note}" if note else ""))
            try:
                with s.begin_nested():
                    ev = attach_redacted_screenshot(
                        s, rec.finding_id, filename=rec.filename, data=rec.png_bytes, actor=actor, note=meta,
                    )
                rec.evidence_id = int(ev.id)
                done.append(rec)
            except Exception as exc:  # noqa: BLE001 - one bad capture must not fail the scan
                rec.persist_error = f"{type(exc).__name__}"
                try:
                    services.record_capture_failure(
                        s, rec.finding_id, actor=actor, source_tool="elite",
                        reason=f"screenshot could not be stored ({type(exc).__name__})",
                    )
                except Exception:  # noqa: BLE001
                    pass
        return done
