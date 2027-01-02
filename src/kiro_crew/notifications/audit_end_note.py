"""One bell note when the end of the security log is missing (``kiro_crew.sel_end``).

One note per loss. An open note is not rung again for a later loss: the same answer in a
terminal settles both. Once a person confirms it, the note is marked read.
"""

from __future__ import annotations

from typing import Any

from kiro_crew import sel_end
from kiro_crew.notifications import settings_notes

#: Internal note key. Underscore-prefixed, so a pushed note's meta can never set it.
NOTE_KEY = "_audit_end"
_KIND = "audit-end"
_TOLD_ATTR = "_audit_end_told"


async def publish(state: Any) -> None:
    """Raise the note for a missing end, and close it once that is confirmed."""
    missing = sel_end.open_missing()
    notes = [
        (note, record)
        for note in getattr(state, "_notification_log", ())
        if isinstance(record := note.get(NOTE_KEY), dict)
    ]
    opened = [(note, record) for note, record in notes if not record.get("resolved")]
    if missing is None:
        for note, record in opened:
            await state.ack_notification(
                note.get("ts"), fields={NOTE_KEY: {**record, "resolved": True}}
            )
    # Kept apart from the log too: the owner can delete the note, and it must not ring again.
    elif not opened and getattr(state, _TOLD_ATTR, "") != missing.hash:
        if not any(record.get("entry") == missing.hash for _note, record in notes):
            await settings_notes.push(
                state,
                _KIND,
                {NOTE_KEY: {"entry": missing.hash, "resolved": False}},
                group_key=_KIND,
                title="The end of the security log is missing",
                body=sel_end.describe(missing),
                url="/settings/security",
                waits_on_person=True,
            )
    if missing is not None:
        setattr(state, _TOLD_ATTR, missing.hash)
    await settings_notes.save_again(state, _KIND)
