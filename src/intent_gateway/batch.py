from __future__ import annotations

from collections.abc import Iterable

from .models import ChainAction


def batch_actions(actions: Iterable[ChainAction], batch_size: int) -> list[list[ChainAction]]:
    batch_size = max(1, int(batch_size))
    batches: list[list[ChainAction]] = []
    current: list[ChainAction] = []
    for action in actions:
        current.append(action)
        if len(current) >= batch_size:
            batches.append(current)
            current = []
    if current:
        batches.append(current)
    return batches
