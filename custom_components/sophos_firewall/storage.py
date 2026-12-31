"""Files of the integration in ``.storage``.

From Home Assistant 2027.1 on, ``Store.async_save`` raises ``WriteError`` when
the file can't be written (disk full, read-only); before, it only logged the
error (homeassistant/helpers/storage.py, 2027.1.0b0 against 2026.12).
"""
from __future__ import annotations

import logging
from typing import Any

from homeassistant.helpers.storage import Store
from homeassistant.util.file import WriteError

_LOGGER = logging.getLogger(__name__)


async def async_save_or_log(store: Store[Any], data: Any) -> None:
    """Save what the work at hand can go on without."""
    try:
        await store.async_save(data)
    except WriteError as err:
        _LOGGER.error("Could not save %s: %s", store.key, err)
