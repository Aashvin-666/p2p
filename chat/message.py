"""
message.py
----------
Defines the ChatMessage data structure used both on the wire and for
persisted chat history.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, asdict
from typing import Any, Dict

from utils.helpers import now_timestamp


@dataclass
class ChatMessage:
    message_id: str
    peer_id: str          # the OTHER party's device id (conversation key)
    sender_name: str
    content: str
    timestamp: str
    direction: str         # "outgoing" | "incoming"

    @staticmethod
    def create(peer_id: str, sender_name: str, content: str, direction: str) -> "ChatMessage":
        return ChatMessage(
            message_id=str(uuid.uuid4()),
            peer_id=peer_id,
            sender_name=sender_name,
            content=content,
            timestamp=now_timestamp(),
            direction=direction,
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)