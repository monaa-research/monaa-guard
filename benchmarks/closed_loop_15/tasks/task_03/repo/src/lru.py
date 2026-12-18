"""Fixed-capacity O(1) Least Recently Used cache."""

from __future__ import annotations
from .dlist import DoublyLinkedList, Node


class LruCache:
    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be >= 1")
        self.capacity = capacity
        self._map: dict[str, Node] = {}
        self._list = DoublyLinkedList()

    def get(self, key: str) -> object | None:
        node = self._map.get(key)
        if node is None:
            return None
        self._list.unlink(node)
        self._list.push_front(node)
        return node.val

    def put(self, key: str, val: object) -> None:
        # BUG: evicts tail BEFORE checking if key already exists in self._map
        if len(self._map) >= self.capacity:
            victim = self._list.pop_back()
            if victim is not None:
                self._map.pop(victim.key, None)
        node = self._map.get(key)
        if node is not None:
            node.val = val
            self._list.unlink(node)
            self._list.push_front(node)
            return
        fresh = Node(key, val)
        self._map[key] = fresh
        self._list.push_front(fresh)

    def keys_mru_to_lru(self) -> list[str]:
        out: list[str] = []
        cur = self._list.head
        while cur is not None:
            out.append(cur.key)
            cur = cur.next
        return out
