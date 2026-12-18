"""Intrusive doubly-linked list node and pointer helpers."""

from __future__ import annotations


class Node:
    __slots__ = ("key", "val", "prev", "next")

    def __init__(self, key: str, val: object) -> None:
        self.key = key
        self.val = val
        self.prev: Node | None = None
        self.next: Node | None = None


class DoublyLinkedList:
    def __init__(self) -> None:
        self.head: Node | None = None
        self.tail: Node | None = None

    def push_front(self, node: Node) -> None:
        node.prev = None
        node.next = self.head
        if self.head is not None:
            self.head.prev = node
        self.head = node
        if self.tail is None:
            self.tail = node

    def unlink(self, node: Node) -> None:
        if node.prev is not None:
            node.prev.next = node.next
        else:
            self.head = node.next
        if node.next is not None:
            node.next.prev = node.prev
        elif self.head is not None:
            # BUG: leaves stale tail when node was both head and tail (single-item list)
            self.tail = node.prev
        node.prev = None
        node.next = None

    def pop_back(self) -> Node | None:
        node = self.tail
        if node is not None:
            self.unlink(node)
        return node
