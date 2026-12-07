"""Packed uint64 bitset utilities for fast rule coverage evaluation."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from numpy.typing import NDArray

from sieve_filter_generator.sieve.ast import SieveTest

Bitset = NDArray[np.uint64]


def num_words(n_bits: int) -> int:
    """Return the number of uint64 words needed to store *n_bits*."""
    return (n_bits + 63) // 64


def empty_bitset(n_bits: int) -> Bitset:
    """Return an all-zero uint64 bitset for *n_bits*."""
    return np.zeros(num_words(n_bits), dtype=np.uint64)


def bits_from_indices(
    indices: frozenset[int] | set[int], n_bits: int
) -> Bitset:
    """Pack integer indices into a uint64 bitset."""
    arr = np.zeros(num_words(n_bits) * 64, dtype=np.uint8)
    if indices:
        valid = [idx for idx in indices if 0 <= idx < n_bits]
        if valid:
            arr[valid] = 1
    packed = np.packbits(arr, bitorder="little")
    return packed.view(np.uint64)


def bitset_popcount(bits: Bitset) -> int:
    """Return the number of set bits in *bits*."""
    if bits.size == 0:
        return 0
    return int(np.bitwise_count(bits).sum())


def indices_from_bits(bits: Bitset, n_bits: int) -> tuple[int, ...]:
    """Unpack set bit positions up to *n_bits*."""
    if bits.size == 0 or n_bits == 0:
        return ()
    unpacked = np.unpackbits(bits.view(np.uint8), bitorder="little")[:n_bits]
    return tuple(int(i) for i in np.flatnonzero(unpacked))


@dataclass(frozen=True, slots=True)
class CandidateRule:
    """A candidate Sieve rule (atomic or compound) with packed bitsets."""

    rule_id: str
    category: str
    description: str
    test: SieveTest
    spam_bits: Bitset
    ham_bits: Bitset
    spam_count: int
    ham_count: int
    complexity_cost: float
    depth: int = 1
    is_custom: bool = False
