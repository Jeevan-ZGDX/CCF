# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

"""Unit tests for CCF ledger filename handling."""

import ccf.ledger
import pytest


@pytest.mark.parametrize(
    "name",
    [
        "COSE_SIGNATURE_TX_TABLE_NAME",
        "InvalidRootCoseSignatureException",
        "InvalidRootException",
        "InvalidRootSignatureException",
        "SIGNATURE_TX_TABLE_NAME",
        "UntrustedNodeException",
        "WELL_KNOWN_SINGLETON_TABLE_KEY",
        "spki_from_cert",
    ],
)
def test_deprecated_signature_reexports_are_removed(name):
    assert not hasattr(ccf.ledger, name)


def test_committed_prefix_filename_range():
    """Committed-prefix names expose their closed sequence-number range."""
    assert ccf.ledger.range_from_filename("ledger_42-100.committed_prefix") == (42, 100)


def test_committed_prefix_is_not_canonical_committed_file():
    """Committed prefixes stay excluded from committed-only discovery."""
    assert not ccf.ledger.is_ledger_chunk_committed("ledger_42-100.committed_prefix")


def test_ledger_directory_ignores_committed_prefix(tmp_path):
    """Committed prefixes are never discovered as part of a ledger directory."""
    (tmp_path / "ledger_42-100.committed_prefix").write_bytes(b"")

    assert len(ccf.ledger.Ledger([str(tmp_path)])) == 0
    assert len(ccf.ledger.Ledger([str(tmp_path)], committed_only=False)) == 0
    assert (
        len(
            ccf.ledger.Ledger(
                [str(tmp_path)], committed_only=False, read_recovery_files=True
            )
        )
        == 0
    )


@pytest.mark.parametrize(
    "filename",
    [
        "ledger_0-100.committed_prefix",
        "ledger_42-41.committed_prefix",
        "ledger_42.committed_prefix",
        "ledger_ledger_42-100.committed_prefix",
        "ledger_42x-100.committed_prefix",
        "ledger_42-100.committed_prefix.recovery",
    ],
)
def test_committed_prefix_filename_rejects_invalid_ranges(filename: str):
    """Committed-prefix names must contain one valid, closed range."""
    with pytest.raises(ValueError):
        ccf.ledger.range_from_filename(filename)


def test_committed_range_filename_and_directory_ignore(tmp_path):
    """Committed-range files parse ranges cleanly and are ignored by Ledger()."""
    name = "ledger_26-28.committed_range"
    assert ccf.ledger.range_from_filename(name) == (26, 28)
    assert not ccf.ledger.is_ledger_chunk_committed(name)
    (tmp_path / name).write_bytes(b"")
    assert len(ccf.ledger.Ledger([str(tmp_path)])) == 0
    assert len(ccf.ledger.Ledger([str(tmp_path)], committed_only=False)) == 0


def _make_test_chunk(path, start_seqno: int, end_seqno: int, salt: int = 0):
    import struct

    entries = bytearray()
    positions = []
    for seqno in range(start_seqno, end_seqno + 1):
        positions.append(ccf.ledger.LEDGER_HEADER_SIZE + len(entries))
        payload = b"\x00" * ccf.ledger.MIN_ENTRY_SIZE + struct.pack(
            "<QB", seqno, (seqno ^ salt) & 0xFF
        )
        hdr_val = ccf.ledger.ENTRY_FORMAT_V1 | (len(payload) << 16)
        hdr = struct.pack("<Q", hdr_val)
        entries.extend(hdr)
        entries.extend(payload)

    pos_offset = ccf.ledger.LEDGER_HEADER_SIZE + len(entries)
    data = (
        struct.pack("<Q", pos_offset)
        + bytes(entries)
        + struct.pack(f"<{len(positions)}I", *positions)
    )
    path.write_bytes(data)
    return data


def test_reconstruct_committed_chunk_and_replace(tmp_path):
    """Reconstructing 22-28 from 22-25 + 26-28 matches canonical 22-28 and replaces 22-25."""
    import hashlib

    expected_22_28 = _make_test_chunk(tmp_path / "expected.committed", 22, 28)
    (tmp_path / "expected.committed").unlink()

    chunk_22_25 = tmp_path / "ledger_22-25.committed"
    _make_test_chunk(chunk_22_25, 22, 25)
    chunk_26_28 = tmp_path / "ledger_26-28.committed_range"
    _make_test_chunk(chunk_26_28, 26, 28)

    out_path = tmp_path / "ledger_22-28.committed"
    expected_sha = hashlib.sha256(expected_22_28).digest()

    # Digest mismatch does not write output or remove 22-25
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        ccf.ledger.write_reconstructed_committed_chunk(
            [str(chunk_22_25), str(chunk_26_28)],
            22,
            28,
            str(out_path),
            expected_sha256=b"\x00" * 32,
            replace_paths=[str(chunk_22_25)],
        )
    assert chunk_22_25.exists()
    assert not out_path.exists()

    written = ccf.ledger.write_reconstructed_committed_chunk(
        [str(chunk_22_25), str(chunk_26_28)],
        22,
        28,
        str(out_path),
        expected_sha256=expected_sha,
        replace_paths=[str(chunk_22_25)],
    )
    assert written == expected_22_28
    assert out_path.exists()
    assert not chunk_22_25.exists()

    parsed = ccf.ledger.LedgerChunk(
        str(out_path), verification_level=ccf.ledger.VerificationLevel.OFFSETS
    )
    assert parsed.get_seqnos() == (22, 28)
    assert len(parsed) == 7

    # Conflicting overlap is rejected
    conflict_24_26 = tmp_path / "ledger_24-26.committed"
    _make_test_chunk(conflict_24_26, 24, 26, salt=1)
    with pytest.raises(ValueError, match="Conflicting entry bytes"):
        ccf.ledger.reconstruct_committed_chunk(
            [str(out_path), str(conflict_24_26)], 22, 28
        )

    # Gap is rejected
    with pytest.raises(ValueError, match="Missing seqno 27"):
        ccf.ledger.reconstruct_committed_chunk([str(conflict_24_26)], 24, 27)


@pytest.mark.parametrize(
    "filename, expected",
    [
        ("ledger_1", (1, None)),
        ("ledger_0", (0, None)),
        ("ledger_42-100", (42, 100)),
        ("ledger_42-42.committed", (42, 42)),
        ("ledger_42-100.committed.recovery", (42, 100)),
        ("ledger_42.recovery", (42, None)),
        ("/path/to/ledger_42-100.committed", (42, 100)),
    ],
)
def test_filename_range(filename: str, expected: tuple[int, int | None]):
    """Ordinary ledger chunk names expose their sequence-number range."""
    assert ccf.ledger.range_from_filename(filename) == expected


@pytest.mark.parametrize(
    "filename",
    [
        "0",
        "42-100",
        "ledger_42-41",
        "ledger_42-41.committed",
        "ledger_ledger_42-100",
        "chunk_ledger_42-100",
        "ledger_-42",
        "ledger_+42-100",
        "ledger_ 42-100",
        "ledger_4_2-100",
        "ledger_\u0664\u0662-100",
        "ledger_42-100-101",
        "ledger_42-",
        "ledger_",
        "ledger_42-100.ignored",
    ],
)
def test_filename_range_rejects_invalid_names(filename: str):
    """Ordinary ledger chunk names must contain ASCII decimal, ordered seqnos."""
    with pytest.raises(ValueError):
        ccf.ledger.range_from_filename(filename)


@pytest.mark.parametrize(
    "filename, expected",
    [
        ("snapshot_10_11", (10, 11)),
        ("snapshot_10_11.committed", (10, 11)),
        ("/path/to/snapshot_10_11.committed", (10, 11)),
    ],
)
def test_snapshot_index(filename: str, expected: tuple[int, int]):
    """Snapshot names expose their seqno and evidence seqno."""
    assert ccf.ledger.snapshot_index_from_filename(filename) == expected


@pytest.mark.parametrize(
    "filename",
    [
        "10_11",
        "snapshot_-1_2",
        "snapshot_+5_6",
        "snapshot_5_ 6",
        "snapshot_\u0665_6",
        "snapshot_5_6_7",
        "snapshot_5_6.committed_7",
        "snapshot_snapshot_5_6",
        "snapshot_5",
    ],
)
def test_snapshot_index_rejects_invalid_names(filename: str):
    """Snapshot names must contain two ASCII decimal indices."""
    with pytest.raises(ValueError):
        ccf.ledger.snapshot_index_from_filename(filename)
