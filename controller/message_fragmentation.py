import secrets
import struct
import hmac
import hashlib
import random
import os

SHARED_SECRET = b"UDB33_s3cr3t_k3y_2026!"

TYPE_HEARTBEAT = 0x02
TYPE_POLL = 0x03


def _derive_mask(nonce_byte):
    """2-byte XOR mask from HMAC(secret, nonce). Used to hide session/index/total per packet."""
    h = hmac.new(SHARED_SECRET, bytes([nonce_byte]), hashlib.sha256).digest()
    return struct.unpack('!H', h[:2])[0]


def _compute_auth(nonce_byte, session_id, index, total, data):
    """1-byte HMAC tag covering all header fields + payload data."""
    msg = struct.pack('!BHHH', nonce_byte, session_id, index, total) + data
    h = hmac.new(SHARED_SECRET, msg, hashlib.sha256).digest()
    return h[0]


def _compute_marker_auth(nonce_byte, marker_type):
    msg = struct.pack('!BB', nonce_byte, marker_type)
    h = hmac.new(SHARED_SECRET, msg, hashlib.sha256).digest()
    return h[0]


def fragment_message(message_bytes, chunk_size, size_jitter=3):
    """
    Header layout: [Nonce(1)][Auth(1)][XOR'd SID(2)][XOR'd Idx(2)][XOR'd Total(2)] + data
    Jitter varies chunk sizes so packet lengths aren't uniform on the wire.
    """
    session_id = secrets.randbelow(65536)

    header_size = 8
    data_per_chunk = chunk_size - header_size

    if data_per_chunk <= 0:
        data_per_chunk = 1

    max_jitter = min(size_jitter, data_per_chunk - 1)
    if max_jitter < 0:
        max_jitter = 0

    parts = []
    offset = 0
    while offset < len(message_bytes):
        jit = random.randint(0, max_jitter)
        actual_size = data_per_chunk - jit
        end = min(offset + actual_size, len(message_bytes))
        parts.append(message_bytes[offset:end])
        offset = end

    total = len(parts)
    chunks = []

    for i, part in enumerate(parts):
        nonce = secrets.randbelow(256)
        mask = _derive_mask(nonce)
        xored_session = session_id ^ mask
        xored_index = i ^ mask
        xored_total = total ^ mask

        auth = _compute_auth(nonce, session_id, i, total, part)
        header = struct.pack('!BBHHH', nonce, auth, xored_session, xored_index, xored_total)
        chunks.append(header + part)

    return session_id, chunks


def verify_and_unpack(raw_packet_bytes):
    """Returns (session_id, index, total, data) or None if auth fails."""
    if len(raw_packet_bytes) < 9:
        return None

    nonce, auth_received, xored_session, xored_index, xored_total = struct.unpack(
        '!BBHHH', raw_packet_bytes[:8]
    )

    mask = _derive_mask(nonce)
    session_id = xored_session ^ mask
    index = xored_index ^ mask
    total = xored_total ^ mask

    chunk_data = raw_packet_bytes[8:]

    expected_auth = _compute_auth(nonce, session_id, index, total, chunk_data)
    if not hmac.compare_digest(bytes([auth_received]), bytes([expected_auth])):
        return None

    return session_id, index, total, chunk_data


def build_marker_packet(marker_type):
    """3-byte authenticated marker — tiny enough that CVC turns it into a short domain."""
    nonce = secrets.randbelow(256)
    auth = _compute_marker_auth(nonce, marker_type)
    return struct.pack('!BBB', nonce, auth, marker_type)


def verify_marker(raw_bytes):
    if len(raw_bytes) != 3:
        return None

    nonce, auth_received, marker_type = struct.unpack('!BBB', raw_bytes)

    if marker_type not in (TYPE_HEARTBEAT, TYPE_POLL):
        return None

    expected_auth = _compute_marker_auth(nonce, marker_type)
    if not hmac.compare_digest(bytes([auth_received]), bytes([expected_auth])):
        return None

    return marker_type
