import zlib

from crypto import handshake_initiate_parser, handshake_respond, decrypt_symmetric
from log import log_info, log_success, log_error

def handle_assembled_message(full_msg_bytes, state, session, queue_response_func, queue_encrypted_func):
    try:
        clean_msg_bytes = full_msg_bytes.rstrip(b"\x00")
        parsed = handshake_initiate_parser(clean_msg_bytes)

        if parsed and parsed.get("success"):
            agent_eph_pub_pem = parsed["agent_eph_pub_pem"]
            resp = handshake_respond(agent_eph_pub_pem, state.priv_key)

            if resp and resp.get("success"):
                session.session_key = resp["master_key"]
                while not session.pending_responses.empty():
                    session.pending_responses.get_nowait()
                queue_response_func(session, resp["message"])
                log_info("Handshake completed. Awaiting agent confirmation.")
                return True
    except (KeyError, ValueError) as e:
        log_error(f"Handshake data validation error: {e}")
    except Exception as e:
        log_error(f"Handshake processing failed: {e}")

    if not session.session_key:
        return False

    dec = decrypt_symmetric(full_msg_bytes, session.session_key)
    if not (dec and dec.get("success")):
        log_error("Message decryption failed.")
        return False

    decrypted_bytes = dec["message"]

    try:
        full_msg = zlib.decompress(decrypted_bytes).decode("utf-8", errors="replace")
    except Exception:
        full_msg = decrypted_bytes.decode("utf-8", errors="replace")

    if full_msg == "SESSION_READY":
        log_success("Agent confirmed session readiness.")
        session.command_ready.set()
        while not session.pending_responses.empty():
            session.pending_responses.get_nowait()
        return True

    while not session.pending_responses.empty():
        session.pending_responses.get_nowait()
    queue_encrypted_func(session, b"ACK")
    session.command_ready.set()
    return {"status": "success", "output": full_msg}
