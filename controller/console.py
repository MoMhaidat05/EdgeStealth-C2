import sys
import time
import html
from prompt_toolkit import prompt
from prompt_toolkit.shortcuts import print_formatted_text
from prompt_toolkit.formatted_text import HTML
from log import log_error, log_info

def print_banner():
    print_formatted_text(
        HTML(
            "\n"
            "<ansicyan>  _____     _            _____ _             _ _   _       ____ ____  </ansicyan>\n"
            "<ansicyan> | ____| __| | __ _  ___/ ____| |_ ___  __ _| | |_| |__   / ___|___ \\ </ansicyan>\n"
            "<ansicyan> |  _|  / _` |/ _` |/ _ \\___ \\| __/ _ \\/ _` | | __| '_ \\ | |     __) |</ansicyan>\n"
            "<ansicyan> | |___| (_| | (_| |  __/___) | ||  __/ (_| | | |_| | | || |___ / __/ </ansicyan>\n"
            "<ansicyan> |_____|\\__,_|\\__, |\\___|____/ \\__\\___|\\__,_|_|\\__|_| |_| \\____|_____|</ansicyan>\n"
            "<ansicyan>              |___/                                                   </ansicyan>\n"
            "<ansigreen> EdgeStealth-C2</ansigreen>  <ansiblue>Stealth at The Edge</ansiblue>\n"
        )
    )

def _session_label(session):
    return session.label() if hasattr(session, "label") else str(session.id)


def _html(value):
    return html.escape(str(value))


def _parse_session_key(value):
    host, sep, port = value.rpartition(":")
    if not sep or not host or not port.isdigit():
        return None
    return (host, int(port))


def _snapshot_sessions(state):
    with state.sessions_lock:
        return state.active_session_id, list(state.sessions.values())


def _get_active_session(state):
    with state.sessions_lock:
        if state.active_session_id is None:
            return None
        return state.sessions.get(state.active_session_id)


def _set_active_session(state, session_id):
    with state.sessions_lock:
        if session_id not in state.sessions:
            return None
        state.active_session_id = session_id
        return state.sessions[session_id]


def _wait_for_ready_session(state):
    while True:
        active_session_id, sessions = _snapshot_sessions(state)
        active = None
        ready = None

        for session in sessions:
            if session.id == active_session_id:
                active = session
            if ready is None and session.command_ready.is_set():
                ready = session

        if active and active.command_ready.is_set():
            return active

        if ready:
            _set_active_session(state, ready.id)
            return ready

        time.sleep(0.2)


def _print_sessions(state):
    active_session_id, sessions = _snapshot_sessions(state)
    if not sessions:
        log_info("No active sessions are currently registered.")
        return

    log_info("Registered sessions:")
    for session in sessions:
        marker = "*" if session.id == active_session_id else " "
        ready = "ready" if session.command_ready.is_set() else "busy"
        keyed = "keyed" if session.session_key else "no-key"
        print_formatted_text(
            HTML(
                f"  <ansicyan>{marker}</ansicyan> "
                f"<ansigreen>{_html(_session_label(session)):<22}</ansigreen> "
                f"<ansiyellow>{_html(session.state):<10}</ansiyellow> "
                f"{_html(ready):<6} {_html(keyed)}"
            )
        )


def _drain_outputs(state):
    _, sessions = _snapshot_sessions(state)
    for session in sessions:
        while not session.output_queue.empty():
            output = session.output_queue.get()
            print_formatted_text(
                HTML(
                    f"<ansigreen>[{_html(_session_label(session))}]</ansigreen> "
                    f"{_html(output)}"
                )
            )


def run_console(state, queue_encrypted_func):
    while True:
        session = _wait_for_ready_session(state)
        _drain_outputs(state)

        command = prompt(
            HTML(
                "\n<ansicyan>EdgeStealth-C2</ansicyan> "
                f"<ansimagenta>{_html(_session_label(session))}</ansimagenta> "
                "<ansimagenta>></ansimagenta> "
            )
        ).strip()

        if command.lower() in ["exit", "quit"]:
            sys.exit(0)
        elif command.lower() in ["sessions", "list"]:
            _print_sessions(state)
            continue
        elif command.lower().startswith("use "):
            session_id = _parse_session_key(command[4:].strip())
            if not session_id:
                log_error("Invalid session selector. Expected format: use <ip>:<port>")
                continue
            selected = _set_active_session(state, session_id)
            if not selected:
                log_error(f"Session not found: {command[4:].strip()}")
                continue
            log_info(f"Active session selected: {_session_label(selected)}")
            continue
        elif command == "":
            continue

        session = _get_active_session(state)
        if not session:
            log_error("No active session is currently selected.")
            continue

        if not session.session_key:
            log_error("The selected session has not completed key establishment.")
            continue

        session.command_ready.clear()
        queue_encrypted_func(session, command.encode("utf-8"))
