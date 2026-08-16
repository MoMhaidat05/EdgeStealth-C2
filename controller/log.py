from prompt_toolkit.shortcuts import print_formatted_text
from prompt_toolkit.formatted_text import HTML
from datetime import datetime
import html as html_escape

def _safe_log(level, marker, color, msg):
    timestamp = datetime.now().strftime("%H:%M:%S")
    prefix = f"<{color}>[{timestamp}] {marker} {level:<7}</{color}>"
    msg_text = str(msg)
    if '<ansi' in msg_text or '</ansi' in msg_text:
        print_formatted_text(HTML(f"{prefix} {msg_text}"))
    else:
        print_formatted_text(HTML(f"{prefix} {html_escape.escape(msg_text)}"))

def log_info(msg): _safe_log("INFO", "[*]", "ansicyan", msg)
def log_error(msg): _safe_log("ERROR", "[-]", "ansired", msg)
def log_success(msg): _safe_log("SUCCESS", "[+]", "ansigreen", msg)
def log_warn(msg): _safe_log("WARN", "[!]", "ansiyellow", msg)
