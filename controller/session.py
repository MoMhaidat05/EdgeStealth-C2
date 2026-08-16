
import threading
import queue
from reassembly import ReassemblyBuffer
import time


class Session:
    def __init__(self, session_id=None):
        self.id = session_id
        self.ip = None
        self.port = None
        if session_id:
            self.ip = session_id
        self.session_key = None
        self.output_queue = queue.Queue()
        self.pending_responses = queue.Queue()
        self.buffer = ReassemblyBuffer()
        self.command_ready =  threading.Event()
        self.last_received_time = None
        self.state = "ACTIVE"

    def label(self):
        if self.ip is None or self.port is None:
            return "unknown"
        return f"{self.ip}:{self.port}"

    def touch(self):
        self.last_received_time = time.time()
        self.set_active()

    def rotate_port(self, port):
        self.port = port
        self.id = self.ip

    def set_active(self):
        self.state = "ACTIVE"

    def set_inactive(self):
        self.state = "OFFLINE"
