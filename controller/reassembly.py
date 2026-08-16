import time
from collections import deque
import threading

def check_missing_packets(packets, total):
    missing_packets = []
    for i in range(0, total):
        if i not in packets:
            missing_packets.append(i)
    return missing_packets if len(missing_packets) > 0 else None

class ReassemblyBuffer:
    def __init__(self):
        self.received_chunks = {}
        self.seen_sessions = deque(maxlen=512)
        self.last_received_time = None
        self.resends_requests = 0
        self.lock = threading.Lock()
        
    def add_chunk(self, session_id, index, total, chunk_data):
        with self.lock:
            # check if this chunk was processed before
            if session_id in self.seen_sessions and session_id not in self.received_chunks:
                return False
            
            # new message that has no chunks before in the dictionary (first chunk of the message)
            if session_id not in self.received_chunks:
                self.received_chunks[session_id] = {"total": total, "chunks": {}}

            buffer = self.received_chunks[session_id]
            
            # ignore the chunk because we already have it
            if index in buffer["chunks"]:
                return False
                
            buffer["chunks"][index] = chunk_data
            self.last_received_time = time.time()

            return len(buffer["chunks"]) == buffer["total"]
    
    def pop_complete(self, session_id):
        with self.lock:
            # we don't have anything related to this session id
            if session_id not in self.received_chunks:
                return None
                
            buffer = self.received_chunks[session_id]
            full_msg_bytes = b"".join(
                buffer["chunks"][i] for i in sorted(buffer["chunks"])
            )

            self.seen_sessions.append(session_id)
            self.received_chunks.pop(session_id, None)
            self.last_received_time = None
            self.resends_requests = 0

            return full_msg_bytes