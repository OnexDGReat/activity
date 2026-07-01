import socket
import statistics
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta


class LogAnalyzer:
    def __init__(self,
                 brute_force_threshold=3,
                 brute_force_window_minutes=5,
                 alert_cooldown_minutes=10,
                 baseline_std_multiplier=3,
                 min_history_for_baseline=5,
                 fallback_transfer_limit_mb=500):
        
        self.brute_force_threshold = brute_force_threshold
        self.brute_force_window = timedelta(minutes=brute_force_window_minutes)
        self.alert_cooldown = timedelta(minutes=alert_cooldown_minutes)

        self.failed_attempts = defaultdict(deque)
        self.last_alert_time = {}

        self.baseline_std_multiplier = baseline_std_multiplier
        self.min_history_for_baseline = min_history_for_baseline
        self.fallback_transfer_limit_mb = fallback_transfer_limit_mb
        self.transfer_history = defaultdict(list)

        self.log_pattern = re.compile(
            r'(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+'
            r'(?P<level>\w+)\s+'
            r'User:(?P<user>\S+)\s+'
            r'(?P<rest>.+)'
        )

  
    def parse_line(self, line):
        match = self.log_pattern.match(line.strip())
        if not match:
            return None
        data = match.groupdict()
        try:
            data['timestamp'] = datetime.strptime(data['timestamp'], '%Y-%m-%d %H:%M:%S')
        except ValueError:
            return None
        return data

    
    def _check_brute_force(self, user, timestamp, rest):
        if 'login:failed' in rest:
            attempts = self.failed_attempts[user]
            attempts.append(timestamp)

            cutoff = timestamp - self.brute_force_window
            while attempts and attempts[0] < cutoff:
                attempts.popleft()

            if len(attempts) >= self.brute_force_threshold:
                last_alert = self.last_alert_time.get(user)
                if last_alert is None or (timestamp - last_alert) > self.alert_cooldown:
                    print(f"[ALERT] Possible Brute Force detected! "
                          f"User '{user}' had {len(attempts)} failed logins "
                          f"within {self.brute_force_window.seconds // 60} minutes "
                          f"(last at {timestamp}).")
                    self.last_alert_time[user] = timestamp

        elif 'login:success' in rest:
           
            if user in self.failed_attempts:
                self.failed_attempts[user].clear()

    
    def _get_threshold_for_user(self, user):
        history = self.transfer_history[user]
        if len(history) >= self.min_history_for_baseline:
            mean = statistics.mean(history)
           
            std = statistics.pstdev(history) if len(history) > 1 else 0
            return mean + self.baseline_std_multiplier * std, mean, std
        return self.fallback_transfer_limit_mb, None, None

    def _check_transfer(self, user, timestamp, rest):
        match = re.search(r'transfer:(\d+)MB', rest)
        if not match:
            return
        size_mb = int(match.group(1))

        threshold, mean, std = self._get_threshold_for_user(user)

        if size_mb > threshold:
            if mean is not None:
                print(f"[ALERT] Anomalous transfer detected! User '{user}' "
                      f"transferred {size_mb}MB, which exceeds their learned "
                      f"baseline (mean={mean:.1f}MB, std={std:.1f}MB, "
                      f"threshold={threshold:.1f}MB) at {timestamp}.")
            else:
                print(f"[ALERT] Large transfer detected! User '{user}' "
                      f"transferred {size_mb}MB, exceeding the default "
                      f"threshold of {threshold}MB (not enough history yet "
                      f"to build a personal baseline) at {timestamp}.")

        self.transfer_history[user].append(size_mb)

    
    def _check_unauthorized_access(self, level, user, timestamp, rest, raw_line):
        if level == 'ALERT' and 'unauthorized_access' in rest:
            print(f"[PREVENTION] Blocking source due to: {raw_line.strip()}")

    
    def process_line(self, raw_line):
        data = self.parse_line(raw_line)
        if not data:
            return

        user, timestamp, rest, level = data['user'], data['timestamp'], data['rest'], data['level']

        self._check_brute_force(user, timestamp, rest)
        self._check_transfer(user, timestamp, rest)
        self._check_unauthorized_access(level, user, timestamp, rest, raw_line)

   
    def analyze_file(self, file_path):
        with open(file_path, 'r') as f:
            for line in f:
                self.process_line(line)

    
    def monitor_socket(self, host='0.0.0.0', port=9999):
       
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((host, port))
            server.listen(1)
            print(f"[INFO] Listening for live log stream on {host}:{port} ...")

            while True:
                conn, addr = server.accept()
                print(f"[INFO] Connection established from {addr}")
                with conn:
                    buffer = ""
                    while True:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        buffer += chunk.decode('utf-8', errors='ignore')
                        # Process complete lines as they arrive
                        while '\n' in buffer:
                            line, buffer = buffer.split('\n', 1)
                            if line.strip():
                                self.process_line(line)
                    
                    if buffer.strip():
                        self.process_line(buffer)
                print(f"[INFO] Connection from {addr} closed.")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Simple IDPS Log Analyzer")
    parser.add_argument('--file', default='network_logs.txt',
                         help="Path to a static log file to analyze")
    parser.add_argument('--live', action='store_true',
                         help="Run in real-time mode, listening on a TCP socket")
    parser.add_argument('--port', type=int, default=9999,
                         help="Port to listen on in --live mode")
    args = parser.parse_args()

    analyzer = LogAnalyzer()

    if args.live:
        analyzer.monitor_socket(port=args.port)
    else:
        analyzer.analyze_file(args.file)
