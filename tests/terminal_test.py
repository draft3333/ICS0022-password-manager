"""Linux PTY integration check using dummy secrets only; no real clipboard access."""
import json
import os
import pathlib
import pty
import select
import subprocess
import sys
import tempfile
import time


class Terminal:
    def __init__(self, binary, directory):
        self.master, slave = pty.openpty()
        self.process = subprocess.Popen([binary, "--data-dir", "data"], cwd=directory,
                                        stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        os.close(slave)
        self.pending = b""
        self.output = b""

    def expect(self, text):
        wanted = text.encode()
        deadline = time.monotonic() + 15
        while wanted not in self.pending:
            if time.monotonic() > deadline:
                raise AssertionError("Expected terminal prompt was not received")
            if select.select([self.master], [], [], 0.1)[0]:
                chunk = os.read(self.master, 65536)
                if not chunk:
                    raise AssertionError("Unexpected terminal closure")
                self.pending += chunk
                self.output += chunk
        self.pending = self.pending.split(wanted, 1)[1]

    def answer(self, prompt, value):
        self.expect(prompt)
        time.sleep(0.05)  # Prompt precedes the terminal echo-mode change.
        os.write(self.master, value.encode() + b"\n")

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
        self.process.wait(timeout=5)
        os.close(self.master)


def main():
    binary = str(pathlib.Path(sys.argv[1]).resolve())
    password = "test master only 2026!"
    wrong = "wrong dummy master 2026!"
    credential = "private credential only!"
    with tempfile.TemporaryDirectory(prefix="spm-terminal-") as directory:
        terminal = Terminal(binary, directory)
        try:
            terminal.answer("Choose: ", "1")
            terminal.answer("Account name: ", "tester")
            terminal.answer("New master password: ", password)
            terminal.answer("Repeat master password: ", password)
            terminal.expect("Vault created.")
            terminal.answer("Choose: ", "2")
            terminal.answer("Account name: ", "tester")
            terminal.answer("Master password: ", password)
            terminal.answer("Choose: ", "2")
            terminal.answer("Master password: ", password)
            terminal.answer("Service: ", "dummy-service")
            terminal.answer("Login: ", "dummy-login")
            terminal.answer("Credential password: ", credential)
            terminal.expect("Credential saved.")
            terminal.answer("Choose: ", "2")
            terminal.answer("Master password: ", wrong)
            terminal.expect("Authentication failed")
            terminal.answer("Choose: ", "0")
            terminal.expect("Vault locked.")
            terminal.answer("Choose: ", "2")
            terminal.answer("Account name: ", "tester")
            terminal.answer("Master password: ", password)
            terminal.expect("Authentication temporarily unavailable")
        finally:
            terminal.close()
        # Restart immediately: an on-disk cooldown must remain enforced.
        restarted = Terminal(binary, directory)
        try:
            restarted.answer("Choose: ", "2")
            restarted.answer("Account name: ", "tester")
            restarted.answer("Master password: ", password)
            restarted.expect("Authentication temporarily unavailable")
            time.sleep(2.1)
            restarted.answer("Choose: ", "2")
            restarted.answer("Account name: ", "tester")
            restarted.answer("Master password: ", password)
            restarted.answer("Choose: ", "1")
            restarted.expect("dummy-service - dummy-login")
            restarted.answer("Choose: ", "0")
            restarted.answer("Choose: ", "0")
            restarted.answer("Type EXIT to confirm: ", "EXIT")
            assert restarted.process.wait(timeout=5) == 0
        finally:
            restarted.close()
        audit = (pathlib.Path(directory) / "data/audit.log").read_text()
        events = [json.loads(line) for line in audit.splitlines()]
        assert all(set(event) == {"timestamp_unix", "event"} for event in events)
        assert any(event["event"] == "reauthentication_failed" for event in events)
        assert any(event["event"] == "authentication_throttled" for event in events)
        for secret in (password, wrong, credential):
            assert secret.encode() not in terminal.output + restarted.output
            assert secret not in audit
        assert "dummy-service" not in audit and "dummy-login" not in audit
    print("PTY authentication, restart cooldown, JSON audit and secret-output checks passed.")


if __name__ == "__main__":
    main()
