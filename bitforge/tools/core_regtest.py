"""Run a fresh isolated Core regtest and the Rust PQC authorization sidecar."""

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def main():
    root = Path(__file__).resolve().parents[1]
    bitcoind = shutil.which("bitcoind") or "/opt/homebrew/bin/bitcoind"
    cli = shutil.which("bitcoin-cli") or "/opt/homebrew/bin/bitcoin-cli"
    with tempfile.TemporaryDirectory(prefix="bitforge-core-") as directory:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        Path(directory,"bitcoin.conf").write_text("regtest=1\nserver=1\n[regtest]\nrpcport=%d\n" % port)
        with open(Path(directory,"process.log"),"w") as log:
            daemon = subprocess.Popen([bitcoind,"-datadir="+directory,"-networkactive=0","-listen=0","-discover=0","-dnsseed=0","-fallbackfee=0.00001"],stdout=log,stderr=log)
            try:
                ready = False
                for _ in range(100):
                    if daemon.poll() is not None:
                        raise RuntimeError(Path(directory,"process.log").read_text())
                    probe = subprocess.run([cli,"-regtest","-datadir="+directory,"getblockchaininfo"],capture_output=True)
                    if probe.returncode == 0:
                        ready = True
                        break
                    time.sleep(.1)
                if not ready:
                    raise RuntimeError("Core RPC did not become ready")
                result = subprocess.run([str(root/"target/release/bitforge"),"core-check",directory],env={**os.environ,"BITCOIN_CLI":cli},capture_output=True,text=True,check=True)
                parsed = json.loads(result.stdout)
                output = root/"results/core-regtest.json"
                output.parent.mkdir(exist_ok=True)
                output.write_text(json.dumps(parsed,indent=2)+"\n")
                print(result.stdout)
            finally:
                subprocess.run([cli,"-regtest","-datadir="+directory,"stop"],capture_output=True)
                try:
                    daemon.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    daemon.terminate()
                    daemon.wait(timeout=10)


if __name__ == "__main__":
    main()
