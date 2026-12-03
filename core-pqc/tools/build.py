"""Build a pinned Bitcoin Core tree with the in-process P2MR/PQC verifier."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
COMMIT = 'f0de87f040621468b956f01f526a43a010310501'


def run(*args, **kwargs):
    subprocess.run([str(a) for a in args], check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--workdir', type=Path, default=ROOT.parent / '.core-work')
    parser.add_argument('--jobs', type=int, default=min(os.cpu_count() or 2, 6))
    args = parser.parse_args()
    work = args.workdir.resolve()
    if work == ROOT or ROOT in work.parents:
        raise SystemExit('Use a workdir outside the repository')
    work.mkdir(parents=True, exist_ok=True)
    source, build = work / 'bitcoin', work / 'build'
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    for manifest in ['core-pqc/crypto/Cargo.toml', 'bitforge/Cargo.toml']:
        run(cargo, 'build', '--release', '--locked', '--manifest-path', ROOT / manifest)
    if not source.exists():
        run('git', 'clone', '--depth', '1', '--branch', 'v32.1', 'https://github.com/bitcoin/bitcoin.git', source)
    head = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
    if head != COMMIT:
        raise SystemExit('Core source does not match the pinned v32.1 commit')
    patch = ROOT / 'core-pqc/bitcoin-core-v32.1-p2mr-pqc.patch'
    already = subprocess.run(['git', '-C', str(source), 'apply', '--reverse', '--check', str(patch)], capture_output=True).returncode == 0
    if not already:
        run('git', '-C', source, 'apply', '--check', patch)
        run('git', '-C', source, 'apply', patch)
    run('cmake', '-S', source, '-B', build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', '-DBUILD_GUI=OFF', '-DBUILD_TESTS=ON', '-DENABLE_WALLET=OFF', '-DENABLE_IPC=OFF', '-DWITH_ZMQ=OFF', '-DPython3_EXECUTABLE=' + sys.executable, '-DP2MR_PQC_LIBRARY=' + str(ROOT / 'core-pqc/crypto/target/release/libp2mr_pqc_consensus.a'))
    run('cmake', '--build', build, '--target', 'bitcoind', 'bitcoin-cli', 'test_bitcoin', '-j', args.jobs)
    print(build / 'bin/bitcoind')


if __name__ == '__main__':
    main()
