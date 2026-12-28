#!/usr/bin/env python3
import os
import errno
import pty
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from support.vectis import vectis_command

ROOT = Path(__file__).resolve().parents[3]
SECRET_MARKERS = ("VECTIS_UNSEAL_KEY=", "VECTIS_APIKEY=", "VECTIS_APIKEY_HASH=")


def init_public_keys_file(init_keys_file):
    return init_keys_file.with_name(f"{init_keys_file.stem}-pub.json")


def run_init(init_keys_file):
    env = os.environ.copy()
    env["VECTIS_INIT_KEYS_FILE"] = str(init_keys_file)
    env["VECTIS_INIT_PUBLIC_KEYS_FILE"] = str(init_public_keys_file(init_keys_file))
    return subprocess.run(
        vectis_command(["init"], env=env, quiet=True),
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def run_apikey_create(init_keys_file, unseal_key):
    env = os.environ.copy()
    env["VECTIS_INIT_KEYS_FILE"] = str(init_keys_file)
    env["VECTIS_INIT_PUBLIC_KEYS_FILE"] = str(init_public_keys_file(init_keys_file))
    env["VECTIS_UNSEAL_KEY"] = unseal_key
    return subprocess.run(
        vectis_command(["apikey", "create"], env=env, quiet=True),
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def output_value(stdout, key):
    prefix = f"{key}="
    for line in stdout.splitlines():
        if line.startswith(prefix):
            return line.removeprefix(prefix)
    raise RuntimeError(f"missing {key} in init stdout")


def test_existing_init_file_blocks_overwrite(tmpdir):
    init_keys_file = Path(tmpdir) / "existing-init.json"
    original = "existing init material\n"
    init_keys_file.write_text(original, encoding="utf-8")

    result = run_init(init_keys_file)

    require(result.returncode != 0, "init must fail when init keys file already exists")
    require(
        init_keys_file.read_text(encoding="utf-8") == original,
        "init must not overwrite an existing init keys file",
    )
    for marker in SECRET_MARKERS:
        require(marker not in result.stdout, f"init stdout must not contain {marker}")
    require(
        "refusing to overwrite existing init material" in result.stderr,
        "init error must explain that existing init material is protected",
    )


def test_custom_init_file_is_created(tmpdir):
    init_keys_file = Path(tmpdir) / "custom-init.json"
    public_keys_file = init_public_keys_file(init_keys_file)

    result = run_init(init_keys_file)

    require(result.returncode == 0, f"init must succeed for a missing custom file: {result.stderr}")
    require(init_keys_file.exists(), "init must create VECTIS_INIT_KEYS_FILE")
    require(public_keys_file.exists(), "init must create VECTIS_INIT_PUBLIC_KEYS_FILE")
    require(
        init_keys_file.stat().st_mode & 0o777 == 0o600,
        "init keys file must be created with 0600 permissions",
    )
    require(
        public_keys_file.stat().st_mode & 0o777 == 0o644,
        "init public keys file must be created with 0644 permissions",
    )
    require(f"created {init_keys_file}" in result.stdout, "init must report the custom path")
    require(
        f"VECTIS_INIT_PUBLIC_KEYS_FILE={public_keys_file}" in result.stdout,
        "init must report the custom public key path",
    )
    for marker in SECRET_MARKERS:
        require(marker in result.stdout, f"init stdout must contain {marker}")


def test_init_file_permissions_are_validated_on_load(tmpdir):
    init_keys_file = Path(tmpdir) / "load-permissions-init.json"
    init_result = run_init(init_keys_file)
    require(init_result.returncode == 0, f"init must succeed before load test: {init_result.stderr}")
    unseal_key = output_value(init_result.stdout, "VECTIS_UNSEAL_KEY")

    init_keys_file.chmod(0o644)
    result = run_apikey_create(init_keys_file, unseal_key)

    require(result.returncode != 0, "loading init state must fail for too-open init keys file")
    require(
        "init keys file permissions are too open" in result.stderr,
        "load error must explain that init keys file permissions are too open",
    )


def _hidden_prompt(env, directory, response):
    terminal = bytearray()
    prompt = b"VECTIS_UNSEAL_KEY:"
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        gate_read, gate_write = os.pipe()
        pid, master = pty.fork()
        if pid == 0:
            try:
                os.close(gate_write)
                os.read(gate_read, 1)
                os.close(gate_read)
                os.dup2(output.fileno(), 1)
                os.dup2(errors.fileno(), 2)
                os.chdir(directory)
                command = vectis_command(["apikey", "create"], env=env, quiet=True)
                os.execvpe(command[0], command, env)
            except BaseException:
                os._exit(127)
        os.close(gate_read)
        status = None

        def read_terminal(timeout):
            if select.select([master], [], [], timeout)[0]:
                try:
                    terminal.extend(os.read(master, 65536))
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise

        try:
            original = termios.tcgetattr(master)
            os.write(gate_write, b"1")
            os.close(gate_write)
            gate_write = None
            deadline = time.monotonic() + 20
            while prompt not in terminal or termios.tcgetattr(master)[3] & termios.ECHO:
                require(time.monotonic() < deadline, "hidden unseal prompt timed out")
                exited, child_status = os.waitpid(pid, os.WNOHANG)
                if exited:
                    status = child_status
                    raise RuntimeError("unseal command exited before hidden input")
                read_terminal(0.05)
            os.write(master, response)
            deadline = time.monotonic() + 20
            while status is None:
                exited, child_status = os.waitpid(pid, os.WNOHANG)
                if exited:
                    status = child_status
                    break
                require(time.monotonic() < deadline, "hidden unseal command timed out")
                read_terminal(0.05)
            read_terminal(0)
            require(termios.tcgetattr(master) == original, "hidden prompt must restore terminal configuration")
            output.seek(0)
            errors.seek(0)
            return os.waitstatus_to_exitcode(status), output.read(), errors.read(), bytes(terminal)
        finally:
            if gate_write is not None:
                os.close(gate_write)
            if status is None:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            os.close(master)


def test_hidden_unseal_prompt(tmpdir):
    directory = Path(tmpdir) / "hidden-prompt"
    directory.mkdir(mode=0o700)
    env = {name: value for name, value in os.environ.items() if not name.startswith("VECTIS_")}
    env.update({
        "VECTIS_BIN": os.environ.get("VECTIS_BIN", str(ROOT / "target/debug/vectis")),
        "VECTIS_MODE": "dev",
        "VECTIS_INIT_KEYS_FILE": str(directory / "init.json"),
        "VECTIS_INIT_PUBLIC_KEYS_FILE": str(directory / "init_pub.json"),
        "VECTIS_CONFIG_PATH": str(directory / "config.json"),
        "VECTIS_LOG_TARGET": "file",
        "VECTIS_LOG_DIR": str(directory / "logs"),
    })
    result = subprocess.run(vectis_command(["init"], env=env, quiet=True), cwd=directory,
                            env=env, capture_output=True, text=True, check=False, timeout=30)
    require(result.returncode == 0, "could not create isolated hidden-prompt fixture")
    key = output_value(result.stdout, "VECTIS_UNSEAL_KEY").encode()
    invalid = b"unseal-invalid-canary"
    wrong = b"f" * 64
    for label, response, success in [
        ("valid", key + b"\n", True),
        ("whitespace", b"  " + key + b"  \n", True),
        ("empty", b"\n", False),
        ("invalid", invalid + b"\n", False),
        ("wrong", wrong + b"\n", False),
        ("eof", b"\x04", False),
        ("interrupt", invalid + b"\x03", False),
    ]:
        print(f"- hidden unseal {label}", flush=True)
        code, output, errors, terminal = _hidden_prompt(env, directory, response)
        require((code == 0) == success, f"unexpected hidden prompt outcome: {label}")
        if label == "interrupt":
            require(code == -signal.SIGINT, "Ctrl-C must retain SIGINT termination")
        if not success:
            require(not output, "failed unseal must not produce stdout")
        for secret in (key, invalid, wrong):
            require(secret not in output + errors + terminal, "unseal input leaked into command output or echo")

    source_file = directory / "key.txt"
    source_file.write_bytes(key + b"\n")
    source_file.chmod(0o600)
    for label, extra, success in [
        ("process", {"VECTIS_UNSEAL_KEY": key.decode()}, True),
        ("file", {"VECTIS_UNSEAL_KEY_FILE": str(source_file)}, True),
        ("process-before-file", {"VECTIS_UNSEAL_KEY": key.decode(),
                                 "VECTIS_UNSEAL_KEY_FILE": str(directory / "missing-key")}, True),
        ("invalid-process", {"VECTIS_UNSEAL_KEY": invalid.decode(),
                             "VECTIS_UNSEAL_KEY_FILE": str(source_file)}, False),
        ("no-terminal", {}, False),
    ]:
        child = dict(env, **extra)
        result = subprocess.run(vectis_command(["apikey", "create"], env=child, quiet=True),
                                cwd=directory, env=child, stdin=subprocess.DEVNULL,
                                capture_output=True, start_new_session=True, timeout=20)
        require((result.returncode == 0) == success, f"unexpected noninteractive unseal outcome: {label}")
        require(b"VECTIS_UNSEAL_KEY:" not in result.stdout + result.stderr, "source selection must not fall back to a prompt")
        for secret in (key, invalid, wrong):
            require(secret not in result.stdout + result.stderr, "unseal source leaked into output")
    for log in (directory / "logs").glob("*"):
        if log.is_file():
            for secret in (key, invalid, wrong):
                require(secret not in log.read_bytes(), "unseal input leaked into logs")
    return 12


def main():
    with tempfile.TemporaryDirectory() as tmpdir:
        test_existing_init_file_blocks_overwrite(tmpdir)
        test_custom_init_file_is_created(tmpdir)
        test_init_file_permissions_are_validated_on_load(tmpdir)
        prompt_cases = test_hidden_unseal_prompt(tmpdir)

    print("CLI init: OK")
    print(f"SUMMARY cli_init passed={4 + prompt_cases} failed=0")


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        print(f"ERROR: {err}")
        raise SystemExit(1)
