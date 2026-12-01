"""Phase-owned SSH forwarding and trust for the existing update sequence."""

from contextlib import contextmanager
from dataclasses import dataclass, field
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import threading
import time

from .firmware import FirmwareError, regular_file
from .host import run_tool
from .diagnostics import tool_error
from .ssh import SSHConnection, SSHError, HostIdentityError, _invoking_user, supplementary_groups
from .wireless_image import facts, pipe_tool, public_identity
from .source_profiles import (UPDATE_EXECUTABLES, HostKeyPolicy, describe_mismatch, matching_profiles,
                              target_profile)


DEFAULT_HOST = "Bticino-Classe100X.local"


@dataclass
class Credentials:
    user: str
    key: Path | None = None
    password: str | None = field(default=None, repr=False)

    def __post_init__(self):
        connection = SSHConnection(self.user, key=self.key, password=self.password)
        self.key = connection.key

    def connection(self, host, key, **kwargs):
        return SSHConnection(self.user, key=self.key, password=self.password,
                             host=host, host_key=key, **kwargs)

    def public_keys(self):
        c = self.connection("127.0.0.1", None)
        privileges = {}
        if os.geteuid() == 0:
            privileges = dict(user=c.uid, group=c.gid, extra_groups=supplementary_groups(c._account.pw_name, c.gid))
        expected = None
        if self.key is not None:
            sidecar = Path(str(self.key) + ".pub")
            if sidecar.is_file():
                with regular_file(sidecar) as stream:
                    expected = public_identity(stream.read(16385))
            try:
                data = pipe_tool(["/usr/bin/ssh-keygen", "-y", "-P", "", "-f", str(self.key)],
                                 env=c._environment(), **privileges)
            except FirmwareError:
                if expected is None:
                    raise FirmwareError("Encrypted destination keys need their matching .pub file and an unlocked agent") from None
            else:
                actual = public_identity(data)
                if expected is not None and expected != actual:
                    raise FirmwareError("SSH public sidecar differs from the selected private key")
                return {actual}
        data = pipe_tool(["/usr/bin/ssh-add", "-L"], env=c._environment(), **privileges)
        result = set()
        for line in data.splitlines():
            if line.startswith((b"ssh-rsa ", b"ecdsa-sha2-nistp256 ")):
                result.add(public_identity(line))
        if self.key is not None:
            if expected not in result:
                raise FirmwareError("Destination key is not unlocked in the SSH agent")
            return {expected}
        return result


def resolve(host):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", host):
        raise SSHError("--host requires a DNS/mDNS hostname or IPv4 address")
    # Bound OS DNS/mDNS resolution too, not only the subsequent TCP connection.
    code = "import socket,sys; print('\\n'.join(sorted({x[4][0] for x in socket.getaddrinfo(sys.argv[1],22,socket.AF_INET,socket.SOCK_STREAM)})))"
    try:
        addresses = pipe_tool([sys.executable, "-I", "-c", code, host]).decode().splitlines()
    except FirmwareError as exc:
        raise SSHError("Wireless hostname resolution failed") from exc
    if len(addresses) != 1:
        raise HostIdentityError("Wireless target must resolve to one unambiguous IPv4 address")
    socket.inet_aton(addresses[0])
    return addresses[0]


def scan_keys(address):
    try:
        _, out, _ = run_tool(["/usr/bin/ssh-keyscan", "-T", "3", "-t", "ecdsa,rsa", address], timeout=5, limit=16384)
    except FirmwareError as exc:
        raise SSHError("SSH server key scan did not complete") from exc
    keys = set()
    for line in out.splitlines():
        fields = line.split()
        if len(fields) == 3 and not line.startswith(b"#"):
            keys.add(public_identity(b" ".join(fields[1:])))
    if not keys:
        raise SSHError("SSH server is not ready")
    return keys


def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key.split()[1])).digest()).decode().rstrip("=")


class Trust:
    """One owner-selected endpoint, locked throughout preflight/flash."""
    def __init__(self, host, *, parent=None):
        self.account = _invoking_user()
        self.host = host.lower().rstrip(".")
        self.parent = Path(parent) if parent else Path(self.account.pw_dir) / "Library/Application Support/C100X/trust"
        self.name = hashlib.sha256(self.host.encode()).hexdigest()
        self.path = self.parent / (self.name + ".json")
        self.lock = None

    def __enter__(self):
        missing = []
        directory = self.parent
        while not directory.exists():
            missing.append(directory)
            directory = directory.parent
        for directory in reversed(missing):
            directory.mkdir(mode=0o700)
            if os.geteuid() == 0:
                os.chown(directory, self.account.pw_uid, self.account.pw_gid)
        if self.parent.is_symlink() or self.path.is_symlink():
            raise SSHError("SSH trust paths must not be symlinks")
        if os.geteuid() == 0:
            os.chown(self.parent, self.account.pw_uid, self.account.pw_gid)
        os.chmod(self.parent, 0o700)
        fd = os.open(self.parent / (self.name + ".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        self.lock = os.fdopen(fd, "r+")
        if os.geteuid() == 0:
            os.fchown(fd, self.account.pw_uid, self.account.pw_gid)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.lock.close()
            raise SSHError("Another operation owns this wireless target") from None
        return self

    def __exit__(self, *exc):
        if self.lock:
            self.lock.close()

    def known(self, address):
        if self.path.exists():
            with regular_file(self.path) as stream:
                record = json.loads(stream.read(16385))
            if record.get("host") != self.host:
                raise HostIdentityError("Invalid saved target identity")
            return {public_identity(record["key"].encode())}
        known = Path(self.account.pw_dir) / ".ssh/known_hosts"
        result = set()
        if known.is_file():
            # A locator's established identity wins over incidental IP trust.
            # DHCP can assign an address previously used by another trusted host.
            for host in dict.fromkeys((self.host, address)):
                _, out, _ = run_tool(["/usr/bin/ssh-keygen", "-F", host, "-f", str(known)], timeout=5, limit=65536)
                for line in out.splitlines():
                    fields = line.split()
                    if fields and fields[0].startswith(b"@"):
                        raise HostIdentityError("Marked SSH trust entries require explicit investigation")
                    if len(fields) >= 3 and not line.startswith(b"#"):
                        entry = b" ".join(fields[1:3])
                        try:
                            result.add(public_identity(entry))
                        except FirmwareError:
                            # Another host's ed25519 (or malformed) entry is still an
                            # established identity, one that stock Dropbear never presents:
                            # keep it so enrollment reports a changed identity, not a key format.
                            result.add(entry.decode("ascii", "replace"))
                if result:
                    return result
        return result

    def enroll(self, address, confirm):
        known, observed = self.known(address), scan_keys(address)
        if known:
            matches = known & observed
            if not matches:
                raise HostIdentityError("SSH identity changed; saved trust was not replaced")
            key = sorted(matches)[0]
        else:
            key = sorted(observed)[0]
            if not confirm(self.host, fingerprint(key)):
                raise HostIdentityError("Initial SSH fingerprint was not approved")
        return key

    def save(self, key):
        key = public_identity(key.encode())
        temporary = self.path.with_suffix(".new")
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                if os.geteuid() == 0:
                    os.fchown(stream.fileno(), self.account.pw_uid, self.account.pw_gid)
                json.dump({"host": self.host, "key": key}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(self.path)
        finally:
            temporary.unlink(missing_ok=True)


class Tunnel(SSHConnection):
    def __init__(self, credentials, host, key):
        super().__init__(credentials.user, key=credentials.key, password=credentials.password, host=host, host_key=key)
        self.process = None
        self.thread = None
        self.error = None
        self.ports = []
        self.stopping = threading.Event()

    def _command(self, command, known_hosts, timeout):
        args = super()._command(command, known_hosts, min(timeout, 10))[:-1]
        extra = ["-N", "-o", "ControlMaster=yes", "-o", f'ControlPath="{self._directory / "m"}"',
                 "-o", "ClearAllForwardings=no", "-o", "ExitOnForwardFailure=yes",
                 "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3"]
        for local, remote in zip(self.ports, (20000, 21, 11111)):
            extra += ["-L", f"127.0.0.1:{local}:127.0.0.1:{remote}"]
        return [args[0], *extra, *args[1:]]

    def _started(self, process):
        self.process = process
        if self.stopping.is_set():
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def start(self):
        self.open()
        sockets = []
        try:
            for _ in range(3):
                s = socket.socket()
                sockets.append(s)
                s.bind(("127.0.0.1", 0))
                self.ports.append(s.getsockname()[1])
        finally:
            for s in sockets:
                s.close()
        def worker():
            try:
                self.run("", timeout=86400)
            except BaseException as exc:
                self.error = exc
        self.thread = threading.Thread(target=worker, name="c100x-ssh-forward", daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 12
        last_error = None
        while time.monotonic() < deadline:
            self.check()
            if (self._directory / "m").exists():
                try:
                    result = subprocess.run(["/usr/bin/ssh", "-F", "/dev/null", "-S", str(self._directory / "m"),
                                             "-O", "check", self.host], capture_output=True, timeout=2)
                except subprocess.TimeoutExpired as exc:
                    last_error = exc
                else:
                    if result.returncode == 0:
                        self.check()
                        return
                    last_error = tool_error(SSHError("SSH control readiness check failed"),
                                            "ssh", result.returncode, result.stderr)
            time.sleep(0.05)
        # A worker failure arriving during the last control probe stays fatal.
        self.check()
        raise SSHError("Authenticated SSH forwarding did not become ready") from last_error

    def check(self):
        if self.error is not None:
            raise self.error
        if self.thread is not None and not self.thread.is_alive():
            raise SSHError("SSH forward exited")

    def close(self):
        self.stopping.set()
        if self.process is not None and self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        stuck = False
        if self.thread is not None and self.thread.is_alive():
            self.thread.join(5)
            stuck = self.thread.is_alive()
        # Discard the password, its broker socket and the private workspace even when
        # the forward thread is stuck: a live broker would keep answering askpass.
        try:
            super().close()
        except SSHError as exc:
            if stuck:
                raise SSHError("SSH forward did not terminate") from exc
            raise
        if stuck:
            raise SSHError("SSH forward did not terminate")


def installer_check():
    # Constant read-only program. Manager presence alone is not an active install.
    return """set -eu
test "$(id -u)" = 0
for f in /home/bticino/cfg/extra/UPGRADE.fwz /home/bticino/cfg/extra/FW/UPGRADE.fwz; do
    if test -e "$f"; then echo 'Staged manufacturer package exists' >&2; exit 1; fi
done
if test -e /home/bticino/cfg/extra/update_flags; then
    test -d /home/bticino/cfg/extra/update_flags
    test -z "$(ls -A /home/bticino/cfg/extra/update_flags)" || {
        echo 'Manufacturer update metadata requires investigation' >&2; exit 1;
    }
fi
for p in /proc/[0-9]*/comm; do
    test -r "$p" || continue
    name=$(cat "$p" 2>/dev/null) || continue
    case "$name" in dedrifupdater*|dedrifu.sh*) echo 'Manufacturer installer is active' >&2; exit 1;; esac
done
echo READY
"""


@contextmanager
def interruptible():
    def stop(signum, frame):
        raise KeyboardInterrupt
    previous = {}
    try:
        for sig in (signal.SIGHUP, signal.SIGTERM):
            previous[sig] = signal.signal(sig, stop)
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


class Wireless:
    strict = True
    in_recovery = False

    def __init__(self, host, existing, destination, image, trust, *, confirm,
                 accept_regenerated_key=False, in_recovery=False):
        self.host, self.existing, self.destination = host, existing, destination
        self.image, self.trust, self.confirm = image, trust, confirm
        self.phase = 0
        self.tunnel = None
        self.connection = None
        self.old_key = None
        self.previous_key = None
        self.ip = None
        self.reconnecting = False
        self.final_verified = False
        self.host_keys = []
        # Source profiles whose executables matched in the source MAIN.
        self.source_candidates = ()
        # A regenerated source host key is accepted once, in the first normal reboot only.
        self.rotation_accepted = False
        # The owner accepted, up front, that such a regenerated key cannot be verified.
        self.accept_regenerated_key = accept_regenerated_key
        # True when the intercom already runs the recovery installed from this image.
        self.in_recovery = in_recovery
        account = _invoking_user()
        self.uid, self.gid = account.pw_uid, account.pw_gid

    def __enter__(self):
        try:
            self.ip = resolve(self.host)
            if self.in_recovery:
                self._enter_recovery()
                return self
            self.old_key = self.trust.enroll(self.ip, self.confirm)
            self._connect()
            self.preflight()
            if self.ephemeral_source:
                if not self.accept_regenerated_key:
                    raise SSHError(
                        "The running firmware regenerates its SSH host key at every normal boot, so the "
                        "key seen after the reboot cannot be verified. Nothing was written. Pass "
                        "--accept-regenerated-host-key to accept this; prefer --ssh-key over --ssh-password.")
                # A key that is regenerated at every boot is not a stable identity: never saved.
            else:
                self.trust.save(self.old_key)
            return self
        except BaseException as error:
            self.__exit__(type(error), error, error.__traceback__)
            raise

    def __exit__(self, exc_type, error, traceback):
        try:
            self.close(error=error)
        finally:
            self.existing.password = self.destination.password = None

    def _connect(self):
        key = self.old_key if self.phase < 2 else self.image.host_key
        credentials = self.existing if self.phase < 2 else self.destination
        observed = scan_keys(self.ip)
        if key not in observed:
            if self.reconnecting and self.previous_key in observed:
                raise SSHError("Previous environment still responds; waiting for the planned reboot")
            key = self._accept_regenerated_key(observed)
        self.tunnel = Tunnel(credentials, self.ip, key)
        try:
            self.tunnel.start()
            self.connection = credentials.connection(self.ip, key)
            self.connection.open()
            self.run("test \"$(id -u)\" = 0", timeout=10)
        except BaseException as error:
            self.close(error=error)
            raise
        self.host_keys.append({"phase": self.phase, "fingerprint": fingerprint(key), "status": "verified"})

    @property
    def ephemeral_source(self):
        """True when every matched source profile regenerates its SSH host key at each normal boot.

        An empty or mixed match is not ephemeral, so strict continuity applies.
        """
        return bool(self.source_candidates) and all(
            profile.host_key_policy is HostKeyPolicy.EPHEMERAL_ON_NORMAL_REBOOT
            for profile in self.source_candidates)

    def _accept_regenerated_key(self, observed):
        """Accept the regenerated host key of an ephemeral source MAIN, once, when the owner opted in.

        Nothing stable exists to compare the key with, so the protection is structural: only in the
        normal reboot that follows the recovery transfer, only after the previous key stopped
        answering, only once and only with the explicit opt-in. Every other unexpected identity is
        fatal, as before.
        """
        if not (self.phase == 1 and self.reconnecting and self.ephemeral_source
                and self.accept_regenerated_key and not self.rotation_accepted):
            raise HostIdentityError("Unexpected SSH identity during phase transition")
        key = sorted(observed)[0]
        self.host_keys.append({"phase": self.phase, "fingerprint": fingerprint(key),
                               "previous_fingerprint": fingerprint(self.old_key),
                               "status": "regenerated_key_accepted"})
        self.rotation_accepted = True
        self.old_key = key
        return key

    def endpoints(self):
        if self.tunnel is None:
            if not self.reconnecting:
                raise SSHError("No authenticated SSH tunnel")
            self.ip = resolve(self.host)
            self._connect()
        try:
            self.tunnel.check()
        except HostIdentityError:
            raise
        except SSHError:
            if self.reconnecting:
                self.close()
            raise
        return ("127.0.0.1", *self.tunnel.ports)

    def run(self, command, **kwargs):
        if self.connection is None:
            raise SSHError("Administrative SSH is not connected")
        return self.connection.run(command, **kwargs)

    def preflight(self):
        if self.run(installer_check()) != b"READY\n":
            raise SSHError("Manufacturer installation check failed")
        paths = list(UPDATE_EXECUTABLES)
        result = self.run("sha256sum " + " ".join(paths)).decode().splitlines()
        if len(result) != len(paths) or any(not line.split() for line in result):
            raise SSHError("Installed update executable check returned an unexpected result")
        observed = {path: line.split()[0] for path, line in zip(paths, result)}
        if self.phase < 2:
            # The running environment is the source MAIN (before and after the first
            # normal reboot): its executables must equal a supported source profile,
            # and the same profile must still match after that reboot.
            candidates = matching_profiles(observed)
            if self.phase == 1 and self.source_candidates:
                kept = {profile.version for profile in self.source_candidates}
                candidates = tuple(profile for profile in candidates if profile.version in kept)
            if not candidates:
                raise SSHError("Installed update executables match no supported source "
                               "firmware profile; " + describe_mismatch(observed))
            self.source_candidates = candidates
        elif observed != dict(target_profile().executable_sha256):
            # Recovery and the final MAIN always carry the target executables.
            raise SSHError("Installed update executables differ from the target profile; "
                           + describe_mismatch(observed, (target_profile(),)))
        # Existing-main SSH eligibility is demonstrated by administrative access
        # and reconnecting with the same key after the planned normal reboot.
        # Its init script, configuration formatting and key pathname may differ.

    def _enter_recovery(self):
        """Connect to a recovery that was installed from this image and is already running.

        Its host key and login are the ones the image carries, so they are verified against the image
        itself. Nothing is enrolled and nothing is saved until the final verification.
        """
        if self.image.host_key not in scan_keys(self.ip):
            raise HostIdentityError(
                "The running system does not present the SSH host key of this firmware image, so it is "
                "not a recovery installed from it. Nothing was written.")
        self.phase = 2
        self._connect()
        self.preflight()

    def resume_after_recovery(self):
        """Continue an update interrupted after the recovery transfer and before the main kernel clear.

        The source MAIN just entered is the one that follows the recovery transfer, so the next
        planned reboot is the one into recovery, and no further host key regeneration is accepted.
        """
        if (self.phase != 0 or self.reconnecting or self.connection is None
                or not self.source_candidates):
            raise SSHError("Resuming needs a freshly entered source MAIN that matched a supported profile")
        self.phase = 1
        self.rotation_accepted = True

    def rebooting(self, status):
        expected = (4, 1, 4)
        if self.phase >= 3 or status != expected[self.phase]:
            raise SSHError("Unexpected wireless reboot transition")
        self.previous_key = self.old_key if self.phase < 2 else self.image.host_key
        self.close()
        self.phase += 1
        self.reconnecting = True

    def arrived(self, status):
        self.preflight()
        self.reconnecting = False

    def verified(self):
        if self.phase != 3 or self.reconnecting:
            raise SSHError("Final normal reboot and SSH verification are incomplete")
        self.run("test \"$(id -u)\" = 0", timeout=10)
        self.final_verified = True

    def remember(self):
        if not self.final_verified:
            raise SSHError("Destination identity cannot be remembered before final verification")
        self.trust.save(self.image.host_key)

    def close(self, *, error=None):
        connection, tunnel = self.connection, self.tunnel
        self.connection = self.tunnel = None
        failure = error
        for resource in (connection, tunnel):
            if resource is not None:
                try:
                    resource.close()
                except BaseException as exc:
                    if failure is None:
                        failure = exc
                    else:
                        failure.add_note(f"Additional SSH cleanup failure: {exc}")
        if error is None and failure is not None:
            raise failure


class VerificationReader:
    """Borrow the transport's reads; verifier cleanup must not close its owner."""
    strict = True

    def __init__(self, transport):
        self.transport = transport
        self.uid, self.gid = transport.uid, transport.gid

    @property
    def host_keys(self):
        return self.transport.host_keys

    def __enter__(self):
        return self

    def run(self, *args, **kwargs):
        return self.transport.run(*args, **kwargs)

    def close(self):
        pass


@contextmanager
def awake():
    linux = sys.platform.startswith("linux")
    with _sleep_assertion(linux=linux) as available:
        if linux and available:
            # Lid handling has separate permissions; denial must not lose the sleep lock.
            with _sleep_assertion(linux=True, what="handle-lid-switch"):
                yield
        else:
            yield


@contextmanager
def _sleep_assertion(*, linux, what="idle:sleep"):
    command = (["systemd-inhibit", f"--what={what}", "--mode=block", "--who=C100X",
                "--why=Firmware update in progress", "--no-ask-password",
                "/bin/sh", "-c", "echo READY; exec sleep infinity"] if linux else
               ["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())])
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE if linux else subprocess.DEVNULL,
                                   stderr=subprocess.PIPE, **({"start_new_session": True} if linux else {}))
    except OSError as exc:
        if not linux and not isinstance(exc, FileNotFoundError):
            raise
        process = None
    try:
        available = process is not None
        if available and linux:
            # The wrapped command starts only after logind grants the inhibition.
            readable, _, _ = select.select([process.stdout], [], [], 5)
            available = bool(readable) and process.stdout.readline() == b"READY\n"
        elif available:
            time.sleep(0.05)
            if process.poll() is not None:
                raise SSHError("Unable to establish macOS idle-sleep assertion")
        if not available:
            message = ("systemd-inhibit could not inhibit the lid switch. Keep the lid open until the update ends."
                       if what == "handle-lid-switch" else
                       f"{command[0]} could not prevent sleep. Keep the computer awake until the update ends.")
            print(f"Warning: {message}", file=sys.stderr, flush=True)
        yield available
    finally:
        if process is not None:
            if linux:
                _signal_inhibitor_group(process, signal.SIGTERM)
            elif process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                if linux:
                    _signal_inhibitor_group(process, signal.SIGKILL)
                else:
                    process.kill()
                process.wait()
            process.stderr.close()
            if linux:
                process.stdout.close()


def _signal_inhibitor_group(process, sig):
    # Release the lock and stop the wrapped sleep process, including on Ctrl+C.
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass
