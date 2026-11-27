#!/usr/bin/env python3
"""bwenv — load secrets from a Bitwarden folder as environment variables.

Setup (one time):
  1. brew install bitwarden-cli
  2. Put this script on your PATH and make it executable (chmod +x bwenv).
  3. (Self-hosted / EU only) run this: bw config server https://vault.bitwarden.eu
  4. In Bitwarden, create a folder (e.g. "project_123_secrets") with one item per secret.
  5. Run `bwenv ls`. The first run logs you in (email, master password, 2FA).
  6. For Touch ID: in the Bitwarden desktop app, turn on "Unlock with Touch ID"
     and "Allow browser integration". Keep the app running.
  7. Add this line to ~/.zshrc (use the script's full path), then open a new terminal:
       eval "$(/full/path/to/bwenv shell-init)"
  8. After editing secrets in the app, run `bwenv sync`.

Bitwarden convention:
  Folder = group of secrets.
  Item   = one env var. Variable name = Login "Username" field if set, otherwise
           the item NAME (e.g. "DATABASE_URL").
           Value = Login "Password" field if set, otherwise the "Notes" field.

Usage:
  bwenv <folder>                 load the folder's secrets into this shell
  bwenv <folder> -- <cmd> [args] run a single command with the secrets
  bwenv unload [folder]          unset one folder's secrets in this shell (all if no folder)
  bwenv loaded                   list the loaded folders and their variable names
  bwenv ls                       list your Bitwarden folders
  bwenv show <folder>            list the variable NAMES in a folder (never values)
  bwenv sync                     pull latest changes from the Bitwarden server

  Folders named like a command (ls, show, sync, loaded, unload, shell-init) can't be loaded.

Every run unlocks the vault with Touch ID (through the Bitwarden desktop app) or,
if that isn't available, your master password. The vault is locked again as
soon as the secrets are read. Nothing is cached, and secrets never touch the disk.
"""

import base64
import ctypes
import hmac
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

# Item names must be plain variable names: they end up in `export` / `unset` commands.
VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class BwenvError(Exception):
    """An expected failure: printed as a one-line message, exit code 1."""


class TouchIdUnavailable(Exception):
    """Touch ID unlock did not work; bwenv falls back to the master password."""


class AesCbcWithHmac:
    """Bitwarden's "type 2" encryption: AES-256-CBC + HMAC-SHA256 with a 64-byte
    key (first half encrypts, second half authenticates). AES comes from Apple's
    CommonCrypto, built into macOS."""

    COMMON_CRYPTO = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    DECRYPT, ENCRYPT, AES, PKCS7_PADDING = 1, 0, 0, 1

    def __init__(self, key: bytes) -> None:
        if len(key) != 64:
            raise ValueError("key must be 64 bytes")
        self.encryption_key, self.authentication_key = key[:32], key[32:]

    def encrypt(self, plaintext: bytes) -> tuple[bytes, bytes, bytes]:
        """Returns (iv, ciphertext, mac)."""
        iv = os.urandom(16)
        ciphertext = self.aes(self.ENCRYPT, iv, plaintext)
        return iv, ciphertext, self.mac(iv, ciphertext)

    def decrypt(self, iv: bytes, ciphertext: bytes, mac: bytes) -> bytes:
        if not hmac.compare_digest(mac, self.mac(iv, ciphertext)):
            raise ValueError("message integrity check failed")
        return self.aes(self.DECRYPT, iv, ciphertext)

    def mac(self, iv: bytes, ciphertext: bytes) -> bytes:
        return hmac.digest(self.authentication_key, iv + ciphertext, "sha256")

    def aes(self, operation: int, iv: bytes, data: bytes) -> bytes:
        output = ctypes.create_string_buffer(len(data) + 16)
        output_length = ctypes.c_size_t()
        status = self.COMMON_CRYPTO.CCCrypt(
            ctypes.c_uint32(operation), ctypes.c_uint32(self.AES), ctypes.c_uint32(self.PKCS7_PADDING),
            self.encryption_key, ctypes.c_size_t(32), iv, data, ctypes.c_size_t(len(data)),
            output, ctypes.c_size_t(len(output)), ctypes.byref(output_length))
        if status != 0:
            raise ValueError(f"CommonCrypto error {status}")
        return output.raw[:output_length.value]


class OneTimeRsaKeyPair:
    """A throwaway RSA key, made and used with macOS's /usr/bin/openssl. The private
    key only travels through a pipe: never on the command line, never on disk."""

    OPENSSL = "/usr/bin/openssl"

    def __init__(self) -> None:
        self.private_key_pem = self.openssl(["genpkey", "-algorithm", "RSA",
                                             "-pkeyopt", "rsa_keygen_bits:2048"])
        self.public_key_der = self.openssl(["pkey", "-pubout", "-outform", "DER"],
                                           standard_input=self.private_key_pem)

    def decrypt_oaep_sha1(self, ciphertext: bytes) -> bytes:
        read_end, write_end = os.pipe()
        os.write(write_end, self.private_key_pem)
        os.close(write_end)
        try:
            return self.openssl(["pkeyutl", "-decrypt", "-inkey", f"/dev/fd/{read_end}",
                                 "-pkeyopt", "rsa_padding_mode:oaep"],
                                standard_input=ciphertext, inherited_fds=(read_end,))
        finally:
            os.close(read_end)

    def openssl(self, arguments: list[str], standard_input: bytes = b"",
                inherited_fds: tuple[int, ...] = ()) -> bytes:
        result = subprocess.run([self.OPENSSL, *arguments], input=standard_input,
                                capture_output=True, pass_fds=inherited_fds)
        if result.returncode != 0:
            raise TouchIdUnavailable(f"openssl {arguments[0]} failed")
        return result.stdout


class DesktopAppConnection:
    """The Unix socket the Bitwarden desktop app opens for "browser integration".
    Each frame is a 4-byte little-endian length followed by JSON."""

    SOCKET_PATHS = [
        Path.home() / "Library/Group Containers/LTZ2PFU5D6.com.bitwarden.desktop/s.bw",  # App Store
        Path.home() / "Library/Caches/com.bitwarden.desktop/s.bw",                      # direct download
    ]

    def __init__(self) -> None:
        self.connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        for socket_path in self.SOCKET_PATHS:
            try:
                self.connection.connect(str(socket_path))
                break
            except OSError:
                continue
        else:
            self.connection.close()
            raise TouchIdUnavailable("Bitwarden desktop app not running, or browser integration off")
        self.send_frame({"clientType": "cli"})  # the app expects this announcement first

    def send_frame(self, message: dict) -> None:
        payload = json.dumps(message).encode()
        self.connection.sendall(len(payload).to_bytes(4, "little") + payload)

    def receive_frame(self, timeout_seconds: float) -> dict:
        self.connection.settimeout(timeout_seconds)
        try:
            payload_length = int.from_bytes(self.receive_exactly(4), "little")
            return json.loads(self.receive_exactly(payload_length))
        except (TimeoutError, socket.timeout):
            raise TouchIdUnavailable("the desktop app did not answer in time") from None

    def close(self) -> None:
        self.connection.close()

    def receive_exactly(self, byte_count: int) -> bytes:
        received = b""
        while len(received) < byte_count:
            chunk = self.connection.recv(byte_count - len(received))
            if not chunk:
                raise TouchIdUnavailable("the desktop app closed the connection")
            received += chunk
        return received


class DesktopAppTouchId:
    """Asks the Bitwarden desktop app to unlock with Touch ID and hand back the
    vault's user key, using the same protocol as the browser extension:
    1. send a one-time RSA public key; the app answers with a shared secret encrypted to it
    2. send commands encrypted with that secret (AES-CBC + HMAC)."""

    AVAILABLE = 0
    QUICK_ANSWER_SECONDS = 10
    TOUCH_ID_ANSWER_SECONDS = 60

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        self.app_id = f"bwenv-{os.urandom(16).hex()}"
        self.next_message_id = 0
        self.channel_cipher: AesCbcWithHmac | None = None

    def unlock_user_key(self) -> str:
        """Base64 user key after a successful Touch ID, else raises TouchIdUnavailable."""
        connection = DesktopAppConnection()
        try:
            self.set_up_encrypted_channel(connection)
            status = self.call(connection, "getBiometricsStatusForUser", self.QUICK_ANSWER_SECONDS)
            if status.get("response") != self.AVAILABLE:
                raise TouchIdUnavailable("Touch ID unlock is not enabled in the desktop app")
            print("bwenv: confirm with Touch ID…", file=sys.stderr)
            answer = self.call(connection, "unlockWithBiometricsForUser", self.TOUCH_ID_ANSWER_SECONDS)
            if not answer.get("response") or not answer.get("userKeyB64"):
                raise TouchIdUnavailable("Touch ID was cancelled or failed")
            return answer["userKeyB64"]
        finally:
            connection.close()

    def set_up_encrypted_channel(self, connection: DesktopAppConnection) -> None:
        rsa_key = OneTimeRsaKeyPair()
        connection.send_frame({"appId": self.app_id, "message": {
            "command": "setupEncryption",
            "publicKey": base64.b64encode(rsa_key.public_key_der).decode(),
            "userId": self.user_id,
            "messageId": self.new_message_id(),
            "timestamp": self.now_milliseconds()}})
        while True:
            # Generous timeout: the app may ask you to approve this connection first.
            reply = self.receive_for_this_app(connection, self.TOUCH_ID_ANSWER_SECONDS)
            if reply.get("command") == "setupEncryption" and reply.get("sharedSecret"):
                shared_secret = rsa_key.decrypt_oaep_sha1(base64.b64decode(reply["sharedSecret"]))
                self.channel_cipher = AesCbcWithHmac(shared_secret)
                return

    def call(self, connection: DesktopAppConnection, command: str, timeout_seconds: float) -> dict:
        message_id = self.new_message_id()
        plaintext = json.dumps({"command": command, "messageId": message_id,
                                "userId": self.user_id, "timestamp": self.now_milliseconds()})
        iv, ciphertext, mac = self.channel_cipher.encrypt(plaintext.encode())
        iv_text, ciphertext_text, mac_text = (base64.b64encode(part).decode() for part in (iv, ciphertext, mac))
        connection.send_frame({"appId": self.app_id, "message": {
            "encryptionType": 2,
            "encryptedString": f"2.{iv_text}|{ciphertext_text}|{mac_text}",
            "iv": iv_text, "data": ciphertext_text, "mac": mac_text}})
        while True:
            reply = self.receive_for_this_app(connection, timeout_seconds).get("message") or {}
            if "data" not in reply:
                continue
            answer = json.loads(self.channel_cipher.decrypt(
                base64.b64decode(reply["iv"]), base64.b64decode(reply["data"]), base64.b64decode(reply["mac"])))
            if answer.get("messageId") == message_id:
                return answer

    def receive_for_this_app(self, connection: DesktopAppConnection, timeout_seconds: float) -> dict:
        """The next frame addressed to us; stops on the app's refusal messages."""
        while True:
            reply = connection.receive_frame(timeout_seconds)
            command = reply.get("command")
            if command == "verifyDesktopIPCFingerprint":
                print("bwenv: approve the connection in the Bitwarden desktop app…", file=sys.stderr)
            elif command == "wrongUserId":
                raise TouchIdUnavailable("the CLI and the desktop app are logged into different accounts")
            elif reply.get("appId") != self.app_id:
                continue
            elif command == "invalidateEncryption":
                raise TouchIdUnavailable("the desktop app refused the connection")
            else:
                return reply

    def new_message_id(self) -> int:
        self.next_message_id += 1
        return self.next_message_id

    @staticmethod
    def now_milliseconds() -> int:
        return int(time.time() * 1000)


class BitwardenCliState:
    """The `bw` CLI's data.json. Unlocking means: the vault's user key, encrypted
    with the session key, stored under "__PROTECTED__<user id>_user_auto"."""

    def __init__(self) -> None:
        data_directory = os.environ.get("BITWARDENCLI_APPDATA_DIR") or \
            Path.home() / "Library/Application Support/Bitwarden CLI"
        self.data_file = Path(data_directory) / "data.json"

    def active_user_id(self) -> str | None:
        return self.read().get("global_account_activeAccountId")

    def store_user_key(self, user_id: str, user_key_base64: str) -> str:
        """Saves the user key for a brand-new session and returns that session key."""
        session_key = os.urandom(64)
        iv, ciphertext, mac = AesCbcWithHmac(session_key).encrypt(base64.b64decode(user_key_base64))
        encrypted_user_key = bytes([2]) + iv + mac + ciphertext
        state = self.read()
        state[self.user_key_field(user_id)] = base64.b64encode(encrypted_user_key).decode()
        self.write(state)
        return base64.b64encode(session_key).decode()

    def remove_user_key(self, user_id: str) -> None:
        state = self.read()
        if state.pop(self.user_key_field(user_id), None) is not None:
            self.write(state)

    @staticmethod
    def user_key_field(user_id: str) -> str:
        return f"__PROTECTED__{user_id}_user_auto"

    def read(self) -> dict:
        try:
            return json.loads(self.data_file.read_text())
        except (OSError, json.JSONDecodeError):
            return {}

    def write(self, state: dict) -> None:
        temporary_file = self.data_file.with_suffix(".bwenv-tmp")
        temporary_file.touch(mode=0o600)
        temporary_file.write_text(json.dumps(state, indent=2))
        temporary_file.replace(self.data_file)


class BitwardenVault:
    """Talks to the `bw` CLI. The session key lives only in this object, is passed
    to each `bw` call, and dies with `lock()`."""

    def __init__(self) -> None:
        self.session_key = ""
        self.cli_state = BitwardenCliState()

    def __enter__(self) -> "BitwardenVault":
        self.unlock()
        return self

    def __exit__(self, *exception_details) -> None:
        self.lock()

    def unlock(self) -> None:
        """Touch ID through the desktop app if possible, else the master password
        (or the full login, the first time)."""
        if self.status() == "unauthenticated":
            print("bwenv: logging in to Bitwarden…", file=sys.stderr)
            self.unlock_with_bw_prompt(["bw", "login", "--raw"])
            return
        user_id = self.cli_state.active_user_id()
        if user_id:
            try:
                user_key = DesktopAppTouchId(user_id).unlock_user_key()
                self.session_key = self.cli_state.store_user_key(user_id, user_key)
                if self.status() == "unlocked":
                    return
                self.lock()
                print("bwenv: Touch ID unlock was not accepted by bw", file=sys.stderr)
            except (TouchIdUnavailable, OSError, ValueError, KeyError) as reason:
                print(f"bwenv: Touch ID unavailable ({reason}), using the master password", file=sys.stderr)
        self.unlock_with_bw_prompt(["bw", "unlock", "--raw"])

    def lock(self) -> None:
        """Lock the vault; the session key stops working and its stored user key is removed."""
        if self.session_key:
            self.run_bw("lock", check=False)
            self.session_key = ""
        user_id = self.cli_state.active_user_id()
        if user_id:
            self.cli_state.remove_user_key(user_id)

    def sync(self) -> None:
        self.run_bw("sync")

    def folder_names(self) -> list[str]:
        return [folder["name"] for folder in self.bw_list("folders") if folder["id"]]

    def item_names(self, folder_name: str) -> list[str]:
        """The variable name of every item in the folder (valid or not)."""
        return [self.variable_name(item) for item in self.items_in_folder(folder_name)]

    @staticmethod
    def variable_name(item: dict) -> str:
        """The Login "Username" field if it is set, otherwise the item name."""
        return (item.get("login") or {}).get("username") or item["name"]

    def secrets(self, folder_name: str) -> dict[str, str]:
        """{variable name: value} for every valid item in the folder."""
        secrets = {}
        for item in self.items_in_folder(folder_name):
            name = self.variable_name(item)
            value = (item.get("login") or {}).get("password") or item.get("notes") or ""
            if VARIABLE_NAME.fullmatch(name) and "\0" not in value:
                secrets[name] = value
            else:
                print(f"bwenv: skipping '{name}' (not a valid env var)", file=sys.stderr)
        if not secrets:
            raise BwenvError(f"folder '{folder_name}' is empty")
        return secrets

    def unlock_with_bw_prompt(self, command: list[str]) -> None:
        prompt = subprocess.run(command, text=True, stdout=subprocess.PIPE)
        self.session_key = prompt.stdout.strip()
        if prompt.returncode != 0 or not self.session_key:
            raise BwenvError("unlock failed")

    def items_in_folder(self, folder_name: str) -> list[dict]:
        matching_ids = [folder["id"] for folder in self.bw_list("folders", "--search", folder_name)
                        if folder["name"] == folder_name and folder["id"]]
        if not matching_ids:
            raise BwenvError(f"folder '{folder_name}' not found (try: bwenv ls, or bwenv sync)")
        folder_id = matching_ids[0]
        # Always filtered by a real folder id: without one, `bw` returns the WHOLE vault.
        # Check each item's folderId here too instead of trusting `bw`'s filter, so
        # items with no folder (or another folder) can never end up in the shell.
        items = self.bw_list("items", "--folderid", folder_id)
        return [item for item in items
                if item.get("folderId") == folder_id and item.get("deletedDate") is None]

    def bw_list(self, *arguments: str) -> list[dict]:
        output = self.run_bw("list", *arguments).stdout
        try:
            return json.loads(output)
        except json.JSONDecodeError:
            raise BwenvError(f"`bw list {arguments[0]}` returned invalid JSON") from None

    def status(self) -> str:
        try:
            return json.loads(self.run_bw("status", check=False).stdout)["status"]
        except (json.JSONDecodeError, KeyError):
            return ""

    def run_bw(self, *arguments: str, check: bool = True) -> subprocess.CompletedProcess:
        result = subprocess.run(["bw", *arguments], text=True, stdout=subprocess.PIPE,
                                env={**os.environ, "BW_SESSION": self.session_key})
        if check and result.returncode != 0:
            raise BwenvError(f"`bw {arguments[0]}` failed")
        return result


class LoadedFolders:
    """Which variables came from which folder, kept in the shell's own environment
    as BWENV_LOADED = {"folder": ["VARIABLE", ...], ...} (names only, never values),
    in load order."""

    RECORD_VARIABLE = "BWENV_LOADED"
    DISPLAY_VARIABLE = "BWENV_FOLDERS"  # "a, b": handy for your prompt

    def __init__(self) -> None:
        try:
            self.variables_by_folder: dict[str, list[str]] = json.loads(
                os.environ.get(self.RECORD_VARIABLE, "{}"))
        except json.JSONDecodeError:
            self.variables_by_folder = {}

    def add(self, folder_name: str, variable_names: list[str]) -> None:
        """Record a newly loaded folder; warn about variables it takes over from another folder."""
        for other_folder, other_names in self.variables_by_folder.items():
            for name in sorted(set(other_names) & set(variable_names)):
                print(f"bwenv: {name} from '{folder_name}' replaces the one from '{other_folder}'",
                      file=sys.stderr)
        self.variables_by_folder[folder_name] = variable_names

    def remove(self, folder_name: str, warn_about_lost_values: bool = True) -> list[str]:
        """Forget the folder and return the variable names to unset. A variable's current
        value comes from the last folder that set it: if a folder loaded later also
        sets it, that value stays."""
        if folder_name not in self.variables_by_folder:
            raise BwenvError(f"folder '{folder_name}' is not loaded (see: bwenv loaded)")
        folders_in_load_order = list(self.variables_by_folder)
        position = folders_in_load_order.index(folder_name)
        folders_loaded_before = folders_in_load_order[:position]
        folders_loaded_after = folders_in_load_order[position + 1:]
        names_to_unset = []
        for name in self.variables_by_folder.pop(folder_name):
            if any(name in self.variables_by_folder[later] for later in folders_loaded_after):
                continue  # the current value belongs to a folder loaded later: keep it
            names_to_unset.append(name)
            for earlier in folders_loaded_before:
                if warn_about_lost_values and name in self.variables_by_folder[earlier]:
                    print(f"bwenv: {name} was also from '{earlier}'; run "
                          f"`bwenv {shlex.quote(earlier)}` to get it back", file=sys.stderr)
        return names_to_unset

    def as_environment(self) -> dict[str, str]:
        return {self.RECORD_VARIABLE: json.dumps(self.variables_by_folder),
                self.DISPLAY_VARIABLE: ", ".join(self.variables_by_folder)}


class ShellIntegration:
    """Only code running inside your shell can set or unset its variables. So the
    `bwenv` shell function runs this script, which prints `export` / `unset`
    commands on stdout, and the function evaluates them in your shell.
    The values travel through that pipe only: never on disk, never in argv.
    Everything put into those commands is either quoted (shlex.quote) or a checked
    VARIABLE_NAME, so no input can turn into code."""

    def function_definition(self) -> str:
        script = shlex.quote(str(Path(sys.argv[0]).resolve()))
        return (f'bwenv() {{\n'
                f'  local bwenv_shell_commands\n'
                f'  case "$1" in\n'
                f'    unload) shift; bwenv_shell_commands="$({script} unload-commands "$@")" || return ;;\n'
                f'    ""|-*|ls|show|sync|loaded|shell-init) {script} "$@"; return ;;\n'
                f'    *) if [ $# -ne 1 ]; then {script} "$@"; return; fi\n'
                f'       bwenv_shell_commands="$({script} load-commands "$1")" || return ;;\n'
                f'  esac\n'
                f'  eval "$bwenv_shell_commands"\n'
                f'}}')

    def load_commands(self, folder_name: str, secrets: dict[str, str]) -> str:
        """Shell commands that export the folder's secrets and update the record.
        Reloading a folder also unsets variables it no longer has."""
        loaded_folders = LoadedFolders()
        names_no_longer_in_folder = []
        if folder_name in loaded_folders.variables_by_folder:
            names_no_longer_in_folder = [
                name for name in loaded_folders.remove(folder_name, warn_about_lost_values=False)
                if name not in secrets]
        loaded_folders.add(folder_name, sorted(secrets))
        commands = self.unset_command(names_no_longer_in_folder)
        # Names were checked against VARIABLE_NAME in BitwardenVault.secrets().
        commands += [f"export {name}={shlex.quote(value)}" for name, value in secrets.items()]
        commands += self.record_commands(loaded_folders)
        print(f"bwenv: loaded {len(secrets)} secret(s) from '{folder_name}'", file=sys.stderr)
        return "\n".join(commands)

    def unload_commands(self, folder_names: list[str]) -> str:
        """Shell commands that unset the folders' variables and update the record."""
        loaded_folders = LoadedFolders()
        folder_names = folder_names or list(loaded_folders.variables_by_folder)
        if not folder_names:
            raise BwenvError("nothing is loaded")
        names_to_unset = []
        for folder_name in folder_names:
            names_to_unset += loaded_folders.remove(folder_name)
            print(f"bwenv: unloaded '{folder_name}'", file=sys.stderr)
        return "\n".join(self.unset_command(names_to_unset) + self.record_commands(loaded_folders))

    @staticmethod
    def unset_command(variable_names: list[str]) -> list[str]:
        # These names come from the BWENV_LOADED environment variable, which anything
        # could have changed: only plain variable names reach the shell.
        safe_names = sorted({name for name in variable_names if VARIABLE_NAME.fullmatch(name)})
        return [f"unset {' '.join(safe_names)}"] if safe_names else []

    @staticmethod
    def record_commands(loaded_folders: LoadedFolders) -> list[str]:
        if not loaded_folders.variables_by_folder:
            return [f"unset {LoadedFolders.RECORD_VARIABLE} {LoadedFolders.DISPLAY_VARIABLE}"]
        return [f"export {name}={shlex.quote(value)}"
                for name, value in loaded_folders.as_environment().items()]


class CommandLine:
    """Runs the command named by the first argument. Arguments are only ever compared
    or passed on as separate argv entries: none of them is run through a shell."""

    NEEDS_SHELL_FUNCTION = ('this needs the bwenv shell function: add  '
                            'eval "$(/full/path/to/bwenv shell-init)"  to ~/.zshrc, '
                            'then open a new terminal')

    def run(self, arguments: list[str]) -> None:
        if not arguments or arguments[0] in ("-h", "--help"):
            print(__doc__)
            return
        command, options = arguments[0], arguments[1:]
        commands = {
            "ls": self.list_folders,
            "show": self.show_folder,
            "sync": self.sync,
            "loaded": self.list_loaded_folders,
            "shell-init": self.print_shell_function,
            "load-commands": self.print_load_commands,      # called by the shell function
            "unload-commands": self.print_unload_commands,  # called by the shell function
            "unload": self.explain_shell_function,          # reached only without the function
        }
        if command in commands:
            commands[command](options)
        else:
            self.run_command_with_secrets(folder_name=command, options=options)

    def list_folders(self, options: list[str]) -> None:
        with self.unlocked_vault() as vault:
            print("\n".join(vault.folder_names()))

    def show_folder(self, options: list[str]) -> None:
        folder_name = self.single_folder_name(options, usage="bwenv show <folder>")
        with self.unlocked_vault() as vault:
            print("\n".join(vault.item_names(folder_name)))

    def sync(self, options: list[str]) -> None:
        with self.unlocked_vault() as vault:
            vault.sync()

    def list_loaded_folders(self, options: list[str]) -> None:
        for folder_name, variable_names in LoadedFolders().variables_by_folder.items():
            print(f"{folder_name}: {' '.join(variable_names)}")

    def print_shell_function(self, options: list[str]) -> None:
        print(ShellIntegration().function_definition())

    def print_load_commands(self, options: list[str]) -> None:
        folder_name = self.single_folder_name(options, usage="bwenv <folder>")
        with self.unlocked_vault() as vault:
            secrets = vault.secrets(folder_name)
        print(ShellIntegration().load_commands(folder_name, secrets))

    def print_unload_commands(self, options: list[str]) -> None:
        print(ShellIntegration().unload_commands(options))

    def explain_shell_function(self, options: list[str]) -> None:
        raise BwenvError(self.NEEDS_SHELL_FUNCTION)

    def run_command_with_secrets(self, folder_name: str, options: list[str]) -> None:
        """`bwenv <folder> -- <cmd> [args]`: replace this process with the command,
        with the secrets set. The vault is locked before the command starts."""
        self.single_folder_name([folder_name], usage="bwenv <folder> -- <cmd> [args]")
        command_and_arguments = options[1:] if options[:1] == ["--"] else options
        if not command_and_arguments:
            raise BwenvError(self.NEEDS_SHELL_FUNCTION)
        with self.unlocked_vault() as vault:
            secrets = vault.secrets(folder_name)
        environment = {**os.environ, **secrets}
        environment.pop("BW_SESSION", None)  # the command gets the secrets, not the vault
        try:
            os.execvpe(command_and_arguments[0], command_and_arguments, environment)
        except OSError as error:
            raise BwenvError(f"cannot run '{command_and_arguments[0]}': {error.strerror}") from None

    @staticmethod
    def single_folder_name(options: list[str], usage: str) -> str:
        """Exactly one folder name, which can't be mistaken for an option of `bw`."""
        if len(options) != 1 or not options[0] or options[0].startswith("-"):
            raise BwenvError(f"usage: {usage}")
        return options[0]

    @staticmethod
    def unlocked_vault() -> BitwardenVault:
        if not shutil.which("bw"):
            raise BwenvError("'bw' not found (brew install bitwarden-cli)")
        return BitwardenVault()


if __name__ == "__main__":
    try:
        CommandLine().run(sys.argv[1:])
    except BwenvError as error:
        print(f"bwenv: {error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
