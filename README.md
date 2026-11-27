# bwenv

bwenv loads secrets from a Bitwarden folder into your shell as environment variables. Each Bitwarden item in the folder becomes one variable. You unlock with Touch ID, the vault locks again as soon as the secrets are read, and nothing is cached or written to disk.

It is a single Python file with no dependencies beyond the Bitwarden CLI. It runs on macOS only (see [Requirements](#requirements)).

```console
$ bwenv project_123_secrets
bwenv: confirm with Touch ID…
bwenv: loaded 4 secret(s) from 'project_123_secrets'

$ bwenv loaded
project_123_secrets: API_KEY DATABASE_URL REDIS_URL STRIPE_SECRET

$ bwenv unload project_123_secrets
bwenv: unloaded 'project_123_secrets'
```

## Requirements

- macOS. Touch ID unlock uses Apple's CommonCrypto and `/usr/bin/openssl`.
- Python 3.10 or newer, for the `X | None` type syntax.
- The Bitwarden CLI: `brew install bitwarden-cli`.
- The Bitwarden desktop app, if you want Touch ID. Without it, bwenv falls back to your master password.
- zsh or bash, for loading secrets into the current shell.

## Setup

1. Install the CLI: `brew install bitwarden-cli`.
2. Put `bwenv.py` somewhere on your PATH as `bwenv` and make it executable (`chmod +x bwenv`).
3. If you use the EU or a self-hosted server, point the CLI at it: `bw config server https://vault.bitwarden.eu`.
4. In Bitwarden, create a folder (for example `project_123_secrets`) with one item per secret.
5. Run `bwenv ls`. The first run logs you in with your email, master password and 2FA code.
6. For Touch ID, open the Bitwarden desktop app, turn on "Unlock with Touch ID" and "Allow browser integration", and keep the app running.
7. Add this line to `~/.zshrc`, using the script's full path, then open a new terminal:

   ```sh
   eval "$(/full/path/to/bwenv shell-init)"
   ```

8. After you edit secrets in Bitwarden, run `bwenv sync` to pull the changes.

## How to store secrets

A folder is a group of secrets, and each item in it is one environment variable.

1. Create a folder, for example `project_123_secrets`. The folder name is what you pass to `bwenv`, and it must match exactly (case included).
2. For each variable, create an item inside that folder:
   - Variable name: the Login "Username" field if it is filled in, otherwise the item's "Name" field. For example `DATABASE_URL`.
   - Value: put it in the Login "Password" field. If you leave the password empty, bwenv reads the "Notes" field instead.

Use the username when you want a readable item name in the vault, such as "Production database" with the username `DATABASE_URL`. Secure Notes have no username, so their item name is always the variable name.

For example, a folder `project_123_secrets` holding these items:

| Item name | Item type | Username | Where the value goes |
| --- | --- | --- | --- |
| `DATABASE_URL` | Login | (empty) | Password: `postgres://user:pass@host:5432/db` |
| Stripe live key | Login | `API_KEY` | Password: `sk-abc123` |
| `TLS_CERT` | Secure Note | none | Notes: the multi-line PEM text |

loads as:

```sh
export DATABASE_URL='postgres://user:pass@host:5432/db'
export API_KEY='sk-abc123'
export TLS_CERT='-----BEGIN CERTIFICATE-----
...'
```

Rules to follow:

- The variable name (username, or item name when the username is empty) must match `[A-Za-z_][A-Za-z0-9_]*`: letters, digits and underscores, not starting with a digit. `DATABASE_URL` works. `database-url`, `MY VAR` and `1KEY` are skipped with a warning. Names are case-sensitive, and the usual convention is upper case.
- The value is used exactly as stored, so avoid trailing spaces or newlines you don't want. Multi-line values work, since bwenv quotes them. A value containing a null byte is skipped.
- Use a Login item for single-line values and a Secure Note for long or multi-line ones. URIs and custom fields are ignored.
- If the password and the notes are both filled in, only the password is used.
- An item with no password and no notes loads as an empty variable.
- If two items in one folder resolve to the same variable name, the later one wins.
- A username that is filled in but invalid is skipped. It does not fall back to the item name.
- Items in the Bitwarden trash are ignored, and so are items in other folders or in no folder.
- A folder with no valid items is an error.
- Folders named like a command (`ls`, `show`, `sync`, `loaded`, `unload`, `shell-init`) cannot be loaded.

After you add or change items in the app, run `bwenv sync` so the CLI sees them.

## Commands

| Command | What it does |
| --- | --- |
| `bwenv <folder>` | Load the folder's secrets into the current shell. |
| `bwenv <folder> -- <cmd> [args]` | Run one command with the secrets set. Your shell is left untouched. |
| `bwenv unload [folder]` | Unset one folder's variables, or every loaded folder's if you give none. |
| `bwenv loaded` | List loaded folders and their variable names. |
| `bwenv ls` | List your Bitwarden folders. |
| `bwenv show <folder>` | List the variable names in a folder. Values are never printed. |
| `bwenv sync` | Pull the latest changes from the Bitwarden server. |
| `bwenv shell-init` | Print the shell function for your `~/.zshrc`. |

Use the `--` form for one-off commands:

```sh
bwenv project_123_secrets -- npm run migrate
```

The vault is locked before the command starts, and `BW_SESSION` is removed from the command's environment, so the command gets the secrets and nothing more.

## How it works

### Why there is a shell function

A child process cannot change its parent shell's environment. So `bwenv shell-init` prints a small shell function, and `eval` in your `~/.zshrc` defines it. When you run `bwenv <folder>`, the function calls the script's internal `load-commands` subcommand, which prints `export` lines on stdout. The function then runs `eval` on that output inside your shell. `unload` works the same way through `unload-commands`.

The values only travel through that pipe. They are never written to disk and never appear in a command line.

The function handles three cases itself:

- `ls`, `show`, `sync`, `loaded`, `shell-init`, and anything starting with `-` go straight to the script.
- `bwenv <folder> -- <cmd>` (more than one argument) goes to the script, which loads the secrets and calls `execvpe`.
- Exactly one other argument is treated as a folder name to load.

Without the function, `bwenv <folder>` and `bwenv unload` fail with a message telling you to add it. The `--` form still works.

### Unlocking the vault

Every run unlocks the vault and locks it again once the secrets are read. `BitwardenVault.unlock()` goes through these steps:

1. If `bw` is not logged in, it runs `bw login`, which prompts for your credentials.
2. Otherwise it asks the Bitwarden desktop app to unlock with Touch ID.
3. If Touch ID fails for any reason (app not running, different account, cancelled, timeout), it prints why and falls back to `bw unlock`, which asks for your master password.

### Touch ID through the desktop app

The `bw` CLI has no Touch ID support of its own. bwenv talks to the desktop app over the same local socket the browser extension uses, and the steps are:

1. It connects to the Unix socket the app opens for browser integration. The path differs between the App Store build (`~/Library/Group Containers/LTZ2PFU5D6.com.bitwarden.desktop/s.bw`) and the direct download (`~/Library/Caches/com.bitwarden.desktop/s.bw`). bwenv tries both. Messages are a 4-byte little-endian length followed by JSON.
2. It generates a throwaway 2048-bit RSA key pair with `/usr/bin/openssl`. The private key is passed to openssl through a pipe, never on the command line and never on disk.
3. It sends the public key. The app replies with a shared secret encrypted to that key, which bwenv decrypts (RSA-OAEP with SHA-1).
4. Using the shared secret, it sends encrypted commands: AES-256-CBC with an HMAC-SHA256 tag (Bitwarden's "type 2" encryption, done with CommonCrypto through `ctypes`). It first asks whether Touch ID is available, then asks the app to unlock.
5. After you confirm with Touch ID, the app returns the vault's user key.

The first time, the desktop app may ask you to approve the connection by checking a fingerprint. bwenv prints a reminder when that happens.

### Handing the key to `bw`

The `bw` CLI reads its unlock state from `data.json` (in `~/Library/Application Support/Bitwarden CLI`, or `$BITWARDENCLI_APPDATA_DIR`). bwenv does the following:

1. It generates a random 64-byte session key.
2. It encrypts the user key with that session key and stores it in `data.json` under `__PROTECTED__<user id>_user_auto`. The file is rewritten atomically with mode `0600`.
3. It passes the session key to each `bw` call as `BW_SESSION`.
4. When it is done, it runs `bw lock` and removes the stored user key from `data.json`.

The session key lives only in the Python process. It is never exported to your shell.

### Reading the secrets

`bw list folders --search <name>` finds the folder id. Then `bw list items --folderid <id>` fetches its items. bwenv checks each item's `folderId` itself and does not trust the CLI's filter, because `bw` returns the whole vault when the folder id is empty. Items from no folder or from another folder can never reach your shell.

### Tracking what is loaded

bwenv keeps a record of what it loaded in your shell's own environment:

- `BWENV_LOADED` is JSON mapping each folder to its variable names, in load order. It never holds values.
- `BWENV_FOLDERS` is a comma-separated list of folder names, which is handy in a prompt.

This record makes several behaviors possible:

- Loading a second folder that sets the same variable prints a warning, and the later folder wins.
- Reloading a folder unsets variables that are no longer in it.
- Unloading a folder keeps any variable that a folder loaded later also sets, since that value belongs to the later folder. If an earlier folder also had the variable, bwenv tells you to reload that folder to get it back.
- Unloading everything removes the two record variables too.

## Security notes

- Secrets are never written to disk. They pass from `bw` into Python, through a pipe to your shell, or into `execvpe`.
- Shell injection is prevented in two ways. Variable names must match `[A-Za-z_][A-Za-z0-9_]*`, and values are quoted with `shlex.quote`. Names read back from `BWENV_LOADED` are filtered again before `unset`, since anything could have altered that variable.
- No argument is ever run through a shell. Folder names starting with `-` are rejected so they cannot be taken for `bw` options.
- While bwenv runs, `data.json` holds the user key encrypted with the session key. It is removed when the vault locks. If bwenv is killed in between, the entry stays until the next successful run or a `bw lock`.
- Secrets that you load into your shell are visible to every process you start from it, and to anyone who can read that process's environment. Prefer `bwenv <folder> -- <cmd>` when only one command needs them.
- Touch ID unlock relies on undocumented behavior of the Bitwarden desktop app's browser integration. A desktop app update could break it, and bwenv would then fall back to the master password.

## Troubleshooting

| Message | Cause |
| --- | --- |
| `'bw' not found` | Install it with `brew install bitwarden-cli`. |
| `Touch ID unavailable (Bitwarden desktop app not running, or browser integration off)` | Start the app and enable "Allow browser integration". |
| `Touch ID unlock is not enabled in the desktop app` | Enable "Unlock with Touch ID" in the app's settings. |
| `the CLI and the desktop app are logged into different accounts` | Log both into the same account. |
| `folder '<name>' not found` | Check the name with `bwenv ls`, or run `bwenv sync` if the folder is new. |
| `skipping '<name>' (not a valid env var)` | Rename the item or fix its username so it is a valid variable name. |
| `this needs the bwenv shell function` | Add the `eval` line from the setup section to `~/.zshrc` and open a new terminal. |
