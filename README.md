# vaultwarden-cli

> [!NOTE]
> I'm using this fork to experiment with Touch ID support on macOS. My goal is to contribute these changes back to [haydonryan/vaultwarden-cli](https://github.com/haydonryan/vaultwarden-cli).
> I'll stop publishing releases from this fork once the upstream project merges the changes.

A Rust command-line client for [Vaultwarden](https://github.com/dani-garcia/vaultwarden) (Bitwarden-compatible server). Retrieve secrets from your vault for use in shell scripts, environment variables, and automation workflows.

## Why Rust?

The CLI ships as a single executable. On macOS, the build links a small Swift bridge to Apple's system frameworks for Touch ID. Other platforms require no Swift tools.

Additionally, this uses the system certificate store for TLS verification, not a bundled certificate store like Node.js. This means it respects your system's CA certificates and corporate proxy configurations out of the box.

## Features

- OAuth2 client credentials authentication
- PBKDF2 key derivation (configurable iterations)
- AES-256-CBC + HMAC-SHA256 decryption (Bitwarden-compatible)
- RSA-OAEP decryption for organization vault items
- Persistent sessions with secure credential storage
- Optional Touch ID unlock on macOS 14 and later
- Multiple output formats: JSON, environment exports, raw values
- Search and filter vault items
- Run commands with secrets injected as environment variables
- Interpolate secrets into YAML files

## Installation

### From GitHub Releases

Download the archive for your operating system and processor from [GitHub Releases](https://github.com/amypotato/vaultwarden-cli/releases). Extract it and place `vaultwarden-cli` somewhere on your `PATH`.

| Mac processor | Release archive | Minimum macOS |
|---|---|---|
| Apple Silicon | `vaultwarden-cli-aarch64-apple-darwin.tar.gz` | 11 |
| Intel | `vaultwarden-cli-x86_64-apple-darwin.tar.gz` | 10.15 |

[Touch ID](#touch-id-on-macos) requires macOS 14 or later on either architecture.

### From Source

Requires Rust 1.88+. On macOS, install the Xcode Command Line Tools with Swift and the macOS 14 SDK or newer. Use full Xcode when cross-compiling for Intel from Apple Silicon if your Command Line Tools lack Intel Swift compatibility libraries.

```bash
git clone https://github.com/amypotato/vaultwarden-cli.git
cd vaultwarden-cli
cargo build --release
```

The binary will be at `target/release/vaultwarden-cli`.

If the Intel build reports a missing x86_64 Swift compatibility library, select full Xcode for that build.

```bash
rustup target add x86_64-apple-darwin
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  cargo build --release --target x86_64-apple-darwin
```

### From the Arch User Repository (AUR)

On Arch Linux you can install a prebuilt binary from the AUR, or build from source:

```bash
# Prebuilt binary
yay -S vaultwarden-cli-bin
# or: paru -S vaultwarden-cli-bin

# Build from source
yay -S vaultwarden-cli
```

Both packages install `vaultwarden-cli` to `/usr/bin`. The PKGBUILDs live in
`packaging/aur/` in this repository.

### With Nix

The flake supports Apple Silicon and Intel Macs, plus ARM64 and x86-64 Linux.
`default` and `app-bin` install the release pinned in [nix/release.json](nix/release.json).

**Check the pin before using a real vault.** The initial upstream v0.5.4 binaries
predate this fork's Touch ID and item re-prompt support. For those features,
build this checkout until the first fork release is pinned.

```bash
# Run or install the pinned release from this repository
nix run . -- --help
nix profile install .#app-bin

# Build the current checkout using the development shell
nix develop -c cargo build --locked --release
./target/release/vaultwarden-cli unlock --help
```

On macOS, the development shell supplies Rust and uses the installed Xcode
or Command Line Tools for Swift and linking. Development builds use the
deployment target set by Nixpkgs. Linux also provides
`nix build .#app-src` for a sandboxed source build.

On Intel Macs, use Nix 2.35.6 and the following development command. It
selects the locked Nixpkgs 26.05 input for Bash as well as the build tools.
Otherwise Nix can fall back to macOS's Bash 3.2, which cannot parse the
generated shell script.

```bash
nix develop --inputs-from . --override-input nixpkgs nixpkgs-intel \
  -c cargo build --locked --release
```

To include the pinned CLI in another project's shell, add the flake input and
select its package for your system. This example targets Apple Silicon.

```nix
{
  inputs.vaultwarden-cli.url = "github:amypotato/vaultwarden-cli";
  inputs.nixpkgs.follows = "vaultwarden-cli/nixpkgs";

  outputs = { self, nixpkgs, vaultwarden-cli }:
    let
      system = "aarch64-darwin";
      pkgs = nixpkgs.legacyPackages.${system};
    in {
      devShells.${system}.default = pkgs.mkShellNoCC {
        packages = [ vaultwarden-cli.packages.${system}.default ];
      };
    };
}
```

After entering `nix develop`, unlock interactively and use
`vaultwarden-cli run --name "Development" -- ./start` to pass credentials
to a command. Keep secrets out of flake expressions and the Nix store.
Run `vaultwarden-cli lock` when finished. Exiting the shell leaves the vault
session active.

## Development

### Continuous integration

Routine CI uses one Apple Silicon runner for Swift CodeQL, Rust tests, a
native launch, Intel cross-compilation and Nix checks. The Intel build is
checked for its architecture and minimum macOS version. Weekly CI adds a
native Intel run and tests Rust beta on Apple Silicon. Releases build and
launch both macOS binaries on their respective architectures.

Markdown-only changes to the README or docs skip macOS. Changes limited to
the Nix release pin and optional documentation check the pinned binaries
on Linux and Apple Silicon without rebuilding the CLI in the Nix shell.
Manual CI runs always select the full set of routine checks.

### Publishing a release

Update the package version in `Cargo.toml` and `Cargo.lock` and land the commit
on the default branch. Tag that commit with the matching `vMAJOR.MINOR.PATCH`
version and push the tag. Only the Release workflow runs for a tag. It waits
for successful full CI and CodeQL push runs on that exact default-branch
commit. Documentation and pin-only runs do not qualify for release.
You can push the branch and tag together. If a check fails, fix or rerun the
branch check before retrying the release.

Once the required checks pass, GitHub Actions builds the seven release archives
with the locked dependencies and publishes them with checksums and SBOMs.
To retry a failed release, open the original tag run in **Actions** and choose
**Re-run failed jobs** or **Re-run all jobs**. A manual branch run won't publish.

### Nix release updates

The release workflow computes all four SHA-256 pins from the staged archives.
After publishing, it opens a pull request updating only `nix/release.json`.
Enable **Allow GitHub Actions to create and approve pull requests** in the
repository's Actions settings for this step. Review and merge the pin update,
then run `nix flake update vaultwarden-cli` in consuming projects.

To check the updater locally, run `./scripts/test-nix-release.sh` with Bash,
Python 3, jq and Nix installed. To regenerate pins from a verified release,
run `./scripts/update-nix-release.py OWNER/REPO vMAJOR.MINOR.PATCH ARCHIVE_DIR`
from the repository root.

### Git hooks

Enable the repo's pre-commit hook to run `just pre-commit` before each commit:

```bash
git config core.hooksPath .githooks
```

You can run the same suite manually with:

```bash
just pre-commit
```

Run coverage with tarpaulin using an isolated `/tmp` run root so build artifacts
and the JSON report stay out of the checkout:

```bash
just coverage
```

The recipe prints the run root and leaves `tarpaulin-report.json` in that
temporary output directory for inspection. Remove the printed run root when you
no longer need the report.

## Usage

### Authentication

First, create an API key in your Vaultwarden/Bitwarden web vault under Settings > Security > Keys > API Key.

```bash
# Login with your API credentials
vaultwarden-cli login \
  --server https://your-vaultwarden-server.com \
  --client-id "user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" \
  --client-secret "your-client-secret"

# Or use environment variables for client credentials
export VAULTWARDEN_CLIENT_ID="user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
export VAULTWARDEN_CLIENT_SECRET="your-client-secret"
vaultwarden-cli login --server https://your-vaultwarden-server.com

# Unlock the vault with your master password
vaultwarden-cli unlock
```

Note: `unlock` validates (and refreshes if needed) your API token before prompting.
If the token is expired and cannot be refreshed, you will need to run `vaultwarden-cli login` again.

Each successful `login` starts locked, even if the same account was previously unlocked. If a command reports that the session changed, check `vaultwarden-cli status` before retrying. A later `lock`, `logout` or login can cancel an earlier authentication attempt.

If token refresh reports different key derivation settings, or refresh or sync reports a different encrypted vault key, the CLI clears the local session and requires a fresh login. You will need to enroll Touch ID again after a vault key change.

### Touch ID on macOS

This optional unlock method requires macOS 14 or later, a Secure Enclave, a working login Keychain and at least one fingerprint enrolled in System Settings. Log in normally first. Touch ID works locally and does not replace server authentication.

```bash
# Enter your master password and confirm with Touch ID
vaultwarden-cli unlock --enable-touch-id

# Remove the active session keys, keeping the encrypted enrollment
vaultwarden-cli lock

# In an interactive terminal, use Touch ID if enrolled
vaultwarden-cli unlock

# Require Touch ID explicitly, including with redirected stdin
vaultwarden-cli unlock --touch-id

# Recover with a fresh master password prompt
vaultwarden-cli unlock --password-prompt

# Forget this enrollment without changing the current lock state
vaultwarden-cli unlock --disable-touch-id
```

A password supplied with `--password` or `VAULTWARDEN_PASSWORD` takes precedence for plain `unlock` and can be used for enrollment. The explicit `--touch-id` and `--password-prompt` modes ignore stored environment passwords. Without a supplied password, a noninteractive `unlock` refuses to open a Touch ID prompt automatically. Cancellation or failure stops the command.

If Touch ID is locked out, unlock your Mac with your Mac login password, then retry. You can also run `vaultwarden-cli unlock --password-prompt` to use your vault master password. After changing fingerprints, run `vaultwarden-cli unlock --enable-touch-id` to replace your enrollment.

Unlocking with Touch ID starts a normal saved session. There is no automatic timeout. Run `lock` before leaving your Mac unattended. [Protected items](#master-password-re-prompt) still require separate verification.

Logging in again to the same vault preserves your Touch ID enrollment. Switching accounts or servers removes the previous enrollment. Running `logout` removes both the active keys and the enrollment.

The login Keychain stores the encrypted enrollment separately from the active session. Apple's CryptoKit uses HPKE with P-256, SHA-256 and AES-GCM to encrypt the user vault key for a device-bound Secure Enclave key. The private key operation requires the current fingerprint set. The enrollment is bound to the server, account and encrypted vault key. Neither enrollment nor biometric unlock writes a plaintext key file, even when the legacy file fallback is enabled. The master password is never saved.

### Master password re-prompt

When an item has **Master password re-prompt** enabled in your vault, the CLI asks for your master password before revealing its values, even after a password or Touch ID unlock. It ignores `VAULTWARDEN_PASSWORD` for this check.

On macOS, you can substitute a fresh fingerprint approval for each protected item. First enroll with `vaultwarden-cli unlock --enable-touch-id`. Then set `"touch_id_reprompt": true` in the existing `~/Library/Application Support/com.vaultwarden.vaultwarden-cli/config.json`. Keep the other fields intact. Set it to `false` to return to password verification. The preference resets on logout or when you switch vaults.

Without an enrollment, the CLI asks for your master password. Cancelling or failing a prompt stops the command. Approvals never carry over to another command. Multiple placeholders for the same item share one approval within a single `interpolate` command.

Protected values require a terminal on both stdin and stderr. This applies to `get`, TOTP, `get-uri`, JSON listings, `run`, `run-uri` and `interpolate`, including with `--skip-missing`. Plain `list` shows variable names without values. `list --search` matches protected items by name only.

Re-prompt is a client-side check. It does not add another layer of encryption to the item.

### Retrieving Secrets

```bash
# List all items (plain output: env var names)
vaultwarden-cli list
# Output:
# GITHUB_URI
# GITHUB_USERNAME
#
# MY_NOTE

# List only login items
vaultwarden-cli list --type login

# Search for items
vaultwarden-cli list --search github

# Output full item payloads as JSON
vaultwarden-cli list --json

# Get a specific item (by name or ID)
vaultwarden-cli get "My Login"

# Get item as environment variable exports
vaultwarden-cli get "My Login" --format env
# Output:
# export MY_LOGIN_URI="https://example.com"
# export MY_LOGIN_USERNAME="user@example.com"
# export MY_LOGIN_PASSWORD="secret123"

# Get just the password (useful for piping)
vaultwarden-cli get "My Login" --format value
vaultwarden-cli get "My Login" --password   # shorthand
vaultwarden-cli get "My Login" -p           # short flag

# Get just the username
vaultwarden-cli get "My Login" --format username
vaultwarden-cli get "My Login" --username   # shorthand
vaultwarden-cli get "My Login" -u           # short flag

# Get item by URI instead of name
vaultwarden-cli get-uri github.com
vaultwarden-cli get-uri github.com -p       # just password
vaultwarden-cli get-uri github.com -u       # just username
```

### Using in Scripts

```bash
# Source credentials into environment
eval $(vaultwarden-cli get "AWS Production" --format env)
aws s3 ls

# Pass password to another command
vaultwarden-cli get "Database" --format value | psql -U admin -W

# Use in a script
#!/bin/bash
DB_PASS=$(vaultwarden-cli get "Database" --format value)
mysql -u root -p"$DB_PASS" -e "SELECT 1"
```

### Running Commands with Secrets

Run commands with secrets injected as environment variables. The secrets are only available to the spawned process and do not persist in your shell.

```bash
# Run a command with secrets from an item injected as env vars
vaultwarden-cli run --name "My Login" -- printenv MY_LOGIN_USERNAME MY_LOGIN_PASSWORD

# `--name` is optional when you want to match by item name
vaultwarden-cli run "My Login" -- printenv MY_LOGIN_USERNAME MY_LOGIN_PASSWORD

# Run a command with multiple items (comma-separated)
vaultwarden-cli run --name "My Login, API Token" -- ./deploy.sh

# Run a bash script directly
vaultwarden-cli run --name "My Login" -- bash ./scripts/rotate-keys.sh

# If you need shell expansion or positional parameters, invoke a shell explicitly
vaultwarden-cli run --name "My Login" -- bash -lc 'docker compose up "$1"' -- "$1"

# Filter by organisation and/or folder instead of (or in addition to) a name
vaultwarden-cli run --org "Acme Corp" --folder "Production" -- ./deploy.sh

# Run with URI matching instead of name
vaultwarden-cli run-uri github.com -- git push

# Preview which environment variables would be injected (without values)
vaultwarden-cli run --name "My Login" --info
vaultwarden-cli run-uri github.com --info
```

Environment variables are named `{ITEM_NAME}_{FIELD}` where:
- `{ITEM_NAME}` is the item name converted to uppercase with non-alphanumeric chars replaced by underscores
- `{FIELD}` is one of: `URI`, `USERNAME`, `PASSWORD`, or custom field names

`vaultwarden-cli run` executes the command directly. Shell features like `$1`, globbing, pipes,
and variable expansion only work if you explicitly run a shell such as `bash -lc '...'`.

### Interpolating YAML

Replace placeholders like `((s3.username))` in a YAML file with Vaultwarden secrets and write to stdout.

```bash
# Replace placeholders and write to a new file
vaultwarden-cli interpolate --file config.yml > config.rendered.yml

# Safely write to a file, including replacing the input file
vaultwarden-cli interpolate --file config.yml --output config.yml

# Leave missing placeholders untouched instead of failing
vaultwarden-cli interpolate --file config.yml --skip-missing
```

Placeholders use the format `((name.component))` where:
- `name` matches a Vaultwarden item name (case-insensitive)
- `component` is `username`, `password`, `uri`, or a custom field name such as `token`

### Session Management

Saved tokens and vault keys are tied to the server, account and encrypted vault key. The CLI only reuses a stored client secret for the same server and client ID. When upgrading from a version that saved unbound credentials, run `login` with your client secret and then `unlock` once.

```bash
# Check current status
vaultwarden-cli status

# Lock the vault (clears decryption keys)
vaultwarden-cli lock

# Logout completely (clears all saved data)
vaultwarden-cli logout
```

## Output Formats

| Format | Description |
|--------|-------------|
| `json` | Full item details as JSON (default) |
| `env` | Shell export commands for URI, USERNAME, PASSWORD, and custom fields |
| `value` | Just the password, no newline |
| `username` | Just the username, no newline |

JSON output includes decrypted secret fields such as passwords, notes, custom fields, and SSH keys.
When stdout is redirected or captured, JSON output is blocked unless you pass
`--allow-plaintext-json` or set `VAULTWARDEN_ALLOW_PLAINTEXT_JSON=true`.

## Configuration

Configuration is stored in:
- Linux: `~/.config/vaultwarden-cli/`
- macOS: `~/Library/Application Support/com.vaultwarden.vaultwarden-cli/`
- Windows: `%APPDATA%\vaultwarden\vaultwarden-cli\`

Client secrets are stored securely using the system keyring (libsecret on Linux, Keychain on macOS, Credential Manager on Windows).

### Linux: D-Bus Secret Service (keyring)

On Linux, secure client-secret storage requires:
- A user D-Bus session
- A Secret Service provider (for example `gnome-keyring`)

If you see an error like `org.freedesktop.DBus.Error.ServiceUnknown` for `org.freedesktop.secrets`, install keyring support:

```bash
# Arch Linux
sudo pacman -S dbus libsecret gnome-keyring

# Ubuntu/Debian
sudo apt update
sudo apt install -y dbus-user-session libsecret-1-0 gnome-keyring

# RHEL/CentOS/Fedora
sudo dnf install -y dbus-daemon libsecret gnome-keyring
```

Verify the service is available in your user session:

```bash
busctl --user list | grep org.freedesktop.secrets
```

If you run in a headless/minimal environment without Secret Service, `vaultwarden-cli` still works, but you may need to pass `--client-secret` on login.

## Security

- Master password is never stored.
- Client secrets and unlocked vault keys are stored in the system keyring when available.
- By default, `unlock` fails if the system keyring cannot save the vault keys. Touch ID enrollment and unlock always require a working login Keychain.
- The legacy plaintext `keys.json` fallback is disabled by default. Set `VAULTWARDEN_ALLOW_INSECURE_KEY_FILE=true` only when you intentionally accept owner-only but unencrypted key storage for an isolated compatibility/test environment.
- Token storage can fall back to `tokens.json` when the keyring is unavailable. If a record exceeds the keyring size limit, the command fails without writing the oversized record to a file.
- Decryption keys can be cleared at any time with `lock`
- The CLI uses Rust crates for vault decryption. On macOS, Touch ID uses Apple's CryptoKit and Secure Enclave to protect the vault key.

## Building

Requirements:
- Rust 1.88+
- On macOS, Swift and the macOS 14 SDK or newer
- On Linux: `libdbus-1-dev` and `libsecret-1-dev` for keyring support

```bash
cargo build --release
```

Run the opt-in hardware test in a terminal with `VAULTWARDEN_LIVE_TEST_URL` and `VAULTWARDEN_LIVE_ADMIN_TOKEN` set for a disposable server. It uses a disposable macOS Keychain and requests three Touch ID approvals for enrollment, unlock and access to a protected item.

```bash
cargo test --test live_tests -- --ignored session::touch_id_round_trip
```

## Tested On

- Arch Linux
- macOS on Apple Silicon (including Touch ID)

## Disclaimer

This project was written with the assistance of AI (Claude). While it has been tested and works, please review the code and use at your own risk. Contributions and bug reports are welcome.

## License

MIT

## Acknowledgments

- [Vaultwarden](https://github.com/dani-garcia/vaultwarden) - Bitwarden-compatible server
- [Bitwarden](https://bitwarden.com/) - Original password manager
