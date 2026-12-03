# cpass

Cloud pass: save secrets once, use them as environment variables, and have them show up on every Mac through iCloud.

```bash
cpass set OPENAI_API_KEY          # prompts, input hidden
cpass run -c 'echo $OPENAI_API_KEY'
cpass run -- terraform plan       # every secret is in terraform's environment
```

## Install

```bash
brew install sidpremkumar/tap/cpass
```

Or build from source (needs Go and Xcode command line tools, macOS only):

```bash
go install github.com/sidpremkumar/cpass@latest
```

## Quick start

```bash
cpass init                  # choose a passphrase; creates the vault
cpass set GITHUB_TOKEN      # type the value, it is not echoed
cpass set DB_URL=postgres://localhost/dev
cpass ls
cpass run -c 'curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user'
```

On a second Mac, install cpass, wait for iCloud Drive to sync, then run `cpass unlock` once and enter the same passphrase. After that every command works without prompting.

> **Use single quotes with `-c`.** In `cpass run -c "echo $PAS"` your own shell expands `$PAS` before cpass starts, so it prints nothing. Write `cpass run -c 'echo $PAS'`.

## Commands

| Command | What it does |
| --- | --- |
| `cpass init` | Create a vault, in iCloud Drive when it is available |
| `cpass unlock` | Cache the vault key in this Mac's keychain (once per Mac) |
| `cpass lock` | Remove the cached key; the next command asks for the passphrase |
| `cpass set NAME [VALUE]` | Save or update a secret. Without `VALUE` it prompts, or reads stdin when piped |
| `cpass get NAME` | Print one value |
| `cpass ls [-l]` | List names (never values); `-l` adds last-updated time |
| `cpass rm NAME...` | Delete secrets |
| `cpass run [--only A,B] -c 'CMD'` | Run `CMD` in `/bin/sh` with the secrets in its environment |
| `cpass run [--only A,B] -- CMD ARGS` | Run a program directly, no shell |
| `cpass env` | Print `export NAME='value'` lines, for `eval "$(cpass env)"` |
| `cpass import FILE` | Load `NAME=VALUE` pairs from a `.env` file |
| `cpass passwd` | Change the vault passphrase |
| `cpass path` | Show where the vault file is |

`cpass run` replaces itself with your command, so exit codes, signals and interactive programs behave as if you had run the command directly. Secrets override variables of the same name already in your environment. Use `--only` to expose just the secrets a command needs.

Prefer `cpass set NAME` (hidden prompt) over `cpass set NAME VALUE`, since the second form lands in your shell history.

## How it works, and why it isn't plain iCloud Keychain

The obvious design is to store each secret as an iCloud Keychain item. macOS only allows that for apps with a provisioning profile and the keychain-sharing entitlement, which a command line tool installed from Homebrew can't have. Items marked as synchronizable are rejected with `errSecMissingEntitlement`.

So cpass syncs a file instead:

- Your secrets live in one encrypted file, `vault.cpass`, at `~/Library/Mobile Documents/com~apple~CloudDocs/CPass/`. iCloud Drive syncs it to your other Macs.
- The file is encrypted with AES-256-GCM using a random 256-bit vault key. Names, values and timestamps are all inside the ciphertext.
- The vault key is wrapped with a key derived from your passphrase using Argon2id (64 MiB, 3 passes). Apple and anyone with the file see only ciphertext, and the passphrase never leaves your head.
- Each Mac caches the vault key in its own login keychain, so you type the passphrase once per Mac, not per command.

If iCloud Drive is off, `cpass init` falls back to `~/.cpass/vault.cpass` and tells you. Set `CPASS_VAULT` to use any other path.

## Good to know

- **Keychain prompt after upgrades.** The first time a new cpass build reads the cached key, macOS may ask whether cpass can use it. Choose Always Allow. Prebuilt binaries are not signed with a stable developer identity, so macOS treats each release as a new app.
- **Lost passphrase means lost secrets.** There is no recovery. If a Mac is still unlocked you can run `cpass env` there to get the values back out.
- **Changing the passphrase** re-wraps the vault key. Other Macs keep working from their cached key until you run `cpass lock` on them.
- **Simultaneous edits on two Macs** while offline can make iCloud keep a conflicted copy (`vault 2.cpass`). cpass re-reads the vault before every write, but iCloud conflicts are resolved by iCloud, not cpass.
- **Anything you run with `cpass run` can read the secrets**, as with any environment variable. Pass only what's needed with `--only`.
- macOS only.

## Development

```bash
go test ./...
go build -ldflags "-X main.version=dev" -o cpass .
```

## Releasing

Push a tag like `v0.2.0`. The release workflow builds Apple silicon and Intel binaries, publishes a GitHub release with checksums, and updates the Homebrew formula in [sidpremkumar/homebrew-tap](https://github.com/sidpremkumar/homebrew-tap). The formula step needs a repository secret named `TAP_GITHUB_TOKEN` holding a token with write access to the tap repo; without it the workflow still publishes the release and prints the formula so you can commit it by hand.

## License

MIT
