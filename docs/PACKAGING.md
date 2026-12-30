# LogBook Packaging & Distribution Guide

Every push to a `v*` tag builds both **installers** and clearly labeled **portable** builds via [`.github/workflows/release.yml`](../.github/workflows/release.yml).

## Release Artifacts

| Platform | File | Type |
| --- | --- | --- |
| Windows (x64) | `logbook-setup-windows-amd64.exe` | System-wide Inno Setup installer (`C:\Program Files\LogBook`) |
| Windows (x64) | `logbook-portable-windows-amd64.zip` / `.exe` | Portable (keeps data beside executable) |
| Ubuntu / Debian (x64) | `logbook_<version>_amd64.deb` | Debian package (also published to APT repo) |
| Linux (x64) | `logbook-<version>-linux-amd64.AppImage` | AppImage bundle |
| Linux (x64) | `logbook-portable-linux-amd64.tar.gz` / binary | Portable (keeps data beside executable) |
| All | `SHA256SUMS.txt` | Checksums for all release files |

---

## Data & Config Locations

- **Installed / AppImage builds** never write beside the executable:
  - **Linux:** `~/.local/share/logbook` (`logs.db`, `uploads/`) and `~/.config/logbook` (`.env`, `config.json`)
  - **Windows:** `%APPDATA%\logbook`
  - **macOS:** `~/Library/Application Support/logbook`
- **Portable builds** (filenames containing `portable`, or folders containing `.portable`, `logs.db`, `.env`, or `config.json`) keep all data next to the executable when that folder is writable.

---

## User Installation Commands

### Windows (System-Wide Installer)
Download and run `logbook-setup-windows-amd64.exe` from GitHub Releases.
It installs to `C:\Program Files\LogBook`, creates Start Menu shortcuts, optionally adds a Desktop shortcut and Windows Startup entry, and preserves user data in `%APPDATA%\logbook` on uninstall/upgrade.

### Ubuntu / Debian (APT Repository)
```bash
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://codenameamir.github.io/go-log-management-system/apt/key.gpg | sudo tee /etc/apt/keyrings/logbook.gpg > /dev/null
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/logbook.gpg] https://codenameamir.github.io/go-log-management-system/apt stable main" | sudo tee /etc/apt/sources.list.d/logbook.list
sudo apt update
sudo apt install logbook
```

Or install the `.deb` directly:
```bash
sudo apt install ./logbook_<version>_amd64.deb
```

### Arch Linux (AUR)
```bash
yay -S logbook-bin
```

### AppImage (Any Linux)
```bash
chmod +x logbook-<version>-linux-amd64.AppImage
./logbook-<version>-linux-amd64.AppImage
```

---

## One-Time Maintainer Setup

### 1. APT Repository (GitHub Pages + GPG Signing)
1. Generate a dedicated GPG key for signing APT releases:
   ```bash
   gpg --full-generate-key
   # Choose RSA (4096), name "LogBook APT", no expiration or long expiration.
   ```
2. Export the ASCII-armored private key:
   ```bash
   gpg --armor --export-secret-keys "LogBook APT"
   ```
3. In GitHub Repository **Settings → Secrets and variables → Actions**, add:
   - `APT_GPG_PRIVATE_KEY` (the exported private key)
   - `APT_GPG_PASSPHRASE` (optional, only if you set a passphrase)
4. After the first `v*` tag release creates the `gh-pages` branch, go to **Settings → Pages**:
   - Source: **Deploy from a branch**
   - Branch: `gh-pages`, folder: `/ (root)`

> Until `APT_GPG_PRIVATE_KEY` is added, the workflow still builds and publishes the APT repository, with a warning that it is unsigned.

### 2. Arch User Repository (`yay -S logbook-bin`)
1. Create an account at https://aur.archlinux.org.
2. Generate an SSH key pair for AUR:
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/aur -C "aur-logbook"
   ```
3. Add `~/.ssh/aur.pub` to your AUR account settings.
4. Perform the initial push once from your machine:
   ```bash
   git clone ssh://aur@aur.archlinux.org/logbook-bin.git
   cp packaging/aur/PKGBUILD packaging/aur/.SRCINFO logbook-bin/
   cd logbook-bin
   # Update sha256sums after the first v* release, then:
   git add PKGBUILD .SRCINFO
   git commit -m "Initial upload: logbook-bin"
   git push -u origin master
   ```
5. Add these GitHub Actions secrets so every future `v*` tag updates AUR automatically:
   - `AUR_SSH_PRIVATE_KEY` (contents of `~/.ssh/aur`)
   - `AUR_GIT_NAME` (optional, defaults to `CodeNameAmir`)
   - `AUR_GIT_EMAIL` (optional, defaults to `codenameamir@users.noreply.github.com`)

> Until `AUR_SSH_PRIVATE_KEY` is configured, the `aur` job cleanly skips without failing the release.
