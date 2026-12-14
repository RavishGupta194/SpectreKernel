import os
import time
import hashlib
import shutil
import stat
import signal
import subprocess

# Dedicated secure vault directory for baseline backups
def get_default_vault():
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    return "/var/lib/spectre/fim_vault" if is_root else os.path.expanduser("~/.spectre/fim_vault")

DEFAULT_SECURE_VAULT = get_default_vault()

class FileIntegrityMonitor:
    """
    SpectreKernel File Integrity Monitor (FIM) Engine
    Provides cryptographic baseline hashing, immutable backup vaulting,
    pre-rollback SHA-256 verification, and symlink-poisoning defense.
    """
    def __init__(self, target_paths, vault_dir=None, alert_callback=None):
        self.target_paths = target_paths
        self.vault_dir = vault_dir or DEFAULT_SECURE_VAULT
        self.alert_callback = alert_callback
        self.hashes = {}
        self.backups = {}
        self.modes = {}
        self._initialize_baseline()

    def _calculate_hash(self, filepath):
        """Calculates cryptographic SHA-256 hash without following symlinks."""
        try:
            if not os.path.exists(filepath) or os.path.islink(filepath):
                return None
            sha256 = hashlib.sha256()
            with open(filepath, 'rb') as f:
                while chunk := f.read(8192):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except (PermissionError, FileNotFoundError, OSError):
            return None

    def _initialize_baseline(self):
        """Creates secure backup vault with restricted permissions (0o700) and stores hashed baselines."""
        try:
            os.makedirs(self.vault_dir, mode=0o700, exist_ok=True)
            try:
                os.chmod(self.vault_dir, 0o700)
            except OSError:
                pass
        except Exception:
            # Fallback to user-isolated directory
            self.vault_dir = os.path.join(os.path.expanduser("~"), ".spectre_fim_vault")
            os.makedirs(self.vault_dir, mode=0o700, exist_ok=True)

        for path in self.target_paths:
            if os.path.exists(path) and not os.path.islink(path):
                file_hash = self._calculate_hash(path)
                if not file_hash:
                    continue

                self.hashes[path] = file_hash
                try:
                    self.modes[path] = stat.S_IMODE(os.stat(path).st_mode)
                except OSError:
                    self.modes[path] = 0o644

                path_hash = hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]
                base_name = os.path.basename(path).replace(":", "").replace("\\", "_").replace("/", "_")
                safe_name = f"{path_hash}_{base_name}.vault"
                backup_path = os.path.join(self.vault_dir, safe_name)

                # If backup was marked immutable from prior run, temporarily remove +i to refresh
                try:
                    subprocess.run(["chattr", "-i", backup_path], capture_output=True, timeout=2)
                except Exception:
                    pass

                try:
                    shutil.copyfile(path, backup_path)
                    # Harden backup: Read-only (0o400) and apply immutable flag (chattr +i)
                    try:
                        os.chmod(backup_path, 0o400)
                    except OSError:
                        pass
                    try:
                        subprocess.run(["chattr", "+i", backup_path], capture_output=True, timeout=2)
                    except Exception:
                        pass
                    self.backups[path] = backup_path
                    print(f"[FIM BASELINE] Monitored: {path} | SHA-256: {file_hash[:16]}... | Vault: {backup_path} [SECURE_LOCK]")
                except Exception as e:
                    print(f"[FIM WARNING] Could not vault baseline for {path}: {e}")

    def check_integrity_and_restore(self):
        """
        Validates target file against expected SHA-256 hash.
        Guards against:
        1. Blind restore: Verifies backup hash matches expected hash BEFORE rollback.
        2. Symlink poisoning: Rejects symlinked targets to prevent arbitrary file overwrites.
        3. Permission corruption: Restores canonical system permissions.
        """
        violations = []
        for path, expected_hash in list(self.hashes.items()):
            # Detect symlink poisoning attack
            if os.path.islink(path):
                alert_msg = f"CRITICAL: Symlink poisoning detected on monitored path: {path}!"
                print(f"[FIM TAMPER ALERT] {alert_msg}")
                try:
                    os.unlink(path)
                except OSError:
                    pass
                current_hash = "SYMLINK_POISONING"
            else:
                current_hash = self._calculate_hash(path)

            if current_hash != expected_hash:
                print(f"[FIM ALERT] Unauthorized Modification Detected on {path}!")
                print(f"  Expected SHA-256: {expected_hash}")
                print(f"  Tampered SHA-256: {current_hash}")

                backup = self.backups.get(path)
                if not backup or not os.path.exists(backup):
                    print(f"[FIM ERROR] Backup vault missing for {path}! Rollback aborted.")
                    continue

                # Defensive Check: Pre-verify backup hash before restoring
                backup_hash = self._calculate_hash(backup)
                if backup_hash != expected_hash:
                    print(f"[FIM CRITICAL] Backup vault integrity corrupted for {path}! Aborting restore to prevent payload delivery!")
                    continue

                # Safe Rollback: Temporarily clear target locks if any
                try:
                    subprocess.run(["chattr", "-i", path], capture_output=True, timeout=2)
                except Exception:
                    pass

                try:
                    shutil.copyfile(backup, path)
                    # Restore target file permissions
                    target_mode = self.modes.get(path, 0o644)
                    os.chmod(path, target_mode)
                    print(f"[FIM ROLLBACK SUCCESS] Restored {path} from secure baseline vault (Mode: {oct(target_mode)}).")

                    violation_entry = {
                        "file": path,
                        "expected_hash": expected_hash,
                        "tampered_hash": current_hash,
                        "action": "AUTO_RESTORED_FROM_VERIFIED_VAULT"
                    }
                    violations.append(violation_entry)

                    if self.alert_callback:
                        self.alert_callback(violation_entry)
                except Exception as e:
                    print(f"[FIM ERROR] Failed restoring {path}: {e}")

        return violations

if __name__ == "__main__":
    print(" 🔒 SpectreKernel File Integrity Monitor (FIM) Active")
    monitored = ['/etc/passwd', '/etc/hosts']
    fim = FileIntegrityMonitor(monitored)
    while True:
        fim.check_integrity_and_restore()
        time.sleep(2)

