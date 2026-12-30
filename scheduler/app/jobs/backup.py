"""
Automated database backup job.
Runs pg_dump via subprocess inside the scheduler container.
Only active when BACKUP_ENABLED=true in environment.
"""
import os
import logging
import subprocess
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

BACKUP_DIR = Path(os.environ.get("BACKUP_DIR", "/backups"))
POSTGRES_HOST = os.environ.get("POSTGRES_HOST", "postgres")
POSTGRES_USER = os.environ.get("POSTGRES_USER", "cyguru")
POSTGRES_DB = os.environ.get("POSTGRES_DB", "cyguru")
POSTGRES_PASSWORD = os.environ.get("POSTGRES_PASSWORD", "")
BACKUP_KEEP_DAYS = int(os.environ.get("BACKUP_KEEP_DAYS", "30"))


async def run_backup():
    if os.environ.get("BACKUP_ENABLED", "false").lower() != "true":
        logger.debug("Automated backup disabled (BACKUP_ENABLED != true)")
        return

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.utcnow().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"cyguru_backup_{timestamp}.sql.gz"
    filepath = BACKUP_DIR / filename

    logger.info(f"Starting automated backup → {filepath}")

    env = {**os.environ, "PGPASSWORD": POSTGRES_PASSWORD}
    try:
        with open(filepath, "wb") as f:
            pg_dump = subprocess.Popen(
                [
                    "pg_dump",
                    f"--host={POSTGRES_HOST}",
                    f"--username={POSTGRES_USER}",
                    "--no-password",
                    "--format=plain",
                    "--no-owner",
                    "--no-acl",
                    POSTGRES_DB,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            gzip = subprocess.Popen(
                ["gzip"],
                stdin=pg_dump.stdout,
                stdout=f,
                stderr=subprocess.PIPE,
            )
            pg_dump.stdout.close()
            gzip.communicate()
            pg_dump.wait()

        if pg_dump.returncode != 0:
            raise RuntimeError(f"pg_dump failed with code {pg_dump.returncode}")

        size = filepath.stat().st_size / 1024
        logger.info(f"Backup complete: {filename} ({size:.1f} KB)")

        _prune_old_backups()

    except Exception as e:
        logger.error(f"Backup failed: {e}")
        if filepath.exists():
            filepath.unlink()
        raise


def _prune_old_backups():
    cutoff = datetime.utcnow().timestamp() - (BACKUP_KEEP_DAYS * 86400)
    for f in BACKUP_DIR.glob("cyguru_backup_*.sql.gz"):
        if f.stat().st_mtime < cutoff:
            f.unlink()
            logger.info(f"Pruned old backup: {f.name}")
