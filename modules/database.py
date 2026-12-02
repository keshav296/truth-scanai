
import sqlite3
import json
from pathlib import Path
from datetime import datetime

# Fixed database location based on this file's location
BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE = BASE_DIR / "truthscan.db"

# Permanent backup folder
BACKUP_DIR = BASE_DIR / "database_backups"


def get_connection():
    connection = sqlite3.connect(str(DATABASE), timeout=30)
    connection.row_factory = sqlite3.Row
    return connection


def create_backup(backup_type="before_change"):
    """Create a safe SQLite backup."""

    if not DATABASE.exists():
        return None

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    backup_path = BACKUP_DIR / f"{backup_type}_{timestamp}.db"

    source = sqlite3.connect(str(DATABASE), timeout=30)
    destination = sqlite3.connect(str(backup_path))

    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()

    return str(backup_path)


def create_daily_backup():
    """Create one backup per day without overwriting old backups."""

    if not DATABASE.exists():
        return None

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)

    today = datetime.now().strftime("%Y%m%d")
    daily_path = BACKUP_DIR / f"daily_{today}.db"

    if daily_path.exists():
        return str(daily_path)

    source = sqlite3.connect(str(DATABASE), timeout=30)
    destination = sqlite3.connect(str(daily_path))

    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()

    return str(daily_path)


def initialize_db():
    """Create missing tables without deleting existing records."""

    DATABASE.parent.mkdir(parents=True, exist_ok=True)

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_type TEXT,
                input_data TEXT,
                risk_score INTEGER,
                risk_level TEXT,
                result_data TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS file_references (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                sha256 TEXT UNIQUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.commit()

    finally:
        connection.close()

    create_daily_backup()


def save_analysis(analysis_type, input_data, result):
    """Create backup before saving a new analysis."""

    create_backup("before_analysis")

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO analysis_history
            (analysis_type, input_data, risk_score, risk_level, result_data)
            VALUES (?, ?, ?, ?, ?)
        """, (
            analysis_type,
            input_data,
            result.get("risk_score", 0),
            result.get("risk_level", "Unknown"),
            json.dumps(result)
        ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_history():
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT * FROM analysis_history
            ORDER BY id DESC
        """)

        return cursor.fetchall()

    finally:
        connection.close()


def get_recent_history(limit=5):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT id, analysis_type, input_data,
                   risk_score, risk_level, created_at
            FROM analysis_history
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return cursor.fetchall()

    finally:
        connection.close()


def get_statistics():
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("SELECT COUNT(*) FROM analysis_history")
        total = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM analysis_history
            WHERE risk_level = 'High'
        """)
        high = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM analysis_history
            WHERE risk_level = 'Medium'
        """)
        medium = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM analysis_history
            WHERE risk_level = 'Low'
        """)
        low = cursor.fetchone()[0]

        return {
            "total": total,
            "high": high,
            "medium": medium,
            "low": low
        }

    finally:
        connection.close()


def get_risk_distribution():
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT risk_level, COUNT(*)
            FROM analysis_history
            WHERE analysis_type IN ('Text Analysis', 'URL Analysis')
            AND risk_level IN ('High', 'Medium', 'Low')
            GROUP BY risk_level
        """)

        rows = cursor.fetchall()

        distribution = {
            "High": 0,
            "Medium": 0,
            "Low": 0
        }

        for level, count in rows:
            distribution[level] = count

        total = sum(distribution.values())

        percentages = {
            level: round((count / total) * 100, 1) if total else 0
            for level, count in distribution.items()
        }

        return {
            "counts": distribution,
            "percentages": percentages,
            "total": total
        }

    finally:
        connection.close()


def get_record(record_id):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            "SELECT * FROM analysis_history WHERE id = ?",
            (record_id,)
        )

        record = cursor.fetchone()

        return dict(record) if record else None

    finally:
        connection.close()


def save_file_reference(filename, sha256):
    create_backup("before_reference")

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT OR IGNORE INTO file_references
            (filename, sha256)
            VALUES (?, ?)
        """, (filename, sha256))

        saved = cursor.rowcount > 0
        connection.commit()

        return saved

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def check_file_reference(sha256):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT * FROM file_references
            WHERE sha256 = ?
        """, (sha256,))

        reference = cursor.fetchone()

        return dict(reference) if reference else None

    finally:
        connection.close()
