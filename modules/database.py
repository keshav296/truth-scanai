import sqlite3
import json

DATABASE = "truthscan.db"


def initialize_db():
    connection = sqlite3.connect(DATABASE)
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
    connection.close()


def save_analysis(analysis_type, input_data, result):
    connection = sqlite3.connect(DATABASE)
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
    connection.close()


def get_history():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM analysis_history
        ORDER BY id DESC
    """)

    records = cursor.fetchall()
    connection.close()

    return records


def get_recent_history(limit=5):
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, analysis_type, input_data,
               risk_score, risk_level, created_at
        FROM analysis_history
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    records = cursor.fetchall()
    connection.close()

    return records


def get_statistics():
    connection = sqlite3.connect(DATABASE)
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

    connection.close()

    return {
        "total": total,
        "high": high,
        "medium": medium,
        "low": low
    }


def get_risk_distribution():
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT risk_level, COUNT(*)
        FROM analysis_history
        WHERE analysis_type IN ('Text Analysis', 'URL Analysis')
        AND risk_level IN ('High', 'Medium', 'Low')
        GROUP BY risk_level
    """)

    rows = cursor.fetchall()
    connection.close()

    distribution = {
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for level, count in rows:
        distribution[level] = count

    total = sum(distribution.values())

    percentages = {}

    for level, count in distribution.items():
        percentages[level] = round(
            (count / total) * 100, 1
        ) if total else 0

    return {
        "counts": distribution,
        "percentages": percentages,
        "total": total
    }


def get_record(record_id):
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute(
        "SELECT * FROM analysis_history WHERE id = ?",
        (record_id,)
    )

    record = cursor.fetchone()
    connection.close()

    return dict(record) if record else None


def save_file_reference(filename, sha256):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO file_references
        (filename, sha256)
        VALUES (?, ?)
    """, (filename, sha256))

    saved = cursor.rowcount > 0

    connection.commit()
    connection.close()

    return saved


def check_file_reference(sha256):
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM file_references
        WHERE sha256 = ?
    """, (sha256,))

    reference = cursor.fetchone()
    connection.close()

    return dict(reference) if reference else None