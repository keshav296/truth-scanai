
import sqlite3
import json

DATABASE = "truthscan.db"


# INITIALIZE DATABASE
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

    # FILE INTEGRITY REFERENCES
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


# SAVE ANALYSIS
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


# GET ALL HISTORY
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


# GET DASHBOARD STATISTICS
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


# GET SINGLE RECORD BY ID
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

    if record:
        return dict(record)

    return None


# SAVE FILE REFERENCE
def save_file_reference(filename, sha256):

    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO file_references
        (filename, sha256)
        VALUES (?, ?)
    """, (filename, sha256))

    connection.commit()
    connection.close()


# CHECK FILE INTEGRITY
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

    if reference:
        return dict(reference)

    return None
