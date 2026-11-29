
import os
import hashlib
import mimetypes
from werkzeug.utils import secure_filename


def analyze_file(uploaded_file):

    if not uploaded_file or not uploaded_file.filename:
        return {
            "error": "Please select a file."
        }

    # Get safe file name
    filename = secure_filename(uploaded_file.filename)

    if not filename:
        return {
            "error": "Invalid file name."
        }

    # Get file extension
    file_extension = os.path.splitext(filename)[1].lower()

    # Estimate MIME type from extension
    mime_type, encoding = mimetypes.guess_type(filename)

    if mime_type is None:
        mime_type = "Unknown"

    # Calculate SHA-256 and file size
    sha256_hash = hashlib.sha256()
    file_size = 0

    while True:
        chunk = uploaded_file.stream.read(4096)

        if not chunk:
            break

        file_size += len(chunk)
        sha256_hash.update(chunk)

    return {
        "filename": filename,
        "extension": file_extension if file_extension else "No extension",
        "file_size": file_size,
        "mime_type": mime_type,
        "sha256": sha256_hash.hexdigest(),
        "message": "File analysis completed successfully."
    }
