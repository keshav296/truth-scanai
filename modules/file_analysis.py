
import hashlib
import mimetypes
from werkzeug.utils import secure_filename

MAX_FILE_SIZE = 16 * 1024 * 1024


def analyze_file(uploaded_file):

    if uploaded_file is None:
        return {"error": "Please select a file."}

    if not uploaded_file.filename:
        return {"error": "Invalid file name."}

    filename = secure_filename(uploaded_file.filename)

    if not filename:
        return {"error": "File name is not valid."}

    sha256 = hashlib.sha256()
    file_size = 0

    try:
        while True:
            chunk = uploaded_file.stream.read(4096)

            if not chunk:
                break

            file_size += len(chunk)

            if file_size > MAX_FILE_SIZE:
                return {
                    "error": "File size exceeds the 16 MB limit."
                }

            sha256.update(chunk)

    except Exception:
        return {
            "error": "Unable to read the uploaded file."
        }

    if file_size == 0:
        return {
            "error": "The uploaded file is empty."
        }

    extension = ""

    if "." in filename:
        extension = "." + filename.rsplit(".", 1)[1].lower()

    mime_type, _ = mimetypes.guess_type(filename)

    return {
        "filename": filename,
        "extension": extension or "No extension",
        "file_size": file_size,
        "mime_type": mime_type or "Unknown",
        "sha256": sha256.hexdigest(),
        "message": "File analysis completed successfully."
    }
