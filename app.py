
from flask import Flask, render_template, request, send_file, abort

from modules.text_analysis import analyze_text
from modules.url_analysis import analyze_url
from modules.file_analysis import analyze_file

from modules.database import (
    initialize_db,
    save_analysis,
    get_history,
    get_statistics,
    get_record,
    save_file_reference,
    check_file_reference
)

from modules.report_generator import generate_report


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

initialize_db()


# DASHBOARD
@app.route("/")
def home():
    stats = get_statistics()
    return render_template("index.html", stats=stats)


# TEXT ANALYSIS
@app.route("/text-analysis", methods=["GET", "POST"])
def text_analysis():
    result = None

    if request.method == "POST":
        user_text = request.form.get("user_text", "")
        result = analyze_text(user_text)

        if result.get("risk_level") != "No Input":
            save_analysis("Text Analysis", user_text, result)

    return render_template("text_analysis.html", result=result)


# URL ANALYSIS
@app.route("/url-analysis", methods=["GET", "POST"])
def url_analysis():
    result = None

    if request.method == "POST":
        user_url = request.form.get("url", "")
        result = analyze_url(user_url)

        if result.get("risk_level") not in ["No Input", "Invalid URL"]:
            save_analysis("URL Analysis", user_url, result)

    return render_template("url_analysis.html", result=result)


# FILE ANALYSIS AND INTEGRITY VERIFICATION
@app.route("/file-analysis", methods=["GET", "POST"])
def file_analysis():
    result = None
    integrity_status = None
    reference_message = None

    if request.method == "POST":
        uploaded_file = request.files.get("file")
        action = request.form.get("action", "analyze")

        result = analyze_file(uploaded_file)

        if result and not result.get("error"):

            if action == "save_reference":
                save_file_reference(
                    result["filename"],
                    result["sha256"]
                )
                reference_message = (
                    "Reference hash saved successfully."
                )

            elif action == "compare":
                reference = check_file_reference(
                    result["sha256"]
                )

                if reference:
                    integrity_status = "MATCH"
                else:
                    integrity_status = "NO MATCH"

            save_analysis(
                "File Analysis",
                result["filename"],
                result
            )

    return render_template(
        "file_analysis.html",
        result=result,
        integrity_status=integrity_status,
        reference_message=reference_message
    )


# ANALYSIS HISTORY
@app.route("/history")
def history():
    records = get_history()
    return render_template("history.html", records=records)


# DOWNLOAD PDF REPORT
@app.route("/download-report/<int:record_id>")
def download_report(record_id):
    record = get_record(record_id)

    if not record:
        abort(404)

    filepath = generate_report(record)

    return send_file(
        filepath,
        as_attachment=True,
        download_name=f"TruthScan_Report_{record_id}.pdf",
        mimetype="application/pdf"
    )


if __name__ == "__main__":
    app.run(debug=True)
