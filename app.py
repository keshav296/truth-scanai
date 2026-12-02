
from flask import Flask, render_template, request, send_file, abort
from datetime import datetime

from modules.text_analysis import analyze_text
from modules.url_analysis import analyze_url
from modules.file_analysis import analyze_file
from modules.image_analysis import analyze_image

from modules.database import (
    initialize_db,
    save_analysis,
    get_history,
    get_statistics,
    get_recent_history,
    get_risk_distribution,
    get_record,
    save_file_reference,
    check_file_reference
)

from modules.report_generator import generate_report


app = Flask(__name__)

# Maximum upload size: 16 MB
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# Initialize database
initialize_db()


# FILE SIZE ERROR
@app.errorhandler(413)
def file_too_large(error):
    return "Upload failed: Maximum file size allowed is 16 MB.", 413


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/")
def home():

    stats = get_statistics()
    recent_records = get_recent_history(5)
    risk_distribution = get_risk_distribution()

    # Analysis Type Distribution
    analysis_types = {
        "Text Analysis": 0,
        "URL Analysis": 0,
        "File Analysis": 0,
        "Photo Analysis": 0
    }

    all_records = get_history()

    for record in all_records:

        analysis_type = record["analysis_type"]

        if analysis_type in analysis_types:
            analysis_types[analysis_type] += 1

    # Calculate percentages
    analysis_type_total = sum(analysis_types.values())

    analysis_type_percentages = {}

    for name, count in analysis_types.items():

        if analysis_type_total > 0:
            percentage = round(
                (count / analysis_type_total) * 100
            )
        else:
            percentage = 0

        analysis_type_percentages[name] = percentage

    return render_template(
        "index.html",
        stats=stats,
        recent_records=recent_records,
        risk_distribution=risk_distribution,
        analysis_types=analysis_types,
        analysis_type_percentages=analysis_type_percentages,
        analysis_type_total=analysis_type_total
    )


# ==========================================
# TEXT ANALYSIS
# ==========================================

@app.route("/text-analysis", methods=["GET", "POST"])
def text_analysis():

    result = None

    if request.method == "POST":

        user_text = request.form.get("user_text", "")

        result = analyze_text(user_text)

        if result.get("risk_level") != "No Input":
            save_analysis(
                "Text Analysis",
                user_text,
                result
            )

    return render_template(
        "text_analysis.html",
        result=result
    )


# ==========================================
# URL ANALYSIS
# ==========================================

@app.route("/url-analysis", methods=["GET", "POST"])
def url_analysis():

    result = None

    if request.method == "POST":

        user_url = request.form.get("url", "")

        result = analyze_url(user_url)

        if result.get("risk_level") not in [
            "No Input",
            "Invalid URL"
        ]:
            save_analysis(
                "URL Analysis",
                user_url,
                result
            )

    return render_template(
        "url_analysis.html",
        result=result
    )


# ==========================================
# FILE ANALYSIS AND INTEGRITY VERIFICATION
# ==========================================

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

                saved = save_file_reference(
                    result["filename"],
                    result["sha256"]
                )

                if saved:
                    reference_message = (
                        "Reference hash saved successfully."
                    )
                else:
                    reference_message = (
                        "This file reference already exists."
                    )

            elif action == "compare":

                reference = check_file_reference(
                    result["sha256"]
                )

                integrity_status = (
                    "MATCH" if reference else "NO MATCH"
                )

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


# ==========================================
# PHOTO ANALYSIS
# ==========================================

@app.route("/photo-analysis", methods=["GET", "POST"])
def photo_analysis():

    result = None

    if request.method == "POST":

        uploaded_image = request.files.get("photo")

        result = analyze_image(uploaded_image)

        if result and not result.get("error"):

            save_analysis(
                "Photo Analysis",
                result["filename"],
                result
            )

    return render_template(
        "photo_analysis.html",
        result=result
    )


# ==========================================
# ANALYSIS HISTORY WITH SEARCH AND FILTERS
# ==========================================

@app.route("/history")
def history():

    records = get_history()

    # Read filter values from URL
    search_query = request.args.get(
        "search", ""
    ).strip()

    analysis_type = request.args.get(
        "analysis_type", ""
    ).strip()

    risk_level = request.args.get(
        "risk_level", ""
    ).strip()

    date_from = request.args.get(
        "date_from", ""
    ).strip()

    date_to = request.args.get(
        "date_to", ""
    ).strip()

    # Validate date values
    for date_value in [date_from, date_to]:

        if date_value:

            try:
                datetime.strptime(
                    date_value,
                    "%Y-%m-%d"
                )

            except ValueError:

                if date_value == date_from:
                    date_from = ""

                if date_value == date_to:
                    date_to = ""

    total_records = len(records)

    filtered_records = []

    for record in records:

        # Search in analysis type and input details
        if search_query:

            searchable_text = (
                str(record["analysis_type"] or "")
                + " "
                + str(record["input_data"] or "")
            ).casefold()

            if search_query.casefold() not in searchable_text:
                continue

        # Filter by analysis type
        if analysis_type:

            if record["analysis_type"] != analysis_type:
                continue

        # Filter by risk level
        if risk_level:

            record_risk = str(
                record["risk_level"] or "Unknown"
            )

            if record_risk != risk_level:
                continue

        # Filter by starting date
        record_date = str(
            record["created_at"] or ""
        )[:10]

        if date_from and record_date < date_from:
            continue

        # Filter by ending date
        if date_to and record_date > date_to:
            continue

        filtered_records.append(record)

    return render_template(
        "history.html",
        records=filtered_records,
        total_records=total_records,
        filtered_count=len(filtered_records),
        search_query=search_query,
        selected_type=analysis_type,
        selected_risk=risk_level,
        date_from=date_from,
        date_to=date_to
    )


# ==========================================
# DOWNLOAD PDF REPORT
# ==========================================

@app.route("/download-report/<int:record_id>")
def download_report(record_id):

    record = get_record(record_id)

    if not record:
        abort(404)

    report = generate_report(record)

    return send_file(
        report,
        as_attachment=True,
        download_name=f"CyberTrace_Report_{record_id}.pdf",
        mimetype="application/pdf"
    )


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":
    app.run(debug=True)
