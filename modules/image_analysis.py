"""Model-free image metadata and forensic-indicator analysis."""
import hashlib
import io
import os

from PIL import Image, ExifTags, UnidentifiedImageError

MAX_IMAGE_SIZE = 16 * 1024 * 1024
ALLOWED_FORMATS = {"JPEG", "PNG"}


def _safe_exif_value(value):
    if isinstance(value, bytes):
        return f"{len(value)} bytes (binary data)"
    if isinstance(value, (str, int, float, bool)):
        return str(value)[:300]
    if isinstance(value, tuple):
        return ", ".join(str(item) for item in value[:10])[:300]
    return str(value)[:300]


def analyze_image(uploaded_file):
    if not uploaded_file or not uploaded_file.filename:
        return {"error": "Please select an image to analyze."}

    original_name = os.path.basename(uploaded_file.filename.replace("\\", "/"))
    if not original_name or "." not in original_name:
        return {"error": "Invalid image filename."}

    try:
        image_bytes = uploaded_file.read(MAX_IMAGE_SIZE + 1)
    except Exception:
        return {"error": "Unable to read the uploaded image."}

    if not image_bytes:
        return {"error": "The selected image is empty."}
    if len(image_bytes) > MAX_IMAGE_SIZE:
        return {"error": "Image exceeds the 16 MB upload limit."}

    try:
        with Image.open(io.BytesIO(image_bytes)) as image:
            image_format = image.format
            if image_format not in ALLOWED_FORMATS:
                return {"error": "Unsupported image. Please upload a valid JPG or PNG image."}
            image.verify()

        with Image.open(io.BytesIO(image_bytes)) as image:
            width, height = image.size
            if width <= 0 or height <= 0 or width * height > 40_000_000:
                return {"error": "Image dimensions are invalid or exceed the 40-megapixel safety limit."}
            image.load()  # Force full decoding to reject truncated/corrupt files.
            exif_data = image.getexif()
            exif = {}
            for key, value in exif_data.items():
                tag_name = ExifTags.TAGS.get(key, str(key))
                exif[tag_name] = _safe_exif_value(value)

        extension = os.path.splitext(original_name)[1].lower()
        expected_extension = ".jpg" if image_format == "JPEG" else ".png"
        extension_matches = extension in ({".jpg", ".jpeg"} if image_format == "JPEG" else {".png"})

    except (UnidentifiedImageError, OSError, ValueError):
        return {"error": "The uploaded file is not a valid or supported image."}

    indicators = []
    if not exif:
        indicators.append({
            "category": "Metadata",
            "keyword": "No EXIF metadata found. This is common for edited, exported, and privacy-stripped images and does not prove manipulation."
        })
    else:
        indicators.append({
            "category": "Metadata",
            "keyword": f"{len(exif)} EXIF metadata field(s) found. Metadata can be changed and is not proof of authenticity."
        })

    if not extension_matches:
        indicators.append({
            "category": "File consistency",
            "keyword": f"Filename extension does not match detected image format ({image_format})."
        })

    ela_result = {
        "status": "Not available for PNG images",
        "mean_difference": None,
        "explanation": "ELA is a visual comparison heuristic, not proof that an image was edited."
    }

    if image_format == "JPEG":
        try:
            with Image.open(io.BytesIO(image_bytes)) as source:
                rgb = source.convert("RGB")
                recompressed_buffer = io.BytesIO()
                rgb.save(recompressed_buffer, format="JPEG", quality=90)
                with Image.open(io.BytesIO(recompressed_buffer.getvalue())) as recompressed:
                    from PIL import ImageChops, ImageStat
                    difference = ImageChops.difference(rgb, recompressed.convert("RGB"))
                    mean_difference = round(sum(ImageStat.Stat(difference).mean) / 3, 3)
            ela_result = {
                "status": "Comparison generated",
                "mean_difference": mean_difference,
                "explanation": "The value measures average pixel difference after recompression. It has no universal edited/not-edited threshold and must not be treated as a verdict."
            }
            indicators.append({
                "category": "ELA comparison",
                "keyword": f"JPEG recompression mean pixel difference: {mean_difference}. This value alone cannot establish editing."
            })
        except Exception:
            ela_result["status"] = "Could not generate comparison"

    return {
        "filename": original_name,
        "format": image_format,
        "extension": extension,
        "extension_matches_format": extension_matches,
        "file_size": len(image_bytes),
        "width": width,
        "height": height,
        "exif": exif,
        "exif_count": len(exif),
        "sha256": hashlib.sha256(image_bytes).hexdigest(),
        "ela": ela_result,
        "ai_generated_assessment": "Not assessed — no AI detection model is installed.",
        "editing_assessment": "Inconclusive — indicators require human review.",
        "indicators": indicators,
        "message": "Image metadata and forensic indicators were extracted. These checks cannot prove whether an image is genuine, AI-generated, or edited."
    }
