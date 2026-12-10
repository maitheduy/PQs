"""Thêm ô hướng dẫn xác minh trước khi ký bản hiển thị."""
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


def add_mark(data, name, doc_id):
    lines = ("ML-DSA-65 | VERIFY WITH SIGNED ZIP", f"Document ID: {doc_id}")
    if Path(name).suffix.lower() == ".pdf":
        import pymupdf
        with pymupdf.open(stream=data, filetype="pdf") as pdf:
            if pdf.needs_pass or not len(pdf):
                raise ValueError("Cần PDF có ít nhất một trang và không khóa bằng mật khẩu.")
            page = pdf.new_page(width=595, height=160)
            page.insert_text((36, 56), lines[0], fontsize=14, color=(0.07, 0.15, 0.28))
            page.insert_text((36, 84), lines[1], fontsize=11)
            return pdf.tobytes(deflate=True), f"{Path(name).stem}-pq.pdf"

    with Image.open(BytesIO(data)) as source:
        if getattr(source, "n_frames", 1) != 1:
            raise ValueError("Chỉ hỗ trợ đóng dấu ảnh một khung hình.")
        source = source.convert("RGBA")
        font = ImageFont.load_default(size=max(14, min(32, source.width // 48)))
        width = max(source.width, int(max(font.getlength(line) for line in lines)) + 32)
        image = Image.new("RGB", (width, source.height + font.size * 3 + 24), "#fff9eb")
        image.paste(source, ((width - source.width) // 2, 0), source)
        draw = ImageDraw.Draw(image)
        for row, line in enumerate(lines):
            draw.text((16, source.height + 10 + row * (font.size + 8)),
                      line, font=font, fill="#142749")
        out = BytesIO()
        image.save(out, format="PNG")
        return out.getvalue(), f"{Path(name).stem}-pq.png"
