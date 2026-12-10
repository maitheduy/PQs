# pq_signer.py
import sys
import uuid
from html import escape
from pathlib import Path
from PyQt6.QtWidgets import (QApplication, QMainWindow, QTabWidget, QWidget,
    QVBoxLayout, QHBoxLayout, QPushButton, QLabel, QLineEdit, QFileDialog,
    QComboBox, QTextEdit, QMessageBox, QGroupBox, QInputDialog, QCheckBox)
from PyQt6.QtGui import QPixmap
from PyQt6.QtCore import Qt, pyqtSignal

from visual_mark import add_mark
import pq_core as core

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Ký số hậu lượng tử — ML-DSA-65 (FIPS 204)")
        self.resize(900, 650)
        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)

        self.tab_keys  = KeyManagementTab()
        self.tab_sign  = SignDocumentTab()
        self.tab_verify = VerifySignatureTab()

        self.tabs.addTab(self.tab_keys,   "1. Quản lý khóa")
        self.tabs.addTab(self.tab_sign,   "2. Ký tài liệu")
        self.tabs.addTab(self.tab_verify, "3. Xác minh chữ ký")

        # Hợp nhất luồng: tạo khóa mới -> làm mới tab ký
        self.tab_keys.key_created.connect(self.tab_sign.refresh_keys)

class KeyManagementTab(QWidget):
    key_created = pyqtSignal()

    def __init__(self):
        super().__init__()
        root = QVBoxLayout(self)

        g_create = QGroupBox("Tạo cặp khóa ML-DSA-65")
        lay = QVBoxLayout()
        self.in_name = QLineEdit(); self.in_name.setPlaceholderText("Tên người ký")
        self.in_pwd  = QLineEdit(); self.in_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self.in_pwd.setPlaceholderText("Mật khẩu bảo vệ khóa riêng")
        btn_new = QPushButton("Tạo và lưu khóa")
        btn_new.clicked.connect(self._create)
        lay.addWidget(QLabel("Tên hiển thị:")); lay.addWidget(self.in_name)
        lay.addWidget(QLabel("Mật khẩu:"));      lay.addWidget(self.in_pwd)
        lay.addWidget(btn_new)
        g_create.setLayout(lay)
        root.addWidget(g_create)

        g_list = QGroupBox("Khóa đã tạo")
        lay2 = QVBoxLayout()
        self.list_view = QTextEdit(); self.list_view.setReadOnly(True)
        hb = QHBoxLayout()
        btn_refresh = QPushButton("Tải lại"); btn_refresh.clicked.connect(self.refresh)
        btn_export  = QPushButton("Xuất khóa công khai (.pub.bin)"); btn_export.clicked.connect(self._export_pub)
        btn_trust   = QPushButton("Thêm vào danh sách TIN CẬY..."); btn_trust.clicked.connect(self._trust)
        hb.addWidget(btn_refresh); hb.addWidget(btn_export); hb.addWidget(btn_trust)
        lay2.addWidget(self.list_view); lay2.addLayout(hb)
        g_list.setLayout(lay2)
        root.addWidget(g_list)

        self.refresh()

    def refresh(self):
        keys = core.list_keys()
        trusted = core.get_trusted()
        lines = []
        for k in keys:
            fp = k["fingerprint"]
            mark = "★ ĐÃ TIN CẬY" if fp in trusted else "chưa tin cậy"
            verified = trusted[fp]["verified_name"] if fp in trusted else ""
            lines.append(f"[{mark}] {k['name']} | FP: {fp}")
            if verified:
                lines.append(f"    Danh tính đã xác thực: {verified}")
        self.list_view.setText("\n".join(lines) or "(chưa có khóa)")

    def _create(self):
        name = self.in_name.text().strip()
        pwd  = self.in_pwd.text()
        if not name or not pwd:
            QMessageBox.warning(self, "Thiếu dữ liệu", "Nhập tên và mật khẩu."); return
        try:
            fp = core.create_keypair(name, pwd)
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Lỗi tạo khóa", str(error))
            return
        QMessageBox.information(self, "Đã tạo",
            f"Đã tạo khóa cho '{name}'.\nFingerprint:\n{fp}")
        self.in_name.clear(); self.in_pwd.clear()
        self.refresh()
        self.key_created.emit()

    def _export_pub(self):
        keys = core.list_keys()
        if not keys:
            QMessageBox.information(self, "Thông báo", "Chưa có khóa."); return
        names = [f"{k['name']} ({k['fingerprint'][:12]}...)" for k in keys]
        idx, ok = QInputDialog.getItem(self, "Xuất khóa công khai", "Chọn khóa:", names, 0, False)
        if not ok: return
        k = keys[names.index(idx)]
        out, _ = QFileDialog.getSaveFileName(self, "Lưu .pub.bin",
            f"{k['name']}.pub.bin", "Public Key (*.pub.bin)")
        if out:
            Path(out).write_bytes(core.load_pubkey(k["fingerprint"]))

    def _trust(self):
        path, _ = QFileDialog.getOpenFileName(self, "Chọn .pub.bin để tin cậy",
            "", "Public Key (*.pub.bin)")
        if not path: return
        try:
            with Path(path).open("rb") as stream:
                pub = stream.read(core.PUBLIC_KEY_SIZE + 1)
            if len(pub) != core.PUBLIC_KEY_SIZE:
                raise ValueError("Tệp khóa công khai có kích thước sai.")
        except (ValueError, OSError) as error:
            QMessageBox.critical(self, "Lỗi nhập khóa", str(error))
            return
        fp = core.pubkey_fingerprint(pub)
        name, ok = QInputDialog.getText(self, "Xác thực danh tính",
            f"Fingerprint:\n{fp}\n\n"
            f"Đối chiếu qua kênh độc lập (website trường, cuộc họp, ...), "
            f"rồi nhập TÊN ĐÃ XÁC THỰC của chủ khóa:")
        if not ok or not name.strip(): return
        try:
            core.add_trusted(pub, name.strip())
        except (ValueError, OSError) as error:
            QMessageBox.critical(self, "Lỗi ghi nhận khóa", str(error))
            return
        QMessageBox.information(self, "Đã tin cậy",
            f"Đã ghi nhận danh tính '{name.strip()}' cho fingerprint {fp[:16]}...")
        self.refresh()

class SignDocumentTab(QWidget):
    def __init__(self):
        super().__init__()
        root = QHBoxLayout(self)

        left = QVBoxLayout()
        self.btn_file = QPushButton("1. Chọn tệp (PDF / PNG / JPEG)")
        self.btn_file.clicked.connect(self._pick_file)
        self.lbl_info = QLabel("Chưa chọn tệp.")
        self.preview = QLabel("Bản xem trước (chỉ là hiển thị,\n"
                              "không phải dữ liệu để xác minh)")
        self.preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview.setFixedSize(420, 420)
        self.preview.setStyleSheet("border:1px solid #888;")
        self.preview.setWordWrap(True)
        left.addWidget(self.btn_file); left.addWidget(self.lbl_info)
        left.addWidget(self.preview)
        root.addLayout(left, 1)

        right = QVBoxLayout()
        self.combo = QComboBox()
        self.visual_mark = QCheckBox("Thêm ô xác minh vào bản được ký")
        self.visual_mark.setChecked(True)
        self.pwd = QLineEdit(); self.pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self.btn_sign = QPushButton("2. Ký và xuất gói ZIP")
        self.btn_sign.clicked.connect(self._sign)
        right.addWidget(QLabel("Khóa người ký:")); right.addWidget(self.combo)
        right.addWidget(self.visual_mark)
        right.addWidget(QLabel("Mật khẩu khóa:")); right.addWidget(self.pwd)
        right.addWidget(self.btn_sign); right.addStretch()
        root.addLayout(right, 1)

        self._file_path = None
        self._file_bytes = None
        self._file_name = None
        self.refresh_keys()

    def refresh_keys(self):
        cur = self.combo.currentData()
        self.combo.clear()
        for k in core.list_keys():
            self.combo.addItem(f"{k['name']} ({k['fingerprint'][:10]}...)",
                               k["fingerprint"])
        if cur:
            i = self.combo.findData(cur)
            if i >= 0: self.combo.setCurrentIndex(i)

    def _pick_file(self):
        p, _ = QFileDialog.getOpenFileName(self, "Chọn tài liệu", "",
            "Documents (*.pdf *.png *.jpg *.jpeg)")
        if not p: return
        self._file_path = p
        self._file_name = Path(p).name
        self._file_bytes = None
        try:
            with Path(p).open("rb") as stream:
                data = stream.read(core.MAX_DOCUMENT_SIZE + 1)
            if not 0 < len(data) <= core.MAX_DOCUMENT_SIZE:
                raise ValueError("Kích thước tệp vượt giới hạn hoặc tệp rỗng.")
            self._file_bytes = data
        except (OSError, ValueError) as error:
            self.lbl_info.setText("Chưa chọn tài liệu hợp lệ.")
            self.preview.clear()
            QMessageBox.critical(self, "Lỗi đọc tài liệu", str(error))
            return
        size = len(self._file_bytes)
        self.lbl_info.setText(f"Tệp: {self._file_name}\n"
                              f"Kích thước: {size} byte\n"
                              f"SHA-256: {core.sha256_bytes(self._file_bytes)[:24]}...")
        if p.lower().endswith(('.png','.jpg','.jpeg')):
            pm = QPixmap()
            pm.loadFromData(self._file_bytes)
            pm = pm.scaled(self.preview.size(),
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation)
            self.preview.setPixmap(pm)
        else:
            self.preview.setText("(Xem trước PDF không khả dụng trong bản này)")

    def _sign(self):
        if self._file_bytes is None:
            QMessageBox.warning(self, "Lỗi", "Chưa chọn tệp."); return
        fp = self.combo.currentData()
        pwd = self.pwd.text()
        if not fp:
            QMessageBox.warning(self, "Lỗi", "Chưa có khóa nào."); return
        if not pwd:
            QMessageBox.warning(self, "Lỗi", "Nhập mật khẩu khóa."); return
        try:
            doc_id = str(uuid.uuid4())
            data, name = self._file_bytes, self._file_name
            if self.visual_mark.isChecked():
                data, name = add_mark(data, name, doc_id)
            man_b, sig, pub, fb, fn = core.sign_bytes(data, name, fp, pwd, doc_id=doc_id)
        except Exception as e:
            QMessageBox.critical(self, "Lỗi", f"Không ký được tài liệu: {e}"); return

        out, _ = QFileDialog.getSaveFileName(self, "Lưu gói ZIP",
            f"signed_{Path(fn).stem}.zip", "ZIP (*.zip)")
        if not out: return
        try:
            if Path(out).resolve() == Path(self._file_path).resolve():
                raise ValueError("Hãy lưu gói ZIP ở đường dẫn khác với tài liệu đầu vào.")
            core.export_package(out, man_b, sig, pub, fb, fn)
        except (ValueError, OSError) as error:
            QMessageBox.critical(self, "Lỗi xuất gói", str(error))
            return
        self.pwd.clear()
        QMessageBox.information(self, "Thành công",
            f"Đã ký và xuất:\n{out}\n\n"
            f"Gói chứa đúng tệp đã ký, bản kê, chữ ký tách rời, "
            f"và khóa công khai để tham chiếu.")

class VerifySignatureTab(QWidget):
    def __init__(self):
        super().__init__()
        root = QVBoxLayout(self)
        self.btn = QPushButton("1. Mở gói ZIP đã ký")
        self.btn.clicked.connect(self._verify)
        self.out = QTextEdit(); self.out.setReadOnly(True)
        self.note = QLabel(
            "Ghi chú sư phạm: Chữ ký hậu lượng tử chỉ xác nhận "
            "(i) nội dung đã ký và (ii) khóa dùng để ký. "
            "Thẩm quyền cấp chứng nhận phải được thiết lập bằng "
            "quy trình tin cậy riêng của đơn vị cấp (ví dụ: công bố "
            "fingerprint khóa trên website chính thức).")
        self.note.setWordWrap(True)
        self.note.setStyleSheet("color:#555; font-style:italic;")
        root.addWidget(self.btn); root.addWidget(self.out); root.addWidget(self.note)

    def _verify(self):
        p, _ = QFileDialog.getOpenFileName(self, "Chọn gói ZIP", "", "ZIP (*.zip)")
        if not p: return
        r = core.verify_package(p)
        self._render(r)

    def _render(self, r):
        palette = {
            "valid_trusted":     ("#0a7", "✅ CHỮ KÝ HỢP LỆ — DANH TÍNH ĐÃ XÁC NHẬN"),
            "valid_untrusted":   ("#c70", "⚠️ CHỮ KÝ HỢP LỆ — DANH TÍNH CHƯA XÁC NHẬN"),
            "file_modified":     ("#c00", "❌ TỆP ĐÃ BỊ SỬA HOẶC KHÔNG KHỚP"),
            "invalid_signature": ("#c00", "❌ CHỮ KÝ KHÔNG HỢP LỆ"),
            "pubkey_mismatch":   ("#c00", "❌ KHÓA KHÔNG KHỚP KỲ VỌNG"),
            "structure_error":   ("#c00", "❌ GÓI SAI CẤU TRÚC"),
        }
        color, title = palette.get(r["status"], ("#000", r["status"]))
        lines = [f'<span style="color:{color};font-weight:bold;font-size:15px;">{title}</span>',
                 f'<br><b>Thông điệp:</b> {escape(r["message"])}']
        if r.get("trusted_name"):
            lines.append(f'<br><b>Danh tính đã xác thực:</b> {escape(r["trusted_name"])}')
        if r.get("claimed_name"):
            lines.append(f'<br><b>Tên tự khai trong bản kê:</b> {escape(r["claimed_name"])}')
        if r.get("fingerprint"):
            lines.append(f'<br><b>Fingerprint khóa:</b> {escape(r["fingerprint"])}')
        if r.get("doc_id"):
            lines.append(f'<br><b>doc_id:</b> {escape(r["doc_id"])}')
        self.out.setHtml("".join(lines))

if __name__ == "__main__":
    app = QApplication(sys.argv)
    w = MainWindow()
    w.show()
    sys.exit(app.exec())