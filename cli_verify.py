"""Xác minh ngoại tuyến và in kết quả JSON."""
import argparse
import json

from pq_core import verify_package


def main():
    parser = argparse.ArgumentParser(description="Xác minh gói ký ML-DSA-65")
    parser.add_argument("package")
    parser.add_argument("--trusted-fp", help="Dấu vân tay kỳ vọng từ kênh độc lập")
    parser.add_argument("--require-trusted", action="store_true",
                        help="Chỉ thành công nếu khóa có trong kho tin cậy cục bộ")
    args = parser.parse_args()
    result = verify_package(args.package, expected_fp=args.trusted_fp)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    accepted = {"valid_trusted"}
    if not args.require_trusted:
        accepted.add("valid_untrusted")
    return 0 if result["status"] in accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
