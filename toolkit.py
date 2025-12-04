import argparse
import requests
from urllib.parse import quote_plus

# ---------------------------------------------------
# Simple XSS & SQL Injection Testing Toolkit
# ---------------------------------------------------
# USE ONLY ON SITES YOU HAVE PERMISSION TO TEST
# ---------------------------------------------------


def load_payloads(file_path: str):
    """
    Read payloads from a text file, one per line.
    Lines starting with # or empty lines are ignored.
    """
    payloads = []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                payloads.append(line)
    except FileNotFoundError:
        print(f"[!] Payload file not found: {file_path}")
    return payloads


def test_xss(base_url: str, param_name: str, payloads_file: str):
    """
    Test for basic reflected XSS by injecting payloads into a GET parameter
    and checking if the payload appears in the response.
    """
    print("\n=== XSS Testing Mode ===")
    payloads = load_payloads(payloads_file)

    if not payloads:
        print("[!] No payloads loaded. Check your xss_payloads.txt file.")
        return

    session = requests.Session()
    vulnerable_payloads = []

    for payload in payloads:
        # Build query URL: base_url?param_name=payload
        encoded_payload = quote_plus(payload)
        url = f"{base_url}?{param_name}={encoded_payload}"

        print(f"\n[>] Testing payload: {payload}")
        print(f"    URL: {url}")

        try:
            response = session.get(url, timeout=10)
            # Basic detection: if payload is reflected in response body
            if payload in response.text:
                print("    [!] Possible XSS detected (payload reflected in response)!")
                vulnerable_payloads.append(payload)
            else:
                print("    [-] No reflection detected.")
        except requests.RequestException as e:
            print(f"    [!] Request error: {e}")

    # --------- SUMMARY + REPORT SAVING ----------
    print("\n=== XSS Testing Summary ===")
    report = []
    report.append("=== XSS Testing Summary ===")
    report.append(f"Target URL: {base_url}")
    report.append(f"Parameter: {param_name}\n")

    if vulnerable_payloads:
        print("[+] Possible XSS vulnerability detected with these payloads:")
        report.append("Possible XSS vulnerability detected with:")
        for p in vulnerable_payloads:
            print(f"    - {p}")
            report.append(f"- {p}")
    else:
        print("[-] No reflected XSS detected.")
        report.append("No reflected XSS detected.")

    with open("XSS_Report.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(report))

    print("\n📄 Report saved as: XSS_Report.txt")


def test_sqli(base_url: str, param_name: str, payloads_file: str):
    """
    Test for basic SQL Injection by injecting payloads into a GET parameter
    and checking for common SQL error messages in the response.
    """
    print("\n=== SQL Injection Testing Mode ===")
    payloads = load_payloads(payloads_file)

    if not payloads:
        print("[!] No payloads loaded. Check your sqli_payloads.txt file.")
        return

    # Common SQL error fragments to search for
    sql_error_signatures = [
        "SQL syntax",          # MySQL
        "mysql_fetch",         # MySQL
        "ORA-",                # Oracle
        "ODBC",                # Generic ODBC
        "sql error",           # generic
        "syntax error",        # generic
        "Unclosed quotation mark after the character string",  # MSSQL
        "Warning: mysql_",     # PHP-MySQL
        "pg_query()",          # PostgreSQL
        "SQLite3::query()"     # SQLite
    ]

    session = requests.Session()
    vulnerable_payloads = []

    for payload in payloads:
        encoded_payload = quote_plus(payload)
        url = f"{base_url}?{param_name}={encoded_payload}"

        print(f"\n[>] Testing payload: {payload}")
        print(f"    URL: {url}")

        try:
            response = session.get(url, timeout=10)
            body_lower = response.text.lower()

            # Check if any known SQL error signature appears
            found_error = False
            for sig in sql_error_signatures:
                if sig.lower() in body_lower:
                    print(f"    [!] Possible SQL Injection detected (error: {sig})")
                    vulnerable_payloads.append((payload, sig))
                    found_error = True
                    break

            if not found_error:
                print("    [-] No typical SQL error messages detected.")
        except requests.RequestException as e:
            print(f"    [!] Request error: {e}")

    # --------- SUMMARY + REPORT SAVING ----------
    print("\n=== SQL Injection Testing Summary ===")
    report = []
    report.append("=== SQL Injection Testing Summary ===")
    report.append(f"Target URL: {base_url}")
    report.append(f"Parameter: {param_name}\n")

    if vulnerable_payloads:
        print("[+] Possible SQL Injection discovered:")
        report.append("Possible SQL Injection detected:")
        for payload, sig in vulnerable_payloads:
            print(f"    - Payload: {payload} | Error: {sig}")
            report.append(f"- Payload: {payload} | Error Detected: {sig}")
    else:
        print("[-] No SQL error-based vulnerabilities detected.")
        report.append("No SQL error-based vulnerabilities detected.")

    with open("SQLi_Report.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(report))

    print("\n📄 Report saved as: SQLi_Report.txt")


def main():
    parser = argparse.ArgumentParser(
        description="Simple XSS & SQL Injection Testing Toolkit (Educational Use Only)"
    )

    parser.add_argument(
        "--mode",
        choices=["xss", "sqli"],
        required=True,
        help="Type of test to run: xss or sqli",
    )
    parser.add_argument(
        "--url",
        required=True,
        help=(
            "Base URL of the vulnerable page (without parameters), "
            "e.g. http://localhost/vuln.php"
        ),
    )
    parser.add_argument(
        "--param",
        required=True,
        help="Name of the GET parameter to inject payloads into, e.g. search",
    )
    parser.add_argument(
        "--xss-payloads",
        default="xss_payloads.txt",
        help="Path to XSS payloads file (default: xss_payloads.txt)",
    )
    parser.add_argument(
        "--sqli-payloads",
        default="sqli_payloads.txt",
        help="Path to SQLi payloads file (default: sqli_payloads.txt)",
    )

    args = parser.parse_args()

    print("======================================")
    print("  XSS & SQLi Testing Toolkit (Simple) ")
    print("======================================")
    print(f"Target URL : {args.url}")
    print(f"Parameter  : {args.param}")
    print(f"Mode       : {args.mode}")
    print("======================================")

    if args.mode == "xss":
        test_xss(args.url, args.param, args.xss_payloads)
    elif args.mode == "sqli":
        test_sqli(args.url, args.param, args.sqli_payloads)
    else:
        print("[!] Unknown mode. Use --mode xss or --mode sqli.")


if __name__ == "__main__":
    main()
