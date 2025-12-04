
🛡 XSS & SQL Injection Testing Toolkit  
Automated Web Vulnerability Scanner – Built by Tanmayy-20

This project is a lightweight and educational cybersecurity toolkit that identifies
two common web application vulnerabilities:

- Cross-Site Scripting (Reflected XSS)
- Error-Based SQL Injection

The tool automates payload injection, analyzes responses, and generates vulnerability reports.

⚠ Made for learning, VAPT practice, and authorized testing only.

-------------------------------------------------
FEATURES
-------------------------------------------------
- XSS Testing: Injects payloads and checks reflected script output
- SQL Injection Testing: Detects database error-based responses
- Auto Reporting: Saves results to .txt reports
- Editable Payload Lists: Add more payloads easily
- Beginner Friendly: CLI-based, simple & understandable

-------------------------------------------------
PROJECT STRUCTURE
-------------------------------------------------
xss_sql_toolkit/
│
├── toolkit.py               # Main script
├── xss_payloads.txt         # XSS payload list
├── sqli_payloads.txt        # SQLi payload list
├── XSS_Report.txt           # Auto generated after scan
└── SQLi_Report.txt          # Auto generated after scan

-------------------------------------------------
REQUIREMENTS
-------------------------------------------------
- Python 3.x
- Requests library

Install dependency:

pip install requests

-------------------------------------------------
HOW TO USE
-------------------------------------------------
XSS TESTING:
python toolkit.py --mode xss --url "http://localhost/vuln.php" --param search

SQL INJECTION TESTING:
python toolkit.py --mode sqli --url "http://localhost/vuln.php" --param id

After each scan, a report file will be created:
- XSS_Report.txt
- SQLi_Report.txt

-------------------------------------------------
PRACTICE TARGETS
-------------------------------------------------
DVWA → https://github.com/digininja/DVWA
bWAPP → http://www.itsecgames.com
OWASP Juice Shop → https://owasp.org/www-project-juice-shop

-------------------------------------------------
LEGAL NOTICE
-------------------------------------------------
This tool is for EDUCATIONAL PURPOSES ONLY.
Do NOT use it on live websites without permission.
Unauthorized scanning is illegal.

-------------------------------------------------
DEVELOPER INFO
-------------------------------------------------
GitHub: https://github.com/Tanmayy-20

