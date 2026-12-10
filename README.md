# Email Risk Analyzer – Mail Check

## Project Description
Mail Check is a Python-based cybersecurity tool that analyzes email messages and identifies possible phishing attacks.

It checks email headers, sender information, authentication results, suspicious links, domain spoofing, urgent language, requests for sensitive information, and risky attachments.

It assigns a risk score out of 100 and classifies each email as Low, Medium, High, or Very High risk.

## Features
- Reads and analyzes `.eml` email files.
- Examines sender addresses and email headers.
- Checks SPF, DKIM, and DMARC results.
- Detects suspicious and look-alike domains.
- Identifies suspicious links and IP-based URLs.
- Detects urgency and requests for sensitive information.
- Checks for risky email attachments.
- Calculates phishing risk scores.
- Generates an HTML security audit report.

## Technologies Used
- Python 3
- HTML
- CSS

## Project Structure
```text
Email Risk Analyzer/
│
├── analyzer.py
├── mailcheck.py
├── report.py
├── check.py
├── notes.txt
├── report.html
├── Phishing_Analysis_Report.pdf
├── README.md
│
└── data/
    └── inbox/
        └── Sample .eml files
```

## How to Run

1. Open the project folder in VS Code.
2. Open the terminal.
3. Run the test file:

```bash
python check.py
```

4. Run the email analyzer and generate the report:

```bash
python mailcheck.py data/inbox --report report.html --notes notes.txt
```

5. Open `report.html` in a web browser to view the analysis.

## Risk Classification

| Score | Risk Level |
|---|---|
| 0–19 | Low |
| 20–49 | Medium |
| 50–79 | High |
| 80–100 | Very High |

## Testing
The project was tested using the provided test script. All 16 checks passed.

## Output
The program analyzes 10 sample emails and generates an HTML security audit report. The HTML report can also be saved as a PDF.

## Disclaimer
This tool is intended for educational and cybersecurity awareness purposes. Its risk scores are indicators and should not replace manual security review.