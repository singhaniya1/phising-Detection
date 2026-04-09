# Phishing Detection Tool

A lightweight phishing detection web app built with the Python standard library.

## Features

- Analyze suspicious URLs or domains
- Analyze email, SMS, or chat message text
- Get a 0-100 risk score with explainable findings
- Show normalized targets, detected links, and recommended next action
- Run locally without third-party dependencies

## Run

```bash
python app.py
```

Then open `http://127.0.0.1:8000` in your browser.

## Test

```bash
python -m unittest
```

## Notes

- This tool uses heuristics, not machine learning.
- A low score does not guarantee a link is safe.
- A high score means the content should be treated cautiously and verified independently.
