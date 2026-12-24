# SQL Injection and DOM-Based XSS Detection in Web Source Code with AI Fix Suggestions

## Project brief

This Capstone Project 2 system scans Python, Java, and JavaScript source
files for selected security weaknesses, including SQL injection and
DOM-based XSS. It validates uploads, parses the source code, and reports
findings from the project rules and Semgrep. Optional AI review explains
selected findings and suggests fixes. Reports can be exported as XML.

## Project details

- **Author** — Nimnath Hesara Mahaarachchige
- **Programme** — Bachelor of Software Engineering
- **University** — Sunway University, Malaysia
- **Module** — Capstone Project 2 (CP2)

This CP2 project is a local web application for reviewing Python, Java and JavaScript source code. It shows findings from project rules and Semgrep alongside their source lines, rule IDs, CWE identifiers and suggested fixes. An optional OpenAI review can explain selected findings.

## Run on Windows

With Python 3.10 installed, open PowerShell in the repository root and run:

```powershell
.\setup.bat
.\start_stage5.bat --local
```

Open <http://127.0.0.1:5005/stage1>, choose a source file or ZIP, then select **Run all 5 stages**. The app accepts UTF-8 `.py`, `.java` and `.js` files. A ZIP can contain up to five source files using stored or deflated compression, with up to 5 MiB per file.

For optional Stage 5 review, run `.\start_stage5.bat`, provide an OpenAI API key at the hidden prompt or through `OPENAI_API_KEY`, and select **Include OpenAI review** before submitting. Stage 5 sends selected finding excerpts after consent. Local scans and XML export work without an API key.

## Stages

| Stage | What it does |
| --- | --- |
| [1. Upload validation](vulnlab/stage1) | Checks file types, encoding, size and ZIP contents. |
| [2. Source structure](vulnlab/stage2) | Parses Python with `ast` and Java and JavaScript with Tree-sitter. |
| [3. Project rules](vulnlab/stage3) | Runs seven project rules on supported source patterns and data flows. |
| [4. Semgrep scan](vulnlab/stage4) | Runs 22 local Semgrep Community Edition rules. |
| [5. AI review](vulnlab/stage5) | Optionally explains existing findings and suggests fixes. |

The Flask routes are in [`vulnlab/web.py`](vulnlab/web.py), the page markup is in [`templates/`](templates), and the stylesheet is in [`static/`](static). Use **Save this report as XML** to export the displayed scan.

## Examples and checks

- Upload [`samples/review_dom.js`](samples/review_dom.js) for an example of Stage 3 and Stage 4 findings. [`samples/`](samples) also contains comparison files and an example ZIP. The scanner reads these fixtures as source text.
- Upload [`static/validation-examples-cp2.zip`](static/validation-examples-cp2.zip) for the five-file labelled benchmark. The sources and labels are in [`benchmark/`](benchmark).
- Run the benchmark check from PowerShell after setup. It uses the installed Semgrep CLI.

```powershell
.\.venv\Scripts\python.exe tools\check_benchmark.py
```
