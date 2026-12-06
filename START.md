# Sherlock Code — Setup and Run Guide

**Project:** Sherlock Code  
**Tagline:** Every bug leaves a clue.  
**Technology:** Python, Flask, SQLite, HTML, CSS, JavaScript  
**AI Integration:** Ollama (optional for basic execution)

## 1. Prerequisites

Install the following on your Windows machine:

- **Python 3.13** — recommended project version
- **VS Code** — recommended editor
- **Git** — optional; useful if you clone the repository

You do not need Ollama, Semgrep, or Bandit to start the basic application. These are optional tools for additional AI and security-analysis functionality.

## 2. Download the Project

Obtain `sherlock-code.zip` from the project team.

1. Extract the ZIP file.
2. Move the extracted folder to a convenient location, for example:

   `C:\dev\sherlock-code`

3. Open VS Code.
4. Select **File → Open Folder**.
5. Open the extracted `sherlock-code` project folder.

**Important:** Open the folder containing `run.py` and `requirements.txt`, not its parent folder.

## 3. Open the VS Code Terminal

Select **Terminal → New Terminal**.

Check Python:

```powershell
python --version
```

Expected output:

```text
Python 3.13.x
```

If `python` does not work, try:

```powershell
py -3.13 --version
```

## 4. Create a Virtual Environment

Run this command from the project root directory:

```powershell
py -3.13 -m venv .venv
```

This creates a virtual environment named `.venv` to keep the project's Python dependencies separate from other projects.

**You only need to create this environment once per project copy.**

## 5. Activate the Virtual Environment

In the VS Code PowerShell terminal, run:

```powershell
.venv\Scripts\Activate.ps1
```

After activation, the terminal should display `(.venv)` at the beginning of the prompt.

Example:

```text
(.venv) PS C:\dev\sherlock-code>
```

If PowerShell blocks activation, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then activate again:

```powershell
.venv\Scripts\Activate.ps1
```

This execution-policy change applies only to the current PowerShell session.

## 6. Install Project Dependencies

With the virtual environment activated, run:

```powershell
python -m pip install --upgrade pip
```

Then install the required dependencies:

```powershell
python -m pip install -r requirements.txt
```

Wait for the installation to finish successfully.

**You generally need to install these dependencies only once per virtual environment.**

An internet connection is required if the packages are not already available locally.

## 7. Run the Tests (Recommended)

Before starting the application, run:

```powershell
python -m unittest discover -s tests -t .
```

The expected result is that the test suite completes successfully. The exact test count may vary if tests are added or skipped.

If tests fail, save the terminal output and share it with the project team.

## 8. Start Sherlock Code

Make sure you are in the project root and the virtual environment is activated.

Run:

```powershell
python run.py
```

The application should start on the local Flask server.

Open your browser and visit:

**http://127.0.0.1:5000**

Keep the terminal running while you use the application.

## 9. Run Your First Investigation

1. Open Sherlock Code in your browser.
2. Select the built-in **Demo** option.
3. Start the investigation.
4. Wait for the analysis to complete.
5. Explore the available modules:

   - Security Investigation
   - Evidence / Finding Details
   - Attack Surface
   - Code Explorer / Archives
   - Case Map
   - AI Assistant
   - Deployment Readiness
   - Reports

If Ollama is not running, AI-specific stages may be skipped. The basic application and built-in analysis can still operate.

## 10. Stop the Application

Return to the VS Code terminal where the server is running.

Press:

```text
Ctrl + C
```

The Flask server will stop. You can then close the browser and VS Code.

## 11. Start the Project Next Time

You do not need to recreate the virtual environment or reinstall dependencies every time.

Open the project folder in VS Code and run:

```powershell
.venv\Scripts\Activate.ps1
```

Then:

```powershell
python run.py
```

Open http://127.0.0.1:5000 in your browser.

## 12. Troubleshooting

**Problem: `py` is not recognized**

Check that Python is installed and available in PATH. Try `python --version`.

**Problem: `Activate.ps1` is blocked**

Run the PowerShell execution-policy command from Step 5, then retry activation.

**Problem: `No module named flask`**

Activate `.venv` and run:

```powershell
python -m pip install -r requirements.txt
```

**Problem: Port 5000 is already in use**

Stop the other process running on port 5000, or close the other Sherlock Code server before restarting.

**Problem: Ollama is unavailable**

The basic application can still start. AI-powered features require Ollama and a compatible local model.

**Problem: GitHub investigation fails**

Check your internet connection. Use the built-in demo to test Sherlock Code without downloading a remote repository.

---

### Quick Command Reference

For an existing project folder with dependencies already installed:

```powershell
.venv\Scripts\Activate.ps1
python run.py
```

To stop the server: **Ctrl + C**

To run the tests:

```powershell
python -m unittest discover -s tests -t .
```

**Note:** Each teammate should create their own virtual environment on their own machine. Do not share or copy the `.venv` folder between computers.