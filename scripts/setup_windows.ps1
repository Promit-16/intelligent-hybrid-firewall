# Run in PowerShell. Install Npcap first (https://npcap.com) with "WinPcap API-compatible mode".
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
pytest -q
Write-Host "Done. Activate with: .\.venv\Scripts\Activate.ps1"
