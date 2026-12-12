$ErrorActionPreference = 'Stop'

Write-Host "`n=== TrustVault setup ===" -ForegroundColor Cyan
if (-not (Test-Path ".venv")) {
    py -m venv .venv
}
& .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Write-Host "`nStarting TrustVault at http://127.0.0.1:8000" -ForegroundColor Green
uvicorn app.main:app --reload
