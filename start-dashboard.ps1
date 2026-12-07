# Starts the log-watch dashboard in the background and opens it in your browser.
# Right-click this file and choose Run with PowerShell.
# pythonw is Python without a console window, so nothing is left open.
$folder = $PSScriptRoot
$pythonw = Join-Path $folder ".venv\Scripts\pythonw.exe"
if (-not (Test-Path $pythonw)) {
    $pythonw = "pythonw"
}
Start-Process -FilePath $pythonw -ArgumentList "dashboard.py", "--open" -WorkingDirectory $folder
