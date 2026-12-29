@echo off
title Install the BankGuard icon
cd /d "%~dp0.."
powershell -NoProfile -Command "$folder = (Get-Location).Path; $link = (New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop') + '\BankGuard.lnk'); $link.TargetPath = $folder + '\BankGuard.bat'; $link.WorkingDirectory = $folder; $link.IconLocation = $folder + '\static\bankguard.ico'; $link.Save()"
if errorlevel 1 (
  echo The icon could not be made. You can still double-click BankGuard.bat in the project folder.
) else (
  rem Windows remembers old icons. This makes it look at the file again.
  ie4uinit.exe -show >nul 2>&1
  echo Done. There is now a BankGuard icon on your desktop. Double-click it to start everything.
)
pause
