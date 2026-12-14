@echo off
set CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe
set SRC=%~dp0
set OUT=%USERPROFILE%\Desktop\WinPare.exe
if not "%~1"=="" set OUT=%~1

"%CSC%" /nologo /target:winexe /optimize+ /platform:anycpu ^
  /win32icon:"%SRC%winpare.ico" ^
  /win32manifest:"%SRC%app.manifest" ^
  /resource:"%SRC%index.html",WinPare.index.html ^
  /reference:System.dll ^
  /reference:System.Core.dll ^
  /reference:System.Drawing.dll ^
  /reference:System.Windows.Forms.dll ^
  /reference:System.Web.Extensions.dll ^
  /reference:System.Management.dll ^
  /reference:System.ServiceProcess.dll ^
  /reference:Microsoft.VisualBasic.dll ^
  /out:"%OUT%" ^
  "%SRC%Program.cs"

if %errorlevel%==0 (
    echo [OK] Built single-file executable: %OUT%
    dir "%OUT%"
) else (
    echo [ERR] Compilation failed!
    exit /b %errorlevel%
)
