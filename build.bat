@echo off
rem Builds GramGNinjaSigner.exe (GramG Ninja Signer, with the GramG Ninja logo) from src\ with the C# compiler that
rem comes with Windows' .NET Framework 4.x: no SDK, no NuGet, no downloads. GitHub Actions runs this same file.
setlocal
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
cd /d "%~dp0src"
"%CSC%" /nologo /target:winexe /platform:anycpu /optimize+ /codepage:65001 /out:..\GramGNinjaSigner.exe /win32icon:gramg-ninja.ico /win32manifest:GramGNinjaSigner.manifest /r:System.Security.dll /r:System.Web.Extensions.dll /r:System.Xml.dll /r:System.Windows.Forms.dll GramGNinjaSigner.cs
exit /b %ERRORLEVEL%
