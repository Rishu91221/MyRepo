@echo off
setlocal enabledelayedexpansion

set "REF=C:\Users\Hrishabh's Device\Desktop\FasonRat-main\FasonRat-main\fason\app\src\main"
set "OUT=C:\Users\Hrishabh's Device\Desktop\FasonRat-main\FasonRat-main\_fason_ALL_java.txt"

if exist "%OUT%" del "%OUT%"
break > "%OUT%"

for /r "%REF%\java" %%F in (*.java) do (
  call :dump "%%F"
)

call :dump "%REF%\AndroidManifest.xml"
call :dump "%REF%\res\layout\activity_main.xml"
call :dump "%REF%\res\layout\notif_stealth.xml"
call :dump "%REF%\res\values\styles.xml"
call :dump "%REF%\res\values\strings.xml"
call :dump "%REF%\res\xml\fason_accessibility_config.xml"
call :dump "%REF%\res\xml\network_security_config.xml"
call :dump "%REF%\res\drawable\ic_notif_stealth.xml"
call :dump "%REF%\res\drawable\perm_btn_bg.xml"
call :dump "%REF%\res\drawable\perm_card_bg.xml"
call :dump "%REF%\assets\config.properties"

for %%A in ("%OUT%") do echo Dump size: %%~zA bytes
echo Opening in Notepad...
start notepad "%OUT%"
endlocal
exit /b 0

:dump
if not exist "%~1" (
  >> "%OUT%" echo.
  >> "%OUT%" echo === MISSING: %~1 ===
  exit /b 0
)
>> "%OUT%" echo.
>> "%OUT%" echo ================================================================
>> "%OUT%" echo === FILE: %~1
>> "%OUT%" echo ================================================================
>> "%OUT%" type "%~1"
exit /b 0
