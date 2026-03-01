@echo off
echo ============================================================
echo  rat64pe - ImGui + DirectX11 build
echo  Run from: x64 Native Tools Command Prompt for VS
echo ============================================================
echo.

REM ── Compile resource file (app icon) ─────────────────────────
rc /fo rat64pe.res rat64pe.rc
if %ERRORLEVEL% NEQ 0 (
    echo  Warning: Resource compile failed - building without icon.
    set RESFILE=
) else (
    set RESFILE=rat64pe.res
)

REM ── Compile all sources ──────────────────────────────────────
cl /EHsc /W3 /O2 /std:c++17 /utf-8 ^
   /I. ^
   rat64pe_imgui.cpp ^
   imgui.cpp ^
   imgui_draw.cpp ^
   imgui_tables.cpp ^
   imgui_widgets.cpp ^
   backends\imgui_impl_win32.cpp ^
   backends\imgui_impl_dx11.cpp ^
   /link ^
   %RESFILE% ^
   user32.lib kernel32.lib d3d11.lib dxgi.lib ^
   comdlg32.lib shell32.lib ^
   /SUBSYSTEM:WINDOWS /MACHINE:X64 /OUT:rat64pe.exe

if %ERRORLEVEL%==0 (
    echo.
    echo  Build successful!  rat64pe.exe is ready.
    echo  Run it and drag-drop any .exe/.dll/.sys onto the window.
) else (
    echo.
    echo  Build failed.
    echo  Make sure you are in x64 Native Tools Command Prompt for VS
    echo  and that all ImGui .cpp/.h files are in this folder.
)
pause
