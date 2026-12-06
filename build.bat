@echo off
setlocal

set BUILD_TYPE=%1
if "%BUILD_TYPE%"=="" (
    set BUILD_TYPE=Release
)

echo Building configuration: %BUILD_TYPE%

if not exist build (
    cmake -S . -B build -G "Visual Studio 17 2022"
    if errorlevel 1 goto :error
)

cmake --build build --config %BUILD_TYPE%
if errorlevel 1 goto :error

echo Build complete.
goto :eof

:error
echo Build failed.
exit /b 1


