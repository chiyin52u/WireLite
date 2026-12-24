@echo off
setlocal
rem Clear leftover cross-compile settings so go run builds a Windows packer.
set "GOOS="
set "GOARCH="
set "CGO_ENABLED="
go run "%~dp0pack.go" %*
exit /b %ERRORLEVEL%
