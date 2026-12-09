@echo off
chcp 65001 >nul
echo ================================================
echo  WMPF Debugger Studio - 依赖检查
echo ================================================
echo.

set "PY=%~dp0python\python.exe"

if not exist "%PY%" (
  echo [!] 没找到内置 Python: %PY%
  echo     整包的 python\ 目录缺失，可能被杀软隔离或解压不完整。
  echo     请重新解压整包。
  goto end
)

echo [1/2] 内置 Python
"%PY%" -c "import sys; print('      Python', sys.version.split()[0])"
if errorlevel 1 (
  echo [!] 内置 Python 无法运行，请重新解压整包。
  goto end
)

echo [2/2] 内置 frida
"%PY%" -c "import frida; print('      frida', frida.__version__)"
if errorlevel 1 (
  echo.
  echo [!] 内置 frida 无法加载。
  echo     通常是杀软把 python\Lib\site-packages\frida\_frida.pyd 隔离了，
  echo     请把整包目录加入杀软白名单后重新解压。
  echo.
  echo     如果你更想用本机 Python，可以执行：
  echo         python -m pip install "frida>=17"
  echo     然后用环境变量指定：
  echo         set WMPF_PYTHON=D:\Python311\python.exe
  goto end
)

echo.
echo [OK] 依赖齐全。直接双击 WMPFStudio.exe 或 启动.bat 即可，无需安装任何东西。

:end
echo.
pause
