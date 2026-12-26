set NPCAP_OEM_CREDENTIALS_DEFINED=0
if defined NPCAP_USERNAME set /A NPCAP_OEM_CREDENTIALS_DEFINED=NPCAP_OEM_CREDENTIALS_DEFINED+1
if defined NPCAP_PASSWORD set /A NPCAP_OEM_CREDENTIALS_DEFINED=NPCAP_OEM_CREDENTIALS_DEFINED+1

if "%NPCAP_OEM_CREDENTIALS_DEFINED%"=="2" (
	set NPCAP_FILE=npcap-1.60-oem.exe
) else (
	:: Silent mode is disabled for newer non-oem version
	set NPCAP_FILE=npcap-0.96.exe
)

set "CURL=curl --fail --show-error --location --connect-timeout 10 --max-time 10 --retry 5 --retry-delay 0 --retry-max-time 120"
if "%NPCAP_OEM_CREDENTIALS_DEFINED%"=="2" (
	echo Using Npcap OEM version %NPCAP_FILE%
	rem npcap.com no longer uses HTTP digest auth: the credentials are posted to its login form
	rem and the session cookie it sets is used to follow the redirect to the installer
	%CURL% --cookie-jar npcap-cookies.txt --data-urlencode "customer_id=%NPCAP_USERNAME%" --data-urlencode "license_key=%NPCAP_PASSWORD%" https://npcap.com/oem/dist/%NPCAP_FILE% --output %NPCAP_FILE% || goto :fail
	if exist npcap-cookies.txt del npcap-cookies.txt
) else (
	echo Using Npcap free version %NPCAP_FILE%
	%CURL%  https://raw.githubusercontent.com/seladb/PcapPlusPlus-Deploy/e455ad26ca1365e2f32889002e309e1ab642e6cb/Packages/%NPCAP_FILE% --output %NPCAP_FILE% || goto :fail
)

%NPCAP_FILE% /S /winpcap_mode || goto :fail

if not "%NPCAP_OEM_CREDENTIALS_DEFINED%"=="2" (
	xcopy C:\Windows\System32\Npcap\*.dll C:\Windows\System32 || goto :fail
	xcopy C:\Windows\SysWOW64\Npcap\*.dll C:\Windows\SysWOW64 || goto :fail
)

%CURL% https://npcap.com/dist/npcap-sdk-1.12.zip --output npcap-sdk.zip || goto :fail
mkdir C:\Npcap-sdk
7z x .\npcap-sdk.zip -oC:\Npcap-sdk || goto :fail

exit /b 0

:fail
echo ERROR: Npcap setup failed 1>&2
exit /b 1
