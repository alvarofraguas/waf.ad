Recorded host captures for the exec-feed wiring tests (sanitized hostnames/IPs):
- audit-php-fpm.log: complete auditd records of php-fpm (www-data, uid 33) running sh and id (nginx + PHP-FPM).
- sysmon-apache.xml: Sysmon EID 1/3/11 (Apache httpd on Windows, running as LocalSystem) including httpd -> cmd.exe -> whoami.
- sysmon-iis.xml: Sysmon EID 1/3/11 (IIS w3wp, DefaultAppPool) including w3wp -> cmd.exe -> whoami.
The captures also contain administrative WinRM PowerShell sessions; those are not site units and must not classify as site shells.
