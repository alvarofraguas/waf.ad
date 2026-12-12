# Fixtures for the Windows parsers

Text in the shape `appcmd.exe list site NAME /config /xml` and
`netsh.exe http show sslcert` print on Windows Server 2022 (English).

`appcmd-site-default.xml` and `netsh-sslcert-default.txt` carry a typical
Default Web Site record (`http|*:80:|0`, `https|*:443:|0`, one certificate
binding at `0.0.0.0:443`) written to the documented output layout. The tests
compare parsed values only.

The `-moved` pair is the same site after the move to 8080 and 8443.
`netsh-sslcert-mixed.txt` adds an IPv6 binding, a host name binding, a
central certificate store binding, and a second store. The netsh files use
CRLF line endings, as netsh prints them.

`print-*.txt` are the expected output of `attach print`.

`nft-list-80-443.txt` is the agent's table in the layout `nft list table inet
wea_attach` prints for `-map 80:8080,443:8443`. It was written to that layout,
not captured from a host. The record is whatever the host prints at attach
time and the check compares it with a later listing from the same host, so no
test depends on the exact layout.

`other-httpd.conf` (CRLF), `other-nginx.conf` (LF, the listen line indented
with a tab) and `other-tomcat-server.xml` (CRLF, no line ending after the last
line) are the lines around the listener of an Apache httpd 2.4, an nginx and a
Tomcat 10 configuration, written to the layout those servers install on
Windows. They are not copies from a host. `sc-query-*.txt` is the layout of
`sc.exe query NAME` (CRLF); only the state number is read.
