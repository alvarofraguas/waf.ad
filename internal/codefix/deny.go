package codefix

import (
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// The deny-list is static and strict on purpose. The file being fixed may
// have been written by whoever attacked the site, and its text reaches the
// model, so the diff is treated as hostile input. A refused diff costs one
// needs_help case. An accepted one runs on the site.
//
// Three kinds of check:
//
//   - rules run on the lines the diff adds. A hit refuses, even when the same
//     call already exists elsewhere in the file: the fix for a query or an
//     escaping mistake does not need a new process, socket, eval or file
//     write, and one that does is for an operator to read.
//   - imports are compared for the whole file, before and after. A module
//     the original already loads may be named again. A new one refuses.
//   - host names and addresses are compared the same way. A new one refuses.
//
// A static list cannot prove a diff harmless. It is one check among the
// ones section 11.1 lists, not a replacement for them.

type rule struct {
	cat  Category
	name string
	re   *regexp.Regexp
	// except: a match whose text also matches this is not a hit.
	except *regexp.Regexp
	// when: the rule is used only if the original file matches this.
	when *regexp.Regexp
}

func deny(cat Category, name, expr string) rule {
	return rule{cat: cat, name: name, re: regexp.MustCompile(expr)}
}

func (r rule) but(expr string) rule    { r.except = regexp.MustCompile(expr); return r }
func (r rule) onlyIf(expr string) rule { r.when = regexp.MustCompile(expr); return r }

// phpCall matches a call of a PHP function by name. PHP function names are
// case-insensitive. A method of the same name ($pdo->exec, Foo::copy) is not
// the function and is not a hit.
func phpCall(cat Category, name, names string) rule {
	return deny(cat, name, `(?i)(?:(?:->|::)\s*)?\b(?:`+names+`)\s*\(`).but(`^(?:->|::)`)
}

// bare matches a call that is not a method call: the name is not preceded
// by a dot or by part of a longer name.
func bare(cat Category, name, names string) rule {
	return deny(cat, name, `(?m)(?:^|[^.\w$])(?:`+names+`)\s*\(`)
}

// importRule finds the modules a file loads. keys turns one match into the
// names compared before and after; nil means group 1 with spaces removed.
type importRule struct {
	re   *regexp.Regexp
	keys func(m []string) []string
}

func imp(expr string) importRule { return importRule{re: regexp.MustCompile(expr)} }

type denyList struct {
	rules   []rule
	imports []importRule
	// importsOf replaces imports for a language with a real parser.
	importsOf func(src string) (map[string]bool, bool)
}

// everywhere applies to every language: obfuscated literals, and markup or
// inline script that a page file can carry whatever its language.
var everywhere = []rule{
	deny(Obfuscated, "run of hex escapes", `(?:\\x[0-9a-fA-F]{2}){4,}`),
	deny(Obfuscated, "run of unicode escapes", `(?:\\u\{?[0-9a-fA-F]{2,6}\}?){4,}`),
	deny(Obfuscated, "run of octal escapes", `(?:\\[0-7]{3}){4,}`),
	deny(Obfuscated, "long unbroken literal", `["'\x60][A-Za-z0-9+/=_\-]{48,}["'\x60]`),
	deny(Obfuscated, "long hex number", `\b0[xX][0-9a-fA-F]{17,}`),
	deny(Obfuscated, "list of character codes", `(?:\b(?:0[xX][0-9a-fA-F]{1,4}|\d{1,3})\s*,\s*){12,}`),
	deny(Obfuscated, "string built from fragments", `(?:["'][^"'\n]{1,3}["']\s*[.+]\s*){3,}`),
	deny(Include, "active markup", `(?i)<\s*(?:script|iframe|frame|object|embed|applet|base|link|meta|form|img|svg|style)\b`),
	deny(Eval, "script URL or inline handler", `(?i)\bjavascript\s*:|\bon(?:error|load|click|mouseover|focus|submit|change|input|key\w+)\s*=`),
	deny(Network, "browser network call", `\b(?:XMLHttpRequest|WebSocket|EventSource|RTCPeerConnection|sendBeacon|importScripts)\b`),
	deny(Eval, "browser dynamic code", `\bnew\s+Function\b|\bdocument\s*\.\s*(?:write|writeln|cookie|location)\b|\b(?:innerHTML|outerHTML|insertAdjacentHTML|srcdoc)\b`),
	deny(Obfuscated, "browser decoder", `\batob\s*\(|\bString\s*\.\s*(?:fromCharCode|fromCodePoint)\b`),
}

var denyLists = map[Lang]denyList{
	PHP: {
		rules: []rule{
			phpCall(Network, "network function", `curl_\w+|fsockopen|pfsockopen|stream_socket_\w+|stream_context_create|socket_\w+|get_headers|gethostbyname\w*|gethostbyaddr|dns_get_record|checkdnsrr|getmxrr|ftp_\w+|ssh2_\w+|mail|mb_send_mail|imap_open|ldap_connect|simplexml_load_file|http_get|http_post_data`),
			deny(Network, "network client class", `(?i)\b(?:SoapClient|GuzzleHttp|HttpClient|HttpRequest)\b`),
			deny(Network, "stream wrapper", `(?i)\b(?:php|data|expect|phar|zip|glob|ogg|rar|ssh2|compress\.\w+)://`),
			phpCall(Network, "inline script fetch", `fetch`),
			phpCall(Exec, "process function", `system|exec|shell_exec|passthru|popen|proc_open|pcntl_\w+|posix_\w+|dl|putenv`),
			deny(Exec, "backtick operator", "\x60"),
			phpCall(Eval, "dynamic code function", `eval|assert|create_function|call_user_func|call_user_func_array|forward_static_call|forward_static_call_array|register_shutdown_function|register_tick_function|spl_autoload_register|extract|parse_str|unserialize|mb_ereg_replace`),
			deny(Eval, "variable function or class", `\$\w+\s*\(|\$\{|\$\$\w|->\s*\$\w+\s*\(|(?i)\bnew\s+\$\w+`),
			deny(Eval, "reflection", `(?i)\bReflection\w+|\bClosure\s*::`),
			deny(Eval, "name of a dangerous function as a string", `(?i)["']\\?(?:system|exec|shell_exec|passthru|popen|proc_open|eval|assert|create_function|call_user_func\w*)["']`),
			phpCall(Write, "file function", `file_put_contents|fwrite|fputs|fputcsv|ftruncate|move_uploaded_file|copy|rename|unlink|mkdir|rmdir|chmod|chown|chgrp|touch|symlink|link|tempnam|tmpfile`),
			deny(Write, "fopen for writing", `(?i)(?:(?:->|::)\s*)?\bfopen\s*\([^;\n]*`).but(`^(?:->|::)|,\s*["']rb?["']\s*\)`),
			deny(Write, "file class", `(?i)\bnew\s+\\?(?:SplFileObject|SplTempFileObject|ZipArchive|PharData|Phar)\b`),
			phpCall(Obfuscated, "decoder", `base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode|chr|pack|strrev`),
		},
		imports: []importRule{
			imp(`(?i)\b(?:include|include_once|require|require_once)\b\s*\(?\s*([^;\n]*)`),
			imp(`(?im)^\s*use\s+(?:function\s+|const\s+)?([A-Za-z_\\][\w\\]*)`),
		},
	},
	Python: {
		rules: []rule{
			deny(Network, "network module", `\b(?:urllib\d?|requests|httpx|aiohttp|httplib2?|socket|socketserver|ftplib|smtplib|poplib|imaplib|telnetlib|paramiko|pycurl|websockets?|xmlrpc|grpc|boto3)\s*\.`),
			deny(Network, "network call", `\b(?:urlopen|urlretrieve|create_connection|connect_ex|sendto)\s*\(|\bhttp\s*\.\s*client\b`),
			bare(Network, "inline script fetch", `fetch`),
			deny(Exec, "process call", `\bos\s*\.\s*(?:system|popen\w*|exec\w*|spawn\w*|posix_spawn\w*|startfile|fork\w*|kill\w*|putenv)\b|\bsubprocess\b|\b(?:pty|commands|pexpect|plumbum|ctypes|cffi|multiprocessing)\s*\.`),
			bare(Exec, "process call", `Popen|system|popen|check_output|check_call`),
			bare(Eval, "dynamic code", `eval|exec|compile|execfile|__import__|getattr|setattr|delattr|globals|locals|breakpoint`),
			deny(Eval, "dynamic import or builtins", `\b(?:importlib|builtins|__builtins__|runpy|pkgutil|zipimport)\b`),
			deny(Eval, "unsafe deserialization", `\b(?:pickle|cPickle|dill|marshal|shelve|jsonpickle)\s*\.\s*loads?\b|\byaml\s*\.\s*(?:load|unsafe_load|full_load)\s*\(`),
			deny(Eval, "object internals", `__(?:class|subclasses|globals|mro|bases|dict|code|builtins|getattribute|reduce|reduce_ex)__`),
			deny(Write, "open for writing", `(?m)(?:^|[^.\w])open\s*\([^\n]*`).but(`open\s*\(\s*[^,()]+(?:,\s*(?:mode\s*=\s*)?["']r[bt]?["']\s*)?(?:,\s*encoding\s*=\s*["'][\w\-]+["']\s*)?\)`),
			deny(Write, "file call", `\bos\s*\.\s*(?:remove|unlink|rename|renames|replace|mkdir|makedirs|rmdir|removedirs|chmod|chown|symlink|link|truncate|mkfifo|open)\b|\b(?:shutil|tempfile)\s*\.|\.\s*(?:write|writelines|write_text|write_bytes|unlink|rmdir|mkdir|touch|chmod|symlink_to|hardlink_to)\s*\(`),
			deny(Obfuscated, "decoder", `\b(?:base64|binascii|zlib|codecs)\s*\.|\bfromhex\s*\(|\bunhexlify\s*\(|(?:^|[^.\w])chr\s*\(|\.\s*decode\s*\(\s*["'](?:hex|base64|rot|zlib|bz2)`),
		},
		imports: []importRule{
			{regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([^\n#;]+)`), func(m []string) []string {
				return firstWords("", m[1])
			}},
			{regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]*(?:\(([^)]*)\)|([^\n#;(]*))`), func(m []string) []string {
				names := firstWords(m[1]+":", commentless.ReplaceAllString(m[2]+m[3], ""))
				if len(names) == 0 {
					return []string{m[1] + ":"}
				}
				return names
			}},
		},
	},
	JavaScript: {
		rules: []rule{
			deny(Network, "network call", `\bfetch\s*\(|\b(?:axios|superagent|undici|needle)\b|\b(?:https?|http2|net|tls|dgram|dns)\s*\.\s*(?:request|get|connect|createConnection|createSocket|createServer|lookup|resolve\w*)\s*\(|\bnew\s+Image\b`),
			deny(Exec, "process call", `\bchild_process\b|(?m)(?:^|[^\w$])(?:execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(|\bprocess\s*\.\s*(?:binding|dlopen|kill|chdir|setuid|setgid|_linkedBinding)\b|\bDeno\s*\.\s*(?:run|Command)\b|\bBun\s*\.\s*spawn\w*|\bworker_threads\b|\bnew\s+Worker\b`),
			bare(Exec, "process call", `exec`),
			deny(Exec, "process call", `\.\s*exec\s*\(`).onlyIf(`\bchild_process\b`),
			deny(Eval, "dynamic code", `\beval\s*\(|\b(?:setTimeout|setInterval|setImmediate)\s*\(\s*["'\x60]|\bvm\s*\.\s*\w+|\bWebAssembly\b|\bReflect\s*\.|__proto__`),
			bare(Eval, "dynamic code", `Function`),
			deny(Eval, "dynamic module load", `\bimport\s*\(\s*[^"'\x60\s)]|\brequire\s*\(\s*[^"'\x60\s)]|\brequire\s*\.\s*(?:resolve|cache|main)\b|\bmodule\s*\.\s*(?:constructor|_load|require)\b`),
			deny(Eval, "indirect access", `\[\s*["'\x60]constructor["'\x60]\s*\]|\.\s*constructor\s*[.(\[]|\b(?:globalThis|window|self|global)\s*\[`),
			deny(Write, "file call", `(?m)(?:^|[^\w$])(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|unlink|unlinkSync|rename|renameSync|rmSync|rmdir|rmdirSync|mkdir|mkdirSync|mkdtemp|mkdtempSync|copyFile|copyFileSync|cpSync|chmod|chmodSync|chown|chownSync|symlink|symlinkSync|truncate|truncateSync|writeSync|outputFile\w*)\s*\(|\bfs\s*\.\s*(?:rm|cp|write|open|openSync|promises)\b|\bDeno\s*\.\s*(?:write\w*|remove|rename|mkdir|open|create)\b|\bBun\s*\.\s*write\b`),
			deny(Obfuscated, "decoder", `\b(?:unescape|escape)\s*\(|\bString\s*\.\s*raw\b|\bBuffer\s*\.\s*from\s*\([^)\n]*,\s*["'](?:base64|hex|binary|latin1)|\bTextDecoder\b`),
		},
		imports: []importRule{
			imp(`\brequire\s*\(\s*["'\x60]([^"'\x60\n]+)["'\x60]\s*\)`),
			imp(`(?m)^\s*import\b[^"'\x60;()]*["']([^"'\n]+)["']`),
			imp(`\bimport\s*\(\s*["'\x60]([^"'\x60\n]+)["'\x60]`),
			imp(`(?m)^\s*export\b[^"'\x60;()]*\bfrom\s*["']([^"'\n]+)["']`),
		},
	},
	Java: {
		rules: []rule{
			deny(Network, "network package", `\bjavax?\s*\.\s*net\b|\bjava\s*\.\s*nio\s*\.\s*channels\b|\bjava\s*\.\s*rmi\b|\bjavax\s*\.\s*(?:naming|mail)\b`),
			deny(Network, "network class", `\b(?:URL|URI|Socket|ServerSocket|DatagramSocket|SocketChannel|HttpURLConnection|HttpsURLConnection|URLConnection|HttpClient|HttpRequest|InetAddress|InetSocketAddress|RestTemplate|WebClient|OkHttpClient|CloseableHttpClient|HttpClients|HttpGet|HttpPost|InitialContext|JndiTemplate|URLClassLoader)\b|\.\s*(?:openConnection|openStream|lookup)\s*\(`),
			deny(Network, "inline script fetch", `\bfetch\s*\(`),
			deny(Exec, "process call", `\bRuntime\b|\bProcessBuilder\b|\bProcessHandle\b|\bProcess\b|\.\s*exec\s*\(|\bSystem\s*\.\s*(?:load|loadLibrary|exit|setProperty|setSecurityManager)\b`),
			deny(Eval, "script engine", `\bScriptEngine\w*|\bjavax\s*\.\s*script\b|\bGroovyShell\b|\bJShell\b|\.\s*eval\s*\(`),
			deny(Eval, "reflection", `\bClass\s*\.\s*forName\b|\.\s*(?:getMethod|getDeclaredMethod|getDeclaredField|getField|getConstructor|getDeclaredConstructor|invoke|newInstance|setAccessible|loadClass|defineClass|getClassLoader)\s*\(|\bjava\s*\.\s*lang\s*\.\s*(?:reflect|invoke)\b|\bMethodHandles?\b|\bClassLoader\b|\bUnsafe\b`),
			deny(Eval, "unsafe deserialization or expression", `\b(?:ObjectInputStream|XMLDecoder|XStream|SpelExpressionParser|ExpressionParser|Ognl\w*|MVEL|ELProcessor|ExpressionFactory)\b|\.\s*readObject\s*\(`),
			deny(Write, "file call", `\bnew\s+(?:java\s*\.\s*io\s*\.\s*)?(?:FileOutputStream|FileWriter|PrintWriter|PrintStream|RandomAccessFile|ZipOutputStream|JarOutputStream)\b|\bFiles\s*\.\s*(?:write\w*|newOutputStream|newBufferedWriter|newByteChannel|copy|move|delete\w*|create\w+|setPosixFilePermissions|setAttribute|setOwner)\b|\.\s*(?:delete|deleteOnExit|renameTo|mkdirs?|createNewFile|setExecutable|setWritable|setReadable|transferTo)\s*\(|\b(?:FileChannel|FileUtils|IOUtils)\b`),
			deny(Obfuscated, "decoder", `\bBase64\w*|\bDatatypeConverter\b|\bHex\b|\(\s*char\s*\)\s*(?:0[xX]|\d)|\bCharacter\s*\.\s*toChars\b|\bnew\s+String\s*\(\s*new\s+byte\s*\[`),
		},
		imports: []importRule{
			imp(`(?m)^\s*import\s+(?:static\s+)?([\w.*]+)\s*;`),
			{regexp.MustCompile(`(?i)<%@\s*page\b[^%]*?\bimport\s*=\s*"([^"]*)"`), func(m []string) []string { return firstWords("", m[1]) }},
			imp(`(?i)<%@\s*include\b[^%]*?\bfile\s*=\s*"([^"]*)"`),
			imp(`(?i)<jsp:(?:include|forward)\b[^>]*?\bpage\s*=\s*"([^"]*)"`),
			imp(`(?i)<%@\s*taglib\b[^%]*?\b(?:uri|tagdir)\s*=\s*"([^"]*)"`),
		},
	},
	CSharp: {
		rules: []rule{
			deny(Network, "network namespace", `\bSystem\s*\.\s*(?:Net|ServiceModel|DirectoryServices)\b|\bSystem\s*\.\s*Web\s*\.\s*Services\b`),
			deny(Network, "network class", `\b(?:HttpClient|HttpClientHandler|HttpRequestMessage|WebClient|WebRequest|HttpWebRequest|FtpWebRequest|TcpClient|TcpListener|UdpClient|Socket|SmtpClient|MailMessage|ClientWebSocket|NetworkStream|Dns|Ping|RestClient|ServicePointManager|IHttpClientFactory|XmlUrlResolver)\b`),
			deny(Network, "inline script fetch", `\bfetch\s*\(`),
			deny(Exec, "process call", `\bProcess\b|\bProcessStartInfo\b|\bSystem\s*\.\s*(?:Diagnostics|Management)\b|\bPowerShell\b|\bRunspace\w*|\bDllImport\b|\bextern\b|\bunsafe\b|\bMarshal\b|\bInteropServices\b|\bEnvironment\s*\.\s*(?:Exit|FailFast|SetEnvironmentVariable)\b|\bWScript\b|\bShellExecute\w*`),
			deny(Eval, "dynamic code", `\bAssembly\b|\bAppDomain\b|\bActivator\b|\bSystem\s*\.\s*(?:Reflection|CodeDom)\b|\bMicrosoft\s*\.\s*(?:CodeAnalysis|CSharp)\b|\b(?:CSharpCodeProvider|CSharpScript|CodeDomProvider|DynamicMethod|ILGenerator|ScriptEngine|DynamicInvoke)\b|\bExpression\s*\.\s*(?:Lambda|Call)\b`),
			deny(Eval, "reflection", `\.\s*(?:GetMethod|GetMethods|GetType|GetField|GetProperty|GetConstructor|InvokeMember|Invoke|Compile|CreateDelegate|CreateInstance)\s*\(`),
			deny(Eval, "unsafe deserialization", `\b(?:BinaryFormatter|LosFormatter|ObjectStateFormatter|NetDataContractSerializer|SoapFormatter|JavaScriptTypeResolver|TypeNameHandling|XamlReader|XslCompiledTransform)\b`),
			deny(Eval, "page transfer", `\bServer\s*\.\s*(?:Execute|Transfer)\b`),
			deny(Write, "file call", `\b(?:File|Directory)\s*\.\s*(?:Write\w*|Append\w*|Create\w*|Delete|Move|Copy|Replace|Open|OpenWrite|SetAttributes|SetAccessControl|Encrypt|Decrypt)\b|\bnew\s+(?:System\s*\.\s*IO\s*\.\s*)?(?:FileStream|StreamWriter|BinaryWriter|FileInfo|DirectoryInfo|XmlTextWriter)\b|\.\s*(?:SaveAs|Save|WriteTo\w*|CopyTo|MoveTo)\s*\(|\bRegistry\w*|\b(?:ZipFile|ZipArchive|IsolatedStorage\w*)\b`),
			deny(Obfuscated, "decoder", `\bConvert\s*\.\s*From(?:Base64\w*|HexString)\b|\(\s*char\s*\)\s*(?:0[xX]|\d)|\bEncoding\s*\.\s*\w+\s*\.\s*GetString\b|\bBitConverter\b|\bSoapHexBinary\b`),
		},
		imports: []importRule{
			imp(`(?m)^\s*(?:global\s+)?using\s+(?:static\s+)?([\w.]+)\s*;`),
			imp(`(?m)^\s*(?:global\s+)?using\s+\w+\s*=\s*([\w.<>,\s]+?)\s*;`),
			imp(`(?i)<%@\s*Import\b[^%]*?\bNamespace\s*=\s*"([^"]*)"`),
			imp(`(?i)<%@\s*(?:Register|Assembly|Reference|PreviousPageType|MasterType)\b([^%]*)%>`),
			imp(`(?i)<!--\s*#include\s+(?:file|virtual)\s*=\s*"([^"]*)"`),
			imp(`(?m)^\s*@(?:using|inherits|model|inject|addTagHelper)\s+([^\n]+)`),
		},
	},
	Ruby: {
		rules: []rule{
			deny(Network, "network class", `\b(?:Net\s*::\s*\w+|TCPSocket|UDPSocket|TCPServer|UNIXSocket|Socket|OpenURI|HTTParty|Faraday|RestClient|Typhoeus|Excon|HTTPClient|Mechanize|Resolv|Addrinfo|DRb\w*|WEBrick|Curl|Patron)\b|\bURI\s*\.\s*open\b|\bHTTP\s*\.\s*(?:get|post|put|head|delete|patch|request)\b`),
			bare(Network, "inline script fetch", `fetch`),
			deny(Exec, "process call", `(?m)(?:^|[^.\w:@$])(?:system|exec|spawn|fork|syscall|open|popen|at_exit|trap)\b[ \t]*(?:\(|["'\x60:%\[\w@$#])`),
			deny(Exec, "backtick or %x", "\x60|%x\\s*[\\[({<!|/]"),
			deny(Exec, "process class", `\bIO\s*\.\s*(?:popen|sysopen|pipe)\b|\b(?:Open3|PTY|Process|Kernel|ObjectSpace|Fiddle|FFI|Win32API|WIN32OLE)\b`),
			deny(Eval, "dynamic code", `\b(?:eval|instance_eval|class_eval|module_eval|instance_exec|class_exec|module_exec|public_send|__send__|const_get|const_set|define_method|define_singleton_method|instance_variable_set|instance_variable_get|class_variable_set|remove_const|alias_method|method_missing|constantize|safe_constantize|instance_method|public_method)\b|\.\s*send\b|\.\s*method\s*\(`),
			deny(Eval, "template or unsafe deserialization", `\b(?:Marshal|ERB|Erubi\w*|RubyVM|TracePoint|Binding)\b|\b(?:YAML|Psych)\s*\.\s*(?:load|unsafe_load|load_file|load_stream)\b|\bOj\s*\.\s*load\b`),
			deny(Eval, "dynamic require", `(?m)^\s*(?:require|require_relative|load|autoload)\b[ \t]*\(?[ \t]*[^"'\s(]`),
			deny(Write, "File call", `\bFile\s*\.\s*(?:write|binwrite|open|new|delete|unlink|rename|chmod|chown|lchown|symlink|link|truncate|utime|mkfifo|atomic_write)\b[^\n]*`).but(`^File\s*\.\s*(?:open|new)\s*\(\s*[^,()]+(?:,\s*["']rb?["'])?\s*\)`),
			deny(Write, "file call", `\bIO\s*\.\s*(?:write|binwrite|copy_stream)\b|\b(?:FileUtils|Tempfile|Pathname|PStore)\b|\bDir\s*\.\s*(?:mkdir|rmdir|delete|unlink|mktmpdir|chdir)\b|\.\s*(?:write|binwrite|syswrite)\b`),
			deny(Obfuscated, "decoder", `\bBase64\b|\bZlib\b|\.\s*(?:unpack1?|pack|chr|ord)\b`),
		},
		imports: []importRule{
			imp(`(?m)^\s*(?:require|require_relative|load)\b[ \t]*\(?[ \t]*["']([^"'\n]+)["']`),
			imp(`(?m)^\s*autoload\b[^\n]*["']([^"'\n]+)["']`),
			imp(`(?m)^\s*(?:include|extend|prepend)[ \t]+([A-Z][\w:]*)`),
			imp(`(?m)^\s*gem[ \t]+["']([^"'\n]+)["']`),
		},
	},
	Go: {
		rules: []rule{
			deny(Network, "network call", `\bhttp\s*\.\s*(?:Get|Post|PostForm|Head|NewRequest\w*|Client|DefaultClient|Transport|DefaultTransport|ReadResponse|ListenAndServe\w*)\b|\bnet\s*\.\s*(?:Dial\w*|Listen\w*|Lookup\w*|Resolve\w*|Dialer|Resolver|ListenConfig|FileConn|Pipe)\b|\btls\s*\.\s*(?:Dial\w*|Client|Server|Listen)\b|\b(?:smtp|rpc|jsonrpc|websocket|grpc|ftp|ssh|httputil|fasthttp|resty)\s*\.\s*[A-Z]\w*|\.\s*(?:Dial|DialContext|DialTimeout|RoundTrip)\s*\(`),
			deny(Network, "inline script fetch", `\bfetch\s*\(`),
			deny(Exec, "process or system call", `\bexec\s*\.\s*[A-Z]\w*|\bos\s*\.\s*(?:StartProcess|Exit|Setenv|Chdir|FindProcess)\b|\b(?:syscall|unix|windows|plugin|unsafe)\s*\.\s*[A-Z]\w*|(?m)^\s*//\s*go:\w+|\bC\s*\.\s*\w+`),
			deny(Eval, "reflection or interpreter", `\breflect\s*\.\s*[A-Z]\w*|\b(?:interp|yaegi|goja|otto|starlark|lua|govaluate|cel)\s*\.\s*[A-Z]\w*`),
			deny(Write, "file call", `\bos\s*\.\s*(?:Create\w*|OpenFile|WriteFile|Remove\w*|Rename|Mkdir\w*|Chmod|Chown|Lchown|Chtimes|Symlink|Link|Truncate|NewFile|OpenRoot)\b|\bioutil\s*\.\s*(?:WriteFile|TempFile|TempDir)\b|\.\s*(?:WriteFile|WriteAt|Truncate)\s*\(`),
			deny(Obfuscated, "decoder", `\b(?:base64|base32|hex|ascii85)\s*\.\s*[A-Z]\w*|\bstring\s*\(\s*\[\]\s*(?:byte|rune)\s*\{|\b(?:rune|byte)\s*\(\s*(?:0[xX][0-9a-fA-F]+|\d+)\s*\)|\bstrconv\s*\.\s*Unquote\w*`),
		},
		importsOf: goImports,
	},
}

var commentless = regexp.MustCompile(`#[^\n]*`)

// firstWords splits a comma list and returns prefix plus the first word of
// each item: "os, sys as s" gives "os" and "sys".
func firstWords(prefix, list string) []string {
	var out []string
	for _, item := range strings.Split(list, ",") {
		if f := strings.Fields(item); len(f) > 0 {
			out = append(out, prefix+f[0])
		}
	}
	return out
}

// goImports reads the import paths of a Go file with the Go parser. ok is
// false when the file does not parse.
func goImports(src string) (map[string]bool, bool) {
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.ImportsOnly)
	if err != nil {
		return nil, false
	}
	set := map[string]bool{}
	for _, s := range f.Imports {
		if p, err := strconv.Unquote(s.Path.Value); err == nil {
			set[p] = true
		}
	}
	return set, true
}

func (d denyList) importSet(src string) (map[string]bool, bool) {
	if d.importsOf != nil {
		return d.importsOf(src)
	}
	set := map[string]bool{}
	for _, ir := range d.imports {
		for _, m := range ir.re.FindAllStringSubmatch(src, -1) {
			if ir.keys != nil {
				for _, k := range ir.keys(m) {
					set[k] = true
				}
				continue
			}
			set[strings.Join(strings.Fields(m[1]), "")] = true
		}
	}
	return set, true
}

var (
	urlHost  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://([^\s/'"\x60<>\\)?#,;]*)`)
	bareHost = regexp.MustCompile(`(?i)["'(=\s]//([a-z0-9.\-]+\.[a-z]{2,})`)
	ipv4     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6     = regexp.MustCompile(`(?i)\[[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*\]`)
)

// hostSet returns the host names and addresses written in src.
func hostSet(src string) map[string]bool {
	set := map[string]bool{}
	for _, re := range []*regexp.Regexp{urlHost, bareHost} {
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			h := strings.ToLower(m[1])
			if at := strings.LastIndexByte(h, '@'); at >= 0 {
				h = h[at+1:]
			}
			if !strings.HasPrefix(h, "[") {
				if c := strings.IndexByte(h, ':'); c >= 0 {
					h = h[:c]
				}
			}
			set[strings.TrimRight(h, ".")] = true
		}
	}
	for _, re := range []*regexp.Regexp{ipv4, ipv6} {
		for _, a := range re.FindAllString(src, -1) {
			set[strings.ToLower(a)] = true
		}
	}
	return set
}

// screen applies the deny-list of lang to a diff: added are the lines it
// adds, original and patched are the whole file before and after.
func screen(lang Lang, original, patched string, added []string) error {
	list, ok := denyLists[lang]
	if !ok {
		return refuse(NotADiff, "no deny-list for the language")
	}
	for _, line := range added {
		if len(line) > maxLine {
			return refuse(Obfuscated, "overlong line")
		}
		for _, r := range line {
			if r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
				return refuse(Obfuscated, "control or invisible character")
			}
		}
	}
	// One text, so a call split over two added lines is still one match.
	text := strings.Join(added, "\n")
	for _, set := range [][]rule{everywhere, list.rules} {
		for _, r := range set {
			if r.when != nil && !r.when.MatchString(original) {
				continue
			}
			for _, m := range r.re.FindAllString(text, -1) {
				if r.except == nil || !r.except.MatchString(m) {
					return refuse(r.cat, r.name)
				}
			}
		}
	}

	before, _ := list.importSet(original)
	after, ok := list.importSet(patched)
	if !ok {
		return refuse(Include, "imports of the patched file cannot be read")
	}
	for k := range after {
		if !before[k] {
			return refuse(Include, "loads a module the original does not")
		}
	}
	known := hostSet(original)
	for h := range hostSet(patched) {
		if !known[h] {
			return refuse(Network, "names a host or address the original does not")
		}
	}
	return nil
}
