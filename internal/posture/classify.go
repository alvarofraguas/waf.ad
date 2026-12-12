package posture

import (
	"bytes"
	"io"
	"path"
	"regexp"
	"strings"
)

// secretClass is the class of a secret file. It is decided from the file
// name, so the file is not opened to classify it.
type secretClass string

const (
	classEnv        secretClass = "env"
	classVCS        secretClass = "vcs"
	classKey        secretClass = "key"
	classBackup     secretClass = "backup"
	classCredential secretClass = "credential"
	classDatabase   secretClass = "database"
	// classPEM is a .pem file: a certificate or a key. Only its header says
	// which.
	classPEM secretClass = "pem"
)

var vcsDirs = map[string]bool{".git": true, ".svn": true, ".hg": true, ".bzr": true}

var envTemplates = map[string]bool{
	".env.example": true, ".env.sample": true, ".env.template": true, ".env.dist": true, ".env.defaults": true,
}

var keyNames = map[string]bool{"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true}

var keyExt = map[string]bool{
	".key": true, ".pfx": true, ".p12": true, ".jks": true, ".keystore": true, ".ppk": true, ".kdbx": true,
}

var credentialFiles = map[string]bool{
	".htpasswd": true, ".netrc": true, ".pgpass": true, ".my.cnf": true, ".npmrc": true, ".pypirc": true,
	".git-credentials": true, ".dockercfg": true, "credentials": true, "credentials.json": true,
	"credentials.xml": true, "secrets.json": true, "secrets.yml": true, "secrets.yaml": true,
}

var backupExt = map[string]bool{
	".bak": true, ".backup": true, ".old": true, ".orig": true, ".save": true, ".swp": true,
	".sql": true, ".dump": true, ".tar": true, ".tgz": true,
}

var archiveExt = map[string]bool{".zip": true, ".7z": true, ".rar": true, ".gz": true, ".bz2": true, ".xz": true}

var databaseExt = map[string]bool{".sqlite": true, ".sqlite3": true, ".db": true, ".mdb": true}

// classify returns the secret class of a lower-cased file name, or "".
func classify(name string) secretClass {
	ext := path.Ext(name)
	switch {
	case envTemplates[name]:
		return ""
	case name == ".env" || strings.HasPrefix(name, ".env."):
		return classEnv
	case keyNames[name] || keyExt[ext]:
		return classKey
	case ext == ".pem":
		return classPEM
	case credentialFiles[name]:
		return classCredential
	case databaseExt[ext]:
		return classDatabase
	case backupExt[ext] || strings.HasSuffix(name, "~"):
		return classBackup
	case archiveExt[ext]:
		// A compressed dump is a backup. An archive offered for download is
		// only reported when its name says what it is.
		inner := strings.TrimSuffix(name, ext)
		if backupExt[path.Ext(inner)] {
			return classBackup
		}
		for _, w := range []string{"backup", "dump", "site", "www", "database"} {
			if strings.Contains(inner, w) {
				return classBackup
			}
		}
	}
	return ""
}

// sniffPEM reads the first bytes of a .pem file, enough to hold the header
// line, and reports a key when that line is a private-key header. Nothing
// read is kept.
func sniffPEM(p string) secretClass { return sniffPEMIn("", p) }

// sniffPEMIn is sniffPEM for a file under a site root, opened through it.
func sniffPEMIn(root, p string) secretClass {
	f, _, err := openFile(root, p)
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 64)
	n, _ := io.ReadFull(f, head)
	if bytes.Contains(head[:n], []byte("PRIVATE KEY"+strings.Repeat("-", 5))) {
		return classKey
	}
	return ""
}

// credentialNames are configuration files that commonly hold a credential.
var credentialNames = map[string]bool{
	"config.php": true, "wp-config.php": true, "config.inc.php": true, "configuration.php": true,
	"settings.py": true, "local_settings.py": true, "web.config": true, "appsettings.json": true,
	"database.yml": true, "application.properties": true, "tomcat-users.xml": true,
}

// credWord matches a setting that names a credential, up to its separator.
// The value is not captured.
var credWord = regexp.MustCompile(`(?i)(password|passwd|pwd|secret(?:_?key)?|(?:api|app|access)[_-]?key|auth[_-]?token)["']?\s*(?:=>|=|:|,)\s*["']?`)

// credIndirect are the starts of a value that points somewhere else instead
// of holding the credential.
var credIndirect = []string{"os.", "env(", "getenv", "process.", "${", "%(", "none", "null", "false", "true", "config("}

// hasCredential reports whether a line sets a credential to a literal value,
// and the kind of setting. The value is looked at only to see that it is
// there and is not a reference.
func hasCredential(line string) (string, bool) {
	for _, m := range credWord.FindAllStringSubmatchIndex(line, -1) {
		rest := line[m[1]:]
		if rest == "" || strings.ContainsRune(`"';,)<> `, rune(rest[0])) {
			continue
		}
		low := strings.ToLower(rest)
		ref := false
		for _, p := range credIndirect {
			ref = ref || strings.HasPrefix(low, p)
		}
		if ref {
			continue
		}
		word := strings.ToLower(line[m[2]:m[3]])
		return strings.NewReplacer("-", "_").Replace(word), true
	}
	return "", false
}

// credentialLine returns the first line of a file that sets a credential and
// the kind of setting, or 0.
func credentialLine(root, p string) (int, string) {
	c, err := load(Config{Path: p, root: root})
	if err != nil {
		return 0, ""
	}
	for i, l := range c.lines {
		if w, ok := hasCredential(l); ok {
			return i + 1, w
		}
	}
	return 0, ""
}

var uploadNames = map[string]bool{
	"uploads": true, "upload": true, "files": true, "userfiles": true, "media": true, "attachments": true,
}

var consoleNames = map[string]bool{"phpmyadmin": true, "pma": true, "myadmin": true, "phppgadmin": true}

// scriptExt are the files a web server runs on request.
var scriptExt = map[string]bool{
	".php": true, ".phtml": true, ".php5": true, ".phar": true, ".jsp": true, ".jspx": true,
	".asp": true, ".aspx": true, ".ashx": true, ".asmx": true, ".cgi": true, ".pl": true,
}

var scriptExtList = []string{".asmx", ".ashx", ".asp", ".aspx", ".cgi", ".jsp", ".jspx", ".phar", ".php", ".php5", ".phtml", ".pl"}

// codeExt are files that are code or decide how code runs.
var codeExt = map[string]bool{
	".php": true, ".phtml": true, ".php5": true, ".phar": true, ".inc": true, ".py": true, ".rb": true,
	".pl": true, ".cgi": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".jsp": true,
	".jspx": true, ".class": true, ".jar": true, ".war": true, ".asp": true, ".aspx": true, ".ashx": true,
	".asmx": true, ".cs": true, ".vb": true, ".dll": true, ".config": true, ".sh": true,
}

// localConfig maps a file name under the site root to the way it is read.
func localConfig(name, rel, docRoot string) (ConfigKind, bool) {
	switch {
	case name == "web.config":
		return ConfigIIS, true
	case name == ".htaccess":
		return ConfigApache, true
	case name == "php.ini" || name == ".user.ini":
		return ConfigPHP, true
	case name == ".env" || name == ".env.local" || name == ".env.production":
		return ConfigDotenv, true
	case name == "settings.py" || name == "local_settings.py":
		return ConfigDjango, true
	case name == "package.json" && !strings.Contains(rel, "/"):
		return ConfigNode, true
	}
	return "", false
}
