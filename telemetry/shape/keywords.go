package shape

import (
	"sort"
	"strings"
)

// The reviewed keywords. A keyword is a word of one of the languages the
// rules are about, and it is kept in a shape only where that language has
// it: a function name before its bracket, a tag name after "<", a scheme
// before "://", a command after ";". The same letters anywhere else are a
// word like any other and become Word. Each list below is one such place;
// Of says, place by place, what "there" means.
//
// Nothing that could name a person, a place, a product or a field of a form
// belongs in a list, and a word that is common in a sentence belongs only in
// a list whose place a sentence does not have.
const (
	cCall    = 1 << iota // a function, kept before "("
	cTag                 // a tag, kept after "<", "</", "<!" or "<?"
	cEvent               // an event handler, kept before "="
	cAttr                // an attribute, kept before "=" inside a kept tag
	cBare                // a word of a declaration, kept after a space inside a kept tag
	cScheme              // a scheme, kept before "://"
	cScheme2             // a scheme with no "//", kept before ":" and what follows it
	cEntity              // a character entity, kept between "&" and ";"
	cPath                // a directory or file of the system, kept in a path from its root
	cShell               // a command, kept after ";", "|", "`", "$(" or "&&"
	cTpl                 // a word of a template, kept after "{{", "{%", "${" or "#{"
	cDunder              // kept between two "__"
	cLdap                // an attribute of a directory filter, kept between "(" and "="
	cObj                 // an object of a page, kept before "." and one of its properties
	cProp                // such a property, kept after one of those objects and "."
	cSSI                 // a directive, kept after "<!--#"
	cSQL                 // a word of a query, kept only in a value that is one (see Of)
	cConn                // of those, the ones that join two conditions or two queries
	cStmt                // of those, the ones a statement starts with
)

var classLists = []struct {
	class uint32
	words string
}{
	{cCall, `sleep benchmark concat char cast convert substring substr ascii extractvalue updatexml exec execute
		eval alert prompt confirm system passthru popen print echo assert getattr getclass getmethod forname
		loadclass invoke import include function`},
	{cTag, `script img svg iframe object embed form input body style link meta base audio video details marquee
		textarea button xmp plaintext math doctype entity xml php`},
	{cEvent, `onerror onload onclick onfocus onmouseover onblur onchange onsubmit ontoggle oninput onmouseenter
		onpointerover onanimationstart onbegin`},
	{cAttr, `src href style action formaction srcdoc data poster background version encoding var virtual cmd file`},
	{cBare, `system public`},
	{cScheme, `http https ftp file gopher dict php jar ldap ldaps phar expect`},
	{cScheme2, `javascript vbscript data jndi`},
	{cEntity, `lt gt amp quot apos nbsp`},
	{cPath, `etc passwd shadow proc self environ var log usr bin sbin tmp dev boot windows inetpub wwwroot`},
	{cShell, `cat ls id whoami uname echo ping curl wget nc sh bash powershell cmd type dir sleep ifconfig ipconfig
		nslookup perl python systeminfo tasklist findstr net`},
	{cTpl, `config request self session if for set include import extends block print endif endfor endblock macro
		call filter raw`},
	{cDunder, `class mro subclasses globals builtins init import base bases dict getattribute`},
	{cLdap, `uid cn dc ou objectclass samaccountname userpassword`},
	{cObj, `document window location`},
	{cProp, `cookie domain location write href`},
	{cSSI, `echo include exec set config printenv fsize flastmod`},
	{cSQL, `select union all distinct insert into values update set delete from where and or not like between in is
		null true false having group order by limit offset case when then else end as on join exists table
		database schema drop alter create declare exec execute waitfor delay outfile dumpfile load xor`},
	{cConn, `or and union having order group limit where like not in is between into from select waitfor xor`},
	{cStmt, `select insert update delete drop alter create declare exec execute waitfor set`},
}

// phrases are the runs of query words that are a query by themselves: no
// sentence has them. Each is words of cSQL separated by white space.
var phrases = [][]string{
	{"union", "select"}, {"union", "all", "select"}, {"union", "distinct", "select"},
	{"waitfor", "delay"}, {"into", "outfile"}, {"into", "dumpfile"},
	{"select", "null"}, {"is", "null"}, {"is", "not", "null"},
}

// netCommands are the second words "net" is a command with.
const netCommands = " user localgroup view share start use accounts "

// classes holds each keyword, in lower case, with the places it is kept in.
var (
	classes        = map[string]uint32{}
	longestKeyword int
)

func init() {
	for _, l := range classLists {
		for _, w := range strings.Fields(l.words) {
			classes[w] |= l.class
			longestKeyword = max(longestKeyword, len(w))
		}
	}
}

// Keywords returns the reviewed keywords, in lower case, sorted: the words
// every vocabulary holds, whatever the patterns.
func Keywords() []string {
	out := make([]string, 0, len(classes))
	for w := range classes {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

// Keyword reports whether word, in any case, is a reviewed keyword.
func Keyword(word string) bool {
	return len(word) <= longestKeyword && classes[strings.ToLower(word)] != 0
}
