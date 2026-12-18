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
// Many of these words are also ordinary words, and some are the name of a
// product or of a field of a form ("windows", "python", "order", "file").
// So a list is not only a set of words: its place is one where the word is
// part of the syntax of its language and is not a name. A word that is also
// a name is in a list with a narrower place than the others of its kind:
// cCallStrict beside cCall, cShellArg beside cShell, cPathUnder and
// cPathDrive beside cPath, cNoun among the words of a query.
const (
	cCall       uint64 = 1 << iota // a function that is nothing else, kept before "(" with anything inside but one word
	cCallStrict                    // a function that is also an ordinary word, kept only in the forms a call has (see callForm)
	cTag                           // a tag, kept after "<", "</" or "<!" and before white space, "/", ">" or the end
	cTagAttr                       // a tag kept after "<" only before white space and an attribute
	cPI                            // the target of a processing instruction, kept after "<?"
	cEvent                         // an event handler, kept before "="
	cAttr                          // an attribute, kept before "=" inside a kept tag
	cBare                          // a word of a declaration, kept after a space inside a kept tag
	cScheme                        // a scheme, kept before "://"
	cScheme2                       // a scheme with no "//", kept before ":" and code or punctuation
	cSchemeData                    // "data", kept before ":" and a media type, "," or ";"
	cEntity                        // a character entity, kept between "&" and ";"
	cPath                          // a directory at the root of the system, kept in lower case in a path from its root that goes on
	cPathUnder                     // a directory or file under one of those, kept only after a kept directory
	cPathDrive                     // such a directory, kept only after the root of a drive, after ".." or after a kept directory
	cShell                         // a command that is nothing else, kept after ";", "|", "`", "$(" or "&&"
	cShellArg                      // a command that is also an ordinary word, kept there only with an argument or as a whole substitution
	cShellNum                      // of those, the ones whose argument may be a number
	cTpl                           // a word of a template, kept after "{{", "{%", "${" or "#{"
	cDunder                        // kept between two "__"
	cLdap                          // an attribute of a directory filter, kept between "(" and "=" inside a filter
	cObj                           // an object of a page, kept before "." and one of its properties
	cProp                          // such a property, kept after one of those objects and "."
	cSSI                           // a directive, kept after "<!--#"
	cSQL                           // a word of a query, kept only in a value that is one (see Of)
	cConn                          // of those, the ones that join two conditions or two queries
	cStmt                          // of those, the ones a statement starts with
	cNoun                          // of those, the ordinary nouns: kept only in their place in a statement, or in a value with two forms of a query
	cVar                           // a variable of a shell, kept between "${" and "}" or between two "%"
	cExt                           // the extension of a file, kept after the "." of a file name that ends the value
	cOp                            // an operator of a document query, kept after "$" as a key or between "[" and "]"
	cName                          // why a word of a name of the lists (names.go) was kept
	cPathFile                      // of the words under a directory, the files and the shells: what a path that ends there names (see worded)
)

var classLists = []struct {
	class uint64
	words string
}{
	{cCall, `sleep benchmark concat char substring substr ascii extractvalue updatexml exec execute eval alert
		prompt confirm passthru popen getattr getclass getmethod forname loadclass`},
	{cCallStrict, `cast convert system print echo assert invoke import include function version database`},
	{cTag, `script img svg iframe object embed form input body style link base audio video details marquee
		textarea button xmp plaintext math doctype entity xml`},
	{cTagAttr, `meta`},
	{cPI, `xml php`},
	{cEvent, `onerror onload onclick onfocus onmouseover onblur onchange onsubmit ontoggle oninput onmouseenter
		onpointerover onanimationstart onbegin`},
	{cAttr, `src href style action formaction srcdoc data poster background version encoding var virtual cmd file`},
	{cBare, `system public`},
	{cScheme, `http https ftp file gopher dict php jar ldap ldaps phar expect`},
	{cScheme2, `javascript vbscript jndi`},
	{cSchemeData, `data`},
	{cEntity, `lt gt amp quot apos nbsp`},
	{cPath, `etc proc var usr bin sbin tmp dev boot`},
	{cPathUnder, `passwd shadow self environ log`},
	{cPathFile, `passwd shadow environ sh bash`},
	{cPathDrive, `windows inetpub wwwroot`},
	{cShell, `ls whoami uname ifconfig ipconfig nslookup systeminfo tasklist findstr net`},
	{cShellArg, `cat id echo ping curl wget nc sh bash powershell cmd type dir sleep perl python`},
	{cShellNum, `sleep ping`},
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
	{cNoun, `order group table case limit set end values database schema offset load delay`},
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
	classes        = map[string]uint64{}
	longestKeyword int
)

func init() {
	for _, l := range classLists {
		for _, w := range strings.Fields(l.words) {
			classes[w] |= l.class
			longestKeyword = max(longestKeyword, len(w))
		}
	}
	reviewed = make([]string, 0, len(classes))
	for w := range classes {
		reviewed = append(reviewed, w)
	}
	sort.Strings(reviewed)
	loadLists()
}

// reviewed is the keywords of classLists, sorted: the lists of names.go add
// words to classes after it is made.
var reviewed []string

// Keywords returns the reviewed keywords, in lower case, sorted: the words
// every vocabulary holds, whatever the patterns.
func Keywords() []string {
	return append([]string(nil), reviewed...)
}

// Keyword reports whether word, in any case, is a reviewed keyword.
func Keyword(word string) bool {
	if len(word) > longestKeyword {
		return false
	}
	i := sort.SearchStrings(reviewed, strings.ToLower(word))
	return i < len(reviewed) && reviewed[i] == strings.ToLower(word)
}
