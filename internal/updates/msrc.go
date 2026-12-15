package updates

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// The monthly documents of the Microsoft Security Response Center (CVRF, as
// JSON). For each CVE a document names the updates that fix it: the KB
// article, the build the update brings and the KB articles it replaces. The
// notifier downloads a document and hands it here; this file reads it and
// makes no call. The document is untrusted input: an id that is not a CVE
// id, an article that is not digits or a build that is not a build is left
// out.

// MSRCAddress is where the monthly documents are; a document's id, such as
// "2026-Dec", follows it.
const MSRCAddress = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"

var msrcMonthRE = regexp.MustCompile(`^20[0-9]{2}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$`)

// MSRCMonth reports whether s is the id of a monthly document.
func MSRCMonth(s string) bool { return msrcMonthRE.MatchString(s) }

// maxReplaced bounds the articles one update is read as replacing.
const maxReplaced = 16

// KBFixes is what one monthly document says of one KB article.
type KBFixes struct {
	// CVEs are the ids the update of the article fixes.
	CVEs []string
	// Builds are the builds the update brings, one for each Windows it is
	// for. An update of another product has none that is a build of
	// Windows.
	Builds []string
	// Replaces are the KB articles of the updates this one replaces.
	Replaces []string
}

type msrcValue struct {
	Value string `json:"Value"`
}

type msrcDocument struct {
	DocumentTracking struct {
		Identification struct {
			ID msrcValue `json:"ID"`
		} `json:"Identification"`
	} `json:"DocumentTracking"`
	Vulnerability []struct {
		CVE          string `json:"CVE"`
		Remediations []struct {
			Description  msrcValue `json:"Description"`
			ProductID    []string  `json:"ProductID"`
			Type         int       `json:"Type"`
			SubType      string    `json:"SubType"`
			FixedBuild   string    `json:"FixedBuild"`
			Supercedence string    `json:"Supercedence"`
		} `json:"Remediations"`
	} `json:"Vulnerability"`
}

// msrcVendorFix is the type of a remediation that is an update.
const msrcVendorFix = 2

// msrcUpdateKinds are the remediations that are an update a host installs
// through Windows Update. A hotpatch is for hosts enrolled in hotpatching,
// and a servicing stack update fixes no CVE of its own.
var msrcUpdateKinds = map[string]bool{"Security Update": true, "Monthly Rollup": true}

var kbFoundRE = regexp.MustCompile(`[0-9]{6,8}`)

func addText(list []string, s string) []string {
	if contains(list, s) {
		return list
	}
	return append(list, s)
}

// MSRC reads one monthly document: its id, and what it says of each KB
// article, by the article's name ("KB" and its digits).
func MSRC(data []byte) (id string, articles map[string]*KBFixes, err error) {
	var doc msrcDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", nil, errors.New("not a monthly document of the Microsoft Security Response Center in its JSON form")
	}
	id = doc.DocumentTracking.Identification.ID.Value
	if !MSRCMonth(id) || len(doc.Vulnerability) == 0 {
		return "", nil, errors.New("the document names no month or no vulnerability")
	}
	articles = map[string]*KBFixes{}
	for _, v := range doc.Vulnerability {
		if !ValidCVE(v.CVE) {
			continue
		}
		for _, rem := range v.Remediations {
			digits := strings.TrimSpace(rem.Description.Value)
			if rem.Type != msrcVendorFix || !msrcUpdateKinds[rem.SubType] || len(rem.ProductID) == 0 || !kbDigitsRE.MatchString(digits) {
				continue
			}
			a := articles["KB"+digits]
			if a == nil {
				a = &KBFixes{}
				articles["KB"+digits] = a
			}
			a.CVEs = addText(a.CVEs, v.CVE)
			if build := strings.TrimSpace(rem.FixedBuild); ValidBuild(build) {
				a.Builds = addText(a.Builds, build)
			}
			if len(rem.Supercedence) <= 1024 {
				for _, old := range kbFoundRE.FindAllString(rem.Supercedence, maxReplaced) {
					if len(a.Replaces) < maxReplaced {
						a.Replaces = addText(a.Replaces, "KB"+old)
					}
				}
			}
		}
	}
	return id, articles, nil
}
