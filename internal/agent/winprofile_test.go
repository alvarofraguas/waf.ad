package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/pack"
)

const (
	winRoot    = `C:\inetpub\fixture`
	winUploads = `C:\inetpub\fixture\uploads`
	// The access lists of the fixture site before any profile: inherited
	// entries only on the root, and one entry of its own on the uploads
	// directory.
	rootSDDL    = `D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)`
	uploadsSDDL = `D:AI(A;OICI;0x1301bf;;;IU)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)`
)

// The service SID is derived from the name. TrustedInstaller's is published
// by Microsoft and is the same on every Windows host.
func TestServiceSID(t *testing.T) {
	sid, err := ServiceSID("TrustedInstaller")
	if err != nil || sid != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" {
		t.Fatalf("ServiceSID = %q, %v", sid, err)
	}
	if lower, _ := ServiceSID("trustedinstaller"); lower != sid {
		t.Fatalf("the SID depends on the case of the name: %q", lower)
	}
	if _, err := ServiceSID(`a\b`); err == nil {
		t.Fatal("a name with a separator was accepted")
	}
}

func TestWinDACLEntries(t *testing.T) {
	sid := "S-1-5-80-1-2-3-4-5"
	deny := profileACE("D", "OICI", maskDenyWrite, sid)
	allow := profileACE("A", "OICI", maskModify, sid)
	d, err := parseWinDACL(uploadsSDDL)
	if err != nil || len(d.aces) != 4 || d.protected() {
		t.Fatalf("parse: %+v, %v", d, err)
	}
	next, added := d.with([]winACE{deny, allow})
	want := `D:` + deny.text + `(A;OICI;0x1301bf;;;IU)` + allow.text
	if len(added) != 2 || next.explicit() != want {
		t.Fatalf("with: %s\nwant  %s", next.explicit(), want)
	}
	// The inherited entries stay behind the list's own.
	if last := next.aces[len(next.aces)-1]; !last.inherited() || len(next.aces) != 6 {
		t.Fatalf("order after the change: %+v", next.aces)
	}
	// Nothing is added twice, however the system prints the entry back:
	// names for the rights, the flags in another order, the SID in lower
	// case.
	printed := `D:AI(D;CIOI;DCLCRPDTCRSDWDWO;;;` + strings.ToLower(sid) + `)(A;OICI;0x1301bf;;;IU)` + allow.text + `(A;OICIID;FA;;;SY)`
	back, err := parseWinDACL(printed)
	if err != nil {
		t.Fatal(err)
	}
	if _, again := back.with([]winACE{deny, allow}); len(again) != 0 {
		t.Fatalf("entries added twice: %+v", again)
	}
	// An inherited copy of the entry is not the entry.
	inherited, _ := parseWinDACL(`D:AI(D;OICIID;0xd0156;;;` + sid + `)`)
	if inherited.has(deny) {
		t.Fatal("an inherited entry was taken for the profile's own")
	}
	rest, n := back.without([]winACE{deny, allow})
	if n != 2 || rest.explicit() != `D:(A;OICI;0x1301bf;;;IU)` {
		t.Fatalf("without: %d, %s", n, rest.explicit())
	}
	// A protected list is written protected, with every entry.
	p, _ := parseWinDACL(`D:PAI(A;OICI;FA;;;SY)`)
	if next, _ := p.with([]winACE{deny}); !next.protected() || next.explicit() != `D:P`+deny.text+`(A;OICI;FA;;;SY)` {
		t.Fatalf("protected: %s", next.explicit())
	}
	// A conditional entry keeps its brackets.
	if c, err := parseWinDACL(`D:(XA;;FA;;;BA;(@User.Title=="x"))(A;;FA;;;SY)`); err != nil || len(c.aces) != 2 {
		t.Fatalf("conditional entry: %+v, %v", c, err)
	}
	for _, bad := range []string{"", "O:BAD:(A;;FA;;;SY)", "D:NO_ACCESS_CONTROL", "D:(A;;FA;;;SY", "D:(A;;FA)", "D:(A;;FA;;;SY)S:(AU;SA;FA;;;WD)"} {
		if _, err := parseWinDACL(bad); err == nil {
			t.Errorf("%q was read as an access list", bad)
		}
	}
	for _, dir := range []string{winRoot, winUploads, `D:\sites\app one\data`} {
		if err := winDir(dir); err != nil {
			t.Errorf("%s: %v", dir, err)
		}
	}
	for _, dir := range []string{`C:\`, `C:`, `\\server\share\x`, `C:\a\..\b`, `C:\a\`, `C:\a \b`, `C:/a`, `/var/www`, `C:\a\b.`, `C:\a;b`, ""} {
		if err := winDir(dir); err == nil {
			t.Errorf("%q was accepted as a directory", dir)
		}
	}
}

func TestServiceQueriesAreRead(t *testing.T) {
	if v, ok := scValue(winFixture(t, "sc-qsidtype-none.txt"), "SERVICE_SID_TYPE"); !ok || !reflect.DeepEqual(v, []string{"NONE"}) {
		t.Fatalf("sid type %v %v", v, ok)
	}
	if v, ok := scValue(winFixture(t, "sc-qprivs-empty.txt"), "PRIVILEGES"); !ok || len(v) != 0 {
		t.Fatalf("empty privileges %v %v", v, ok)
	}
	v, ok := scValue(winFixture(t, "sc-qprivs-wide.txt"), "PRIVILEGES")
	if !ok || !reflect.DeepEqual(v, []string{"SeChangeNotifyPrivilege", "SeImpersonatePrivilege", "SeDebugPrivilege"}) || boundedPrivs(v) {
		t.Fatalf("wide privileges %v %v", v, ok)
	}
	if v, _ := scValue(winFixture(t, "sc-qprivs-profile.txt"), "PRIVILEGES"); !boundedPrivs(v) {
		t.Fatalf("the profile's privileges are not bounded: %v", v)
	}
	if _, ok := scValue("[SC] OpenService FAILED 1060:\n", "PRIVILEGES"); ok || boundedPrivs(nil) {
		t.Fatal("a failed query was read as an answer")
	}
}

// winProfiled is a held-unit fixture on Windows with access lists kept in
// memory.
type winProfiled struct {
	*containFixture
	dacl   map[string]string
	writes int
	// links are junctions: the path, and the directory it leads to.
	links map[string]string
	// openErr and setErr, when set, answer for a path before the fixture.
	openErr func(path string) error
	setErr  func(path string) error
}

// open is Env.OpenACL on the fixture. A path that is a junction is opened
// as the junction, and a path below one is opened where the junction leads,
// as Windows does; what happens then is openedDir's decision, the one the
// real host takes. A handle stays on the directory it opened.
func (w *winProfiled) open(path string, write bool) (ACLHandle, error) {
	if w.openErr != nil {
		if err := w.openErr(path); err != nil {
			return nil, err
		}
	}
	final, attrs := path, uint32(attrDirectory)
	for link, target := range w.links {
		switch {
		case strings.EqualFold(path, link):
			attrs |= attrReparse
		case pathInside(path, link):
			final = target + path[len(link):]
		}
	}
	if _, ok := w.dacl[final]; !ok {
		return nil, errors.New("no such path in the fixture")
	}
	if err := openedDir(path, `\\?\`+final, attrs); err != nil {
		return nil, err
	}
	return &fixtureACL{w: w, dir: final, write: write}, nil
}

type fixtureACL struct {
	w     *winProfiled
	dir   string
	write bool
}

func (h *fixtureACL) DACL() (string, error) { return h.w.dacl[h.dir], nil }

func (h *fixtureACL) SetDACL(sddl string, protected bool) error {
	if !h.write {
		return errors.New("the directory was not opened for writing")
	}
	if h.w.setErr != nil {
		if err := h.w.setErr(h.dir); err != nil {
			return err
		}
	}
	// The system puts the inherited entries back behind the written ones.
	was, _ := parseWinDACL(h.w.dacl[h.dir])
	for _, e := range was.aces {
		if e.inherited() && !protected {
			sddl += e.text
		}
	}
	h.w.dacl[h.dir] = strings.Replace(sddl, "D:", "D:AI", 1)
	h.w.writes++
	return nil
}

func (h *fixtureACL) Close() error { return nil }

func newWinProfiled(t *testing.T, kind string, more ...func(*pack.RulePart, *pack.SitePart)) *winProfiled {
	t.Helper()
	w := &winProfiled{dacl: map[string]string{winRoot: rootSDDL, winUploads: uploadsSDDL}}
	w.containFixture = newContain(t, "windows", func(r *pack.RulePart, s *pack.SitePart) {
		arm(RuleShell, cases.HoldService)(r, s)
		r.Profiles = append(r.Profiles, pack.Profile{ID: "win-site", WritableDirs: []string{winUploads}})
		s.Releases = []cases.Release{cases.PermissionsApplied}
		s.Allowlists[egress.KeyProfile+"fixture.service"] = []string{"win-site"}
		s.Allowlists[KeyHoldKind+"fixture.service"] = []string{kind}
		for _, m := range more {
			m(r, s)
		}
	})
	w.a.cfg.Sites[0].Root = winRoot
	w.a.env.Getenv = func(string) string { return "" }
	w.a.env.OpenACL = w.open
	return w
}

const (
	// sysDir is where the fixture host keeps the programs of Windows.
	sysDir = `C:\Windows\System32\`
	// ownerEntry is the profile's owner-rights entry.
	ownerEntry = `(A;OICI;0x20000;;;S-1-3-4)`

	askIdentity = `C:\Windows\System32\inetsrv\appcmd.exe list apppool fixture /text:processModel.identityType`
	setIdentity = `C:\Windows\System32\inetsrv\appcmd.exe set apppool /apppool.name:fixture /processModel.identityType:`
	stopPool    = `C:\Windows\System32\inetsrv\appcmd.exe stop apppool /apppool.name:fixture`
	startPool   = `C:\Windows\System32\inetsrv\appcmd.exe start apppool /apppool.name:fixture`
)

// permissions_applied on an application pool: the pool is set to its own
// identity, the access lists get the profile's entries for the pool's SID,
// and the pool starts only when a second reading of the host confirms both.
// Taking the profile back leaves the access lists and the identity as they
// were.
func TestWindowsProfilePool(t *testing.T) {
	w := newWinProfiled(t, "pool")
	ctx := context.Background()
	sid, _ := egress.PoolSID("fixture")
	w.host.outputs[askIdentity] = "LocalSystem\r\n"
	w.a.Signal(ctx, child(120, t0), t0)
	want := []string{stopPool, setIdentity + "ApplicationPoolIdentity"}
	if got := w.host.argvs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("hold ran %v", got)
	}
	wantRoot := `D:AI(D;OICI;0xd0156;;;` + sid + `)` + ownerEntry + `(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)`
	wantUploads := `D:AI(D;OIIO;0x20;;;` + sid + `)(A;OICI;0x1301bf;;;IU)(A;OICI;0x1301bf;;;` + sid + `)` + ownerEntry + `(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)`
	if w.dacl[winRoot] != wantRoot || w.dacl[winUploads] != wantUploads {
		t.Fatalf("access lists after the profile:\n%s\n%s", w.dacl[winRoot], w.dacl[winUploads])
	}
	recs, err := loadWinProfiles(w.dir)
	if rec := recs["fixture.service"]; err != nil || rec == nil || rec.Identity != "LocalSystem" || len(rec.Entries) != 5 || rec.Kind != "pool" || rec.Name != "fixture" {
		t.Fatalf("record %+v, %v", recs["fixture.service"], err)
	}
	// The pool still answers with its old identity: not released.
	w.a.checkReleases(ctx, t0.Add(time.Hour))
	if len(w.byState(cases.Held)) != 1 || len(w.host.ran) != 2 {
		t.Fatalf("released without a confirmed identity: %v", w.host.argvs())
	}
	// The identity is the pool's own, but an entry is gone from the root.
	w.host.outputs[askIdentity] = "ApplicationPoolIdentity\r\n"
	w.dacl[winRoot] = rootSDDL
	w.a.checkReleases(ctx, t0.Add(2*time.Hour))
	if len(w.byState(cases.Held)) != 1 || len(w.host.ran) != 2 {
		t.Fatalf("released without the root's entry: %v", w.host.argvs())
	}
	w.dacl[winRoot] = wantRoot
	w.a.checkReleases(ctx, t0.Add(3*time.Hour))
	if got := w.host.argvs(); len(got) != 3 || got[2] != startPool || len(w.byState(cases.Held)) != 0 {
		t.Fatalf("permissions_applied ran %v", got)
	}
	if k := w.a.extras[w.byAction(cases.HoldService)[0].ID].Contain; k.Released != "permissions_applied" {
		t.Fatalf("released by %q", k.Released)
	}
	// Applying again changes nothing.
	writes := w.writes
	if err := w.a.applyWinProfile(ctx, nil, w.a.store.Current(), "fixture.service"); err != nil || w.writes != writes || len(w.host.ran) != 3 {
		t.Fatalf("a second apply: %v, %d writes, ran %v", err, w.writes-writes, w.host.argvs())
	}
	// "agent profiles -remove".
	units, err := RemoveWinProfiles(ctx, w.dir, w.a.env)
	if err != nil || !reflect.DeepEqual(units, []string{"fixture.service"}) {
		t.Fatalf("remove: %v, %v", units, err)
	}
	if got := w.host.argvs(); len(got) != 4 || got[3] != setIdentity+"LocalSystem" {
		t.Fatalf("remove ran %v", got)
	}
	if w.dacl[winRoot] != rootSDDL || w.dacl[winUploads] != uploadsSDDL {
		t.Fatalf("access lists after the removal:\n%s\n%s", w.dacl[winRoot], w.dacl[winUploads])
	}
	if recs, _ := loadWinProfiles(w.dir); len(recs) != 0 {
		t.Fatalf("records after the removal: %+v", recs)
	}
	if units, err := RemoveWinProfiles(ctx, w.dir, w.a.env); err != nil || len(units) != 0 || len(w.host.ran) != 4 {
		t.Fatalf("a second removal: %v, %v", units, err)
	}
}

// A pool that runs as a named account is left alone: the agent holds no
// password to put the account back. A pool whose identity cannot be read, a
// site root that is not a plain drive path, and a host whose access lists
// cannot be read change nothing either. The unit stays held.
func TestWindowsProfileRefusals(t *testing.T) {
	ctx := context.Background()
	for name, prepare := range map[string]func(w *winProfiled){
		"named account":   func(w *winProfiled) { w.host.outputs[askIdentity] = "SpecificUser\n" },
		"unread identity": func(w *winProfiled) {},
		"site root":       func(w *winProfiled) { w.a.cfg.Sites[0].Root = `C:\` },
		"no access lists": func(w *winProfiled) {
			w.host.outputs[askIdentity] = "ApplicationPoolIdentity\n"
			w.dacl[winRoot], w.dacl[winUploads] = "D:NO_ACCESS_CONTROL", "D:NO_ACCESS_CONTROL"
		},
	} {
		w := newWinProfiled(t, "pool")
		prepare(w)
		w.a.Signal(ctx, child(120, t0), t0)
		w.a.checkReleases(ctx, t0.Add(time.Hour))
		if got := w.host.argvs(); len(got) != 1 || got[0] != stopPool || w.writes != 0 || len(w.byState(cases.Held)) != 1 {
			t.Errorf("%s: ran %v, %d access-list writes, held %d", name, got, w.writes, len(w.byState(cases.Held)))
		}
		if name != "no access lists" && (w.dacl[winRoot] != rootSDDL || w.dacl[winUploads] != uploadsSDDL) {
			t.Errorf("%s: an access list changed", name)
		}
	}
	// A profile directory that is not a Windows path is not written.
	w := newWinProfiled(t, "pool", func(r *pack.RulePart, _ *pack.SitePart) {
		r.Profiles[len(r.Profiles)-1].WritableDirs = []string{"/var/www/fixture/uploads"}
	})
	w.host.outputs[askIdentity] = "ApplicationPoolIdentity\n"
	w.a.Signal(ctx, child(120, t0), t0)
	if w.writes != 0 || len(w.byState(cases.Held)) != 1 {
		t.Fatalf("a Linux directory in a Windows profile: %d writes", w.writes)
	}
}

// permissions_applied on a Windows service: its SID type is restricted, its
// privileges are the fixed short list, and the access lists get the entries
// for the service's SID. Taking it back restores the recorded SID type and
// removes the privilege list the service did not have.
func TestWindowsProfileService(t *testing.T) {
	w := newWinProfiled(t, "service")
	ctx := context.Background()
	sid, _ := ServiceSID("fixture")
	w.host.outputs[sysDir+"sc.exe qsidtype fixture"] = winFixture(t, "sc-qsidtype-none.txt")
	w.host.outputs[sysDir+"sc.exe qprivs fixture"] = winFixture(t, "sc-qprivs-empty.txt")
	w.a.Signal(ctx, child(120, t0), t0)
	want := []string{sysDir + "sc.exe stop fixture", sysDir + "sc.exe sidtype fixture restricted", sysDir + "sc.exe privs fixture SeChangeNotifyPrivilege/SeCreateGlobalPrivilege"}
	if got := w.host.argvs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("hold ran %v", got)
	}
	if !strings.HasPrefix(w.dacl[winRoot], `D:AI(D;OICI;0xd0156;;;`+sid+`)`) || !strings.Contains(w.dacl[winUploads], `(A;OICI;0x1301bf;;;`+sid+`)`) {
		t.Fatalf("access lists after the profile:\n%s\n%s", w.dacl[winRoot], w.dacl[winUploads])
	}
	// The case records what was done to the unit.
	k := w.a.extras[w.byAction(cases.HoldService)[0].ID].Contain
	if joined := strings.Join(k.Commands, "\n"); !strings.Contains(joined, "sidtype fixture restricted") || !strings.Contains(joined, "access list of "+winRoot) {
		t.Fatalf("the case records %v", k.Commands)
	}
	w.a.checkReleases(ctx, t0.Add(time.Hour))
	if len(w.byState(cases.Held)) != 1 {
		t.Fatal("released before the service manager shows the rights")
	}
	// Restricted, but still with a privilege outside the list.
	w.host.outputs[sysDir+"sc.exe qsidtype fixture"] = winFixture(t, "sc-qsidtype-restricted.txt")
	w.host.outputs[sysDir+"sc.exe qprivs fixture"] = winFixture(t, "sc-qprivs-wide.txt")
	w.a.checkReleases(ctx, t0.Add(2*time.Hour))
	if len(w.byState(cases.Held)) != 1 {
		t.Fatal("released with a privilege outside the list")
	}
	w.host.outputs[sysDir+"sc.exe qprivs fixture"] = winFixture(t, "sc-qprivs-profile.txt")
	w.a.checkReleases(ctx, t0.Add(3*time.Hour))
	if got := w.host.argvs(); len(got) != 4 || got[3] != sysDir+"sc.exe start fixture" || len(w.byState(cases.Held)) != 0 {
		t.Fatalf("permissions_applied ran %v", got)
	}
	units, err := RemoveWinProfiles(ctx, w.dir, w.a.env)
	if err != nil || len(units) != 1 {
		t.Fatalf("remove: %v, %v", units, err)
	}
	got := w.host.argvs()
	if len(got) != 6 || got[4] != sysDir+`reg.exe delete HKLM\SYSTEM\CurrentControlSet\Services\fixture /v RequiredPrivileges /f` || got[5] != sysDir+"sc.exe sidtype fixture none" {
		t.Fatalf("remove ran %v", got)
	}
	if w.dacl[winRoot] != rootSDDL || w.dacl[winUploads] != uploadsSDDL {
		t.Fatalf("access lists after the removal:\n%s\n%s", w.dacl[winRoot], w.dacl[winUploads])
	}

	// A service that had a privilege list of its own gets that list back.
	v := newWinProfiled(t, "service")
	v.host.outputs[sysDir+"sc.exe qsidtype fixture"] = winFixture(t, "sc-qsidtype-restricted.txt")
	v.host.outputs[sysDir+"sc.exe qprivs fixture"] = winFixture(t, "sc-qprivs-wide.txt")
	v.a.Signal(ctx, child(120, t0), t0)
	if got := v.host.argvs(); len(got) != 2 || !strings.HasPrefix(got[1], sysDir+"sc.exe privs fixture ") {
		t.Fatalf("hold ran %v", got)
	}
	if _, err := RemoveWinProfiles(ctx, v.dir, v.a.env); err != nil {
		t.Fatal(err)
	}
	if got := v.host.argvs(); len(got) != 3 || got[2] != sysDir+"sc.exe privs fixture SeChangeNotifyPrivilege/SeImpersonatePrivilege/SeDebugPrivilege" {
		t.Fatalf("remove ran %v", got)
	}
}

// A pack that no longer gives the unit a profile takes the applied one back.
// What cannot be put back stays in the record and is one needs_help case.
func TestWindowsProfileFollowsThePack(t *testing.T) {
	w := newWinProfiled(t, "pool")
	ctx := context.Background()
	w.host.outputs[askIdentity] = "NetworkService\n"
	w.a.Signal(ctx, child(120, t0), t0)
	if recs, _ := loadWinProfiles(w.dir); len(recs) != 1 {
		t.Fatalf("records %+v", recs)
	}
	// The same pack again: nothing is taken back.
	w.a.dropWinProfiles(ctx, t0)
	if w.dacl[winRoot] == rootSDDL || len(w.host.ran) != 2 {
		t.Fatalf("the profile was taken back under the pack that assigns it: %v", w.host.argvs())
	}
	w.addPack(6, func(r *pack.RulePart, s *pack.SitePart) {
		arm(RuleShell, cases.HoldService)(r, s)
		s.Allowlists[KeyHoldKind+"fixture.service"] = []string{"pool"}
	})
	if err := w.a.loadPack(); err != nil {
		t.Fatal(err)
	}
	// The uploads directory cannot be written now.
	w.setErr = func(path string) error {
		if path == winUploads {
			return errors.New("access denied")
		}
		return nil
	}
	w.a.dropWinProfiles(ctx, t0.Add(time.Hour))
	recs, _ := loadWinProfiles(w.dir)
	rec := recs["fixture.service"]
	if rec == nil || len(rec.Entries) != 3 || rec.Identity != "" || w.dacl[winRoot] != rootSDDL {
		t.Fatalf("after a partial removal: %+v", rec)
	}
	if got := w.host.argvs(); len(got) != 3 || got[2] != setIdentity+"NetworkService" {
		t.Fatalf("removal ran %v", got)
	}
	if _, found := w.a.Book().ByKey("profile-undo:6:fixture.service"); !found {
		t.Fatalf("no needs_help case for the partial removal: %+v", w.a.Book().List())
	}
	w.setErr = nil
	w.a.dropWinProfiles(ctx, t0.Add(2*time.Hour))
	if recs, _ := loadWinProfiles(w.dir); len(recs) != 0 || w.dacl[winUploads] != uploadsSDDL || len(w.host.ran) != 3 {
		t.Fatalf("after the second removal: %+v, ran %v", recs, w.host.argvs())
	}
	if _, err := os.Stat(filepath.Join(w.dir, FileWinProfiles)); err != nil {
		t.Fatal(err)
	}
	// A directory that no longer exists has nothing to take back; any other
	// failure to read it keeps the entry in the record.
	gone := []winEntry{{`C:\inetpub\gone`, profileACE("D", "OICI", maskDenyWrite, "S-1-5-80-1-2-3-4-5").text}}
	w.openErr = func(string) error { return os.ErrNotExist }
	if left, err := dropEntries(w.a.env, gone); err != nil || len(left) != 0 {
		t.Fatalf("a directory that is gone: %v, %v", left, err)
	}
	w.openErr = func(string) error { return errors.New("access denied") }
	if left, err := dropEntries(w.a.env, gone); err == nil || len(left) != 1 {
		t.Fatalf("a directory that cannot be read: %v, %v", left, err)
	}
}

// agentData stands for a directory only SYSTEM writes: what a junction
// planted in a site would point at.
const agentData = `C:\ProgramData\wea`

// A directory of the profile that was replaced by a junction, or that is
// reached through one, gets no entry, and neither does the directory the
// junction leads to. Nothing else of the profile is applied and the unit
// stays held.
func TestWindowsProfileRefusesLinkedPaths(t *testing.T) {
	ctx := context.Background()
	for name, links := range map[string]map[string]string{
		"the writable directory is a junction": {winUploads: agentData},
		"the site root is a junction":          {winRoot: agentData},
		"a parent of the site is a junction":   {`C:\inetpub`: `C:\ProgramData`},
	} {
		w := newWinProfiled(t, "pool")
		w.host.outputs[askIdentity] = "LocalSystem\n"
		w.links = links
		for _, dir := range []string{agentData, agentData + `\uploads`, `C:\ProgramData\fixture`, `C:\ProgramData\fixture\uploads`} {
			w.dacl[dir] = rootSDDL
		}
		w.a.Signal(ctx, child(120, t0), t0)
		w.a.checkReleases(ctx, t0.Add(time.Hour))
		if got := w.host.argvs(); len(got) != 1 || got[0] != stopPool || w.writes != 0 || len(w.byState(cases.Held)) != 1 {
			t.Errorf("%s: ran %v, %d access-list writes, held %d", name, got, w.writes, len(w.byState(cases.Held)))
		}
		for dir, sddl := range w.dacl {
			if dir != winUploads && sddl != rootSDDL || dir == winUploads && sddl != uploadsSDDL {
				t.Errorf("%s: the access list of %s changed: %s", name, dir, sddl)
			}
		}
		if recs, _ := loadWinProfiles(w.dir); recs["fixture.service"] != nil && len(recs["fixture.service"].Entries) != 0 {
			t.Errorf("%s: entries recorded: %+v", name, recs["fixture.service"])
		}
	}
}

// After the profile was applied, a directory swapped for a junction to a
// directory that holds the same entries does not confirm the release, and
// taking the profile back does not touch what the junction leads to: the
// entry stays in the record.
func TestWindowsProfileLinkAfterApply(t *testing.T) {
	ctx := context.Background()
	w := newWinProfiled(t, "pool")
	w.host.outputs[askIdentity] = "ApplicationPoolIdentity\n"
	w.openErr = func(path string) error {
		if path == winUploads {
			return errors.New("access denied")
		}
		return nil
	}
	w.a.Signal(ctx, child(120, t0), t0)
	w.openErr = nil
	if err := w.a.applyWinProfile(ctx, nil, w.a.store.Current(), "fixture.service"); err != nil {
		t.Fatal(err)
	}
	if err := w.a.winProfileConfirmed(ctx, w.a.store.Current(), "fixture.service"); err != nil {
		t.Fatalf("the applied profile is not confirmed: %v", err)
	}
	applied := w.dacl[winUploads]
	w.dacl[agentData] = applied
	w.links = map[string]string{winUploads: agentData}
	if err := w.a.winProfileConfirmed(ctx, w.a.store.Current(), "fixture.service"); !errors.Is(err, errLinkedPath) {
		t.Fatalf("a junction confirmed the profile: %v", err)
	}
	w.a.checkReleases(ctx, t0.Add(time.Hour))
	if len(w.byState(cases.Held)) != 1 {
		t.Fatal("the unit was released through a junction")
	}
	units, err := RemoveWinProfiles(ctx, w.dir, w.a.env)
	if !errors.Is(err, errLinkedPath) || len(units) != 0 {
		t.Fatalf("remove through a junction: %v, %v", units, err)
	}
	if w.dacl[agentData] != applied || w.dacl[winRoot] != rootSDDL {
		t.Fatalf("after the removal:\n%s\n%s", w.dacl[agentData], w.dacl[winRoot])
	}
	recs, _ := loadWinProfiles(w.dir)
	if rec := recs["fixture.service"]; rec == nil || len(rec.Entries) != 3 {
		t.Fatalf("record after the removal: %+v", rec)
	}
}

// The decision on an opened directory: it is itself no link, it is a
// directory, and the system's own path for the handle is the one that was
// asked for.
func TestOpenedDir(t *testing.T) {
	for _, c := range []struct {
		want, final string
		attrs       uint32
		ok          bool
	}{
		{winUploads, `\\?\` + winUploads, attrDirectory, true},
		{winUploads, `\\?\C:\Inetpub\Fixture\Uploads`, attrDirectory, true},
		{winUploads, `\\?\` + winUploads, attrDirectory | attrReparse, false},
		{winUploads, `\\?\` + agentData, attrDirectory, false},
		{winUploads, `\\?\` + winUploads + `\more`, attrDirectory, false},
		{winUploads, `\\?\UNC\server\share\uploads`, attrDirectory, false},
		{winUploads, ``, attrDirectory, false},
		{winUploads, `\\?\` + winUploads, 0x20, false},
	} {
		err := openedDir(c.want, c.final, c.attrs)
		if (err == nil) != c.ok {
			t.Errorf("openedDir(%q, %q, %#x) = %v", c.want, c.final, c.attrs, err)
		}
	}
	if err := openedDir(winUploads, `\\?\`+agentData, attrDirectory); !errors.Is(err, errLinkedPath) {
		t.Errorf("another final path: %v", err)
	}
}

// No profile makes a directory of the agent or of Windows writable for a
// unit, nor a directory that holds one.
func TestWindowsProfileRefusesOwnDirectories(t *testing.T) {
	if !pathInside(`C:\ProgramData\WEA\updates`, `c:\programdata\wea`) || !pathInside(`C:\a`, `C:\a\`) ||
		pathInside(`C:\ProgramData\weaker`, `C:\ProgramData\wea`) || pathInside(`C:\a`, ``) {
		t.Fatal("pathInside")
	}
	for _, dir := range []string{`C:\Windows\Temp`, `C:\Windows`, `C:\agentdata\state`, `C:\agentdata`} {
		w := newWinProfiled(t, "pool", func(r *pack.RulePart, _ *pack.SitePart) {
			r.Profiles[len(r.Profiles)-1].WritableDirs = []string{dir}
		})
		w.a.dir = `C:\agentdata\state`
		w.dacl[dir] = rootSDDL
		w.host.outputs[askIdentity] = "ApplicationPoolIdentity\n"
		if _, _, err := w.a.winProfileFor(w.a.store.Current(), "fixture.service"); err == nil {
			t.Errorf("%s was accepted as a writable directory", dir)
		}
	}
}

// The owner-rights entry is on the root and on each writable directory, is
// recognised as the system prints it, and is taken back with the profile.
func TestWindowsProfileOwnerRights(t *testing.T) {
	w := winProfile{Root: winRoot, Dirs: []string{winUploads}, SID: "S-1-5-80-1-2-3-4-5"}
	paths, want := byPath(w.entries())
	if len(paths) != 2 {
		t.Fatalf("paths %v", paths)
	}
	for _, path := range paths {
		found := false
		for _, e := range want[path] {
			found = found || e.text == ownerEntry
		}
		if !found {
			t.Errorf("%s has no owner-rights entry: %+v", path, want[path])
		}
	}
	// As Windows prints it: the two-letter name and the right by name.
	printed, err := parseWinDACL(`D:AI(D;OICI;0xd0156;;;S-1-5-80-1-2-3-4-5)(A;OICI;RC;;;OW)(A;OICIID;FA;;;SY)`)
	if err != nil {
		t.Fatal(err)
	}
	if _, added := printed.with(want[winRoot]); len(added) != 0 {
		t.Fatalf("entries added twice: %+v", added)
	}
	// Another right for the owner, or the entry inherited from above, is
	// not the profile's entry.
	owner, _ := parseACE(ownerEntry)
	for _, other := range []string{`D:(A;OICI;0x60000;;;OW)`, `D:AI(A;OICIID;RC;;;OW)`, `D:(A;;RC;;;OW)`} {
		if d, _ := parseWinDACL(other); d.has(owner) {
			t.Errorf("%s was read as the profile's owner-rights entry", other)
		}
	}
	if back, n := printed.without(want[winRoot]); n != 2 || back.explicit() != "D:" {
		t.Fatalf("taken back: %d, %s", n, back.explicit())
	}
}
