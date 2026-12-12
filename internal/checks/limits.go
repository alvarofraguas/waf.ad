package checks

import (
	"errors"
	"io"
	"io/fs"
	"strings"
	"time"
)

// Limits bound what one pass of a check that reads a site tree may cost.
// The account that owns the tree chooses what is in it; it does not choose
// how long the agent reads. A zero field means the default; a negative
// PassTime or PassBytes means no bound for the pass.
type Limits struct {
	// MaxScript is the largest script or page file that is hashed. A larger
	// one is reported and not read.
	MaxScript int64
	// MaxScan is how much of each file the private-key scan reads.
	MaxScan int64
	// FileTime is how long one file may take.
	FileTime time.Duration
	// PassTime and PassBytes are how long one pass of one check may take
	// and how much it may read. A pass that reaches either stops, and the
	// next pass reads on from the file it stopped at.
	PassTime  time.Duration
	PassBytes int64
}

// DefaultLimits are the limits a check uses when it is given none.
var DefaultLimits = Limits{
	MaxScript: 16 << 20,
	MaxScan:   4 << 20,
	FileTime:  2 * time.Second,
	PassTime:  20 * time.Second,
	PassBytes: 2 << 30,
}

func (l Limits) filled() Limits {
	d := DefaultLimits
	if l.MaxScript > 0 {
		d.MaxScript = l.MaxScript
	}
	if l.MaxScan > 0 {
		d.MaxScan = l.MaxScan
	}
	if l.FileTime > 0 {
		d.FileTime = l.FileTime
	}
	if l.PassTime != 0 {
		d.PassTime = l.PassTime
	}
	if l.PassBytes != 0 {
		d.PassBytes = l.PassBytes
	}
	return d
}

// Cursor is where a pass that ran out of its budget stopped. The next pass
// of the same check reads on from there, so a tree too large for one pass is
// still read to its end, a part at a time. One check uses one cursor; it is
// not safe for concurrent use.
type Cursor struct {
	after string
}

// errSlow means one file took longer than Limits.FileTime.
var errSlow = errors.New("checks: the file took too long to read")

// clock is the time source of a pass. Tests replace it.
var clock = time.Now

// pass is the budget of one pass of one check.
type pass struct {
	lim   Limits
	start time.Time
	bytes int64
}

func newPass(l Limits) *pass { return &pass{lim: l.filled(), start: clock()} }

// spent reports whether the pass has used its time or its bytes.
func (p *pass) spent() bool {
	if p.lim.PassBytes > 0 && p.bytes >= p.lim.PassBytes {
		return true
	}
	return p.lim.PassTime > 0 && clock().Sub(p.start) >= p.lim.PassTime
}

// reader reads one file within the file's time limit and counts what it
// read against the pass.
func (p *pass) reader(r io.Reader) io.Reader {
	return &timedReader{r: r, p: p, until: clock().Add(p.lim.FileTime)}
}

type timedReader struct {
	r     io.Reader
	p     *pass
	until time.Time
}

func (t *timedReader) Read(b []byte) (int, error) {
	if !clock().Before(t.until) {
		return 0, errSlow
	}
	if len(b) > scanChunk {
		b = b[:scanChunk]
	}
	n, err := t.r.Read(b)
	t.p.bytes += int64(n)
	return n, err
}

// cmpPath orders two slash paths the way a walk of the tree meets them: by
// their elements, one at a time.
func cmpPath(a, b string) int {
	for {
		ea, ra, moreA := strings.Cut(a, "/")
		eb, rb, moreB := strings.Cut(b, "/")
		if c := strings.Compare(ea, eb); c != 0 {
			return c
		}
		switch {
		case !moreA && !moreB:
			return 0
		case !moreA:
			return -1
		case !moreB:
			return 1
		}
		a, b = ra, rb
	}
}

// walk calls visit for each regular file under root in the order of the
// tree, starting after the cursor. It stops when the pass is spent and
// moves the cursor to the last file it passed; a walk that reaches the end
// clears the cursor. complete is true when it reached the end.
func walk(root fs.FS, p *pass, cur *Cursor, visit func(name string, d fs.DirEntry) error) (complete bool, err error) {
	if cur == nil {
		cur = &Cursor{}
	}
	after, last, stopped := cur.after, cur.after, false
	err = fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			if swapped(name, err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			// A directory whose every file is before the cursor was read by
			// an earlier pass.
			if after != "" && name != "." && cmpPath(name, after) < 0 && !strings.HasPrefix(after, name+"/") {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || after != "" && cmpPath(name, after) <= 0 {
			return nil
		}
		if p.spent() {
			stopped = true
			return fs.SkipAll
		}
		if err := visit(name, d); err != nil {
			return err
		}
		last = name
		return nil
	})
	if err != nil {
		return false, err
	}
	if stopped {
		cur.after = last
		return false, nil
	}
	cur.after = ""
	return true, nil
}
