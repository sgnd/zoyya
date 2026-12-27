//go:build linux || darwin

package store

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

var (
	curl = Program{Path: "/usr/bin/curl"}
	wget = Program{Path: "/usr/bin/wget"}
)

func addTraffic(t *testing.T, s *Store, rows ...Traffic) {
	t.Helper()
	if err := s.AddTraffic(context.Background(), rows); err != nil {
		t.Fatal(err)
	}
}

func trafficPage(t *testing.T, s *Store, q TrafficQuery) TrafficPage {
	t.Helper()
	p, err := s.TrafficRows(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Each count lands in its minute, its hour and its day; counts of one
// account, program and bucket add up, and two accounts never share a row.
func TestTrafficAddsIntoEveryBucket(t *testing.T) {
	at := time.Date(2026, 12, 20, 10, 30, 15, 0, time.UTC)
	c := &clock{t: at.Add(time.Minute)}
	o := options(t)
	c.use(&o)
	s := open(t, o)
	addTraffic(t, s,
		Traffic{At: at, Account: "501", Program: curl, Up: 100, Down: 1000},
		Traffic{At: at.Add(10 * time.Second), Account: "501", Program: curl, Up: 1, Down: 2},
		Traffic{At: at, Account: "502", Program: curl, Up: 7, Down: 7})
	for _, b := range []struct{ bucket, at string }{
		{BucketMinute, "2026-12-20T10:30:00Z"}, {BucketHour, "2026-12-20T10:00:00Z"}, {BucketDay, "2026-12-20T00:00:00Z"},
	} {
		p := trafficPage(t, s, TrafficQuery{Account: "501", Bucket: b.bucket})
		if len(p.Rows) != 1 || p.Rows[0] != (TrafficRow{Key: b.at, Up: 101, Down: 1002}) {
			t.Errorf("%s of 501: %+v; want one row at %s, 101 up, 1002 down", b.bucket, p.Rows, b.at)
		}
		p = trafficPage(t, s, TrafficQuery{Bucket: b.bucket})
		if len(p.Rows) != 1 || p.Rows[0].Up != 108 || p.Rows[0].Down != 1009 {
			t.Errorf("%s of every account: %+v; want 108 up, 1009 down", b.bucket, p.Rows)
		}
	}
}

// A row with no program or no account would read as nobody's: the whole
// batch is refused and nothing of it is written.
func TestTrafficWithoutProgramOrAccountIsRefused(t *testing.T) {
	s := open(t, options(t))
	for _, bad := range []Traffic{{Account: "501", Up: 1}, {Program: curl, Up: 1}} {
		err := s.AddTraffic(context.Background(), []Traffic{{Account: "501", Program: curl, Up: 5}, bad})
		if !errors.Is(err, ErrTrafficInvalid) {
			t.Errorf("AddTraffic with %+v = %v; want ErrTrafficInvalid", bad, err)
		}
	}
	if p := trafficPage(t, s, TrafficQuery{Bucket: BucketDay}); len(p.Rows) != 0 {
		t.Fatalf("rows %+v; a refused batch writes nothing", p.Rows)
	}
	if err := s.AddTraffic(context.Background(), make([]Traffic, trafficBatchMax+1)); err == nil {
		t.Fatal("a batch over the bound was taken")
	}
}

// A count past what SQLite holds stays at its most, also when it adds to a
// row: it never wraps to a small or negative number.
func TestTrafficCountsHoldAtTheirMost(t *testing.T) {
	s := open(t, options(t))
	at := time.Now()
	addTraffic(t, s, Traffic{At: at, Account: "501", Program: curl, Up: math.MaxUint64, Down: math.MaxInt64 - 1})
	addTraffic(t, s, Traffic{At: at, Account: "501", Program: curl, Up: 5, Down: 5})
	p := trafficPage(t, s, TrafficQuery{Bucket: BucketMinute})
	if len(p.Rows) != 1 || p.Rows[0].Up != math.MaxInt64 || p.Rows[0].Down != math.MaxInt64 {
		t.Fatalf("rows %+v; want both at MaxInt64", p.Rows)
	}
}

// A prune keeps minutes a day, hours a week and days the retention.
func TestPruneKeepsEachBucketItsTime(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	c := &clock{t: now}
	o := options(t)
	o.Retention = 30 * 24 * time.Hour
	c.use(&o)
	s := open(t, o)
	for _, ago := range []time.Duration{time.Hour, 2 * 24 * time.Hour, 10 * 24 * time.Hour, 40 * 24 * time.Hour} {
		addTraffic(t, s, Traffic{At: now.Add(-ago), Account: "501", Program: curl, Up: 1})
	}
	res, err := s.Prune(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{BucketMinute: 1, BucketHour: 2, BucketDay: 3}
	for bucket, n := range want {
		if p := trafficPage(t, s, TrafficQuery{Bucket: bucket}); len(p.Rows) != n {
			t.Errorf("%s: %d rows %+v; want %d", bucket, len(p.Rows), p.Rows, n)
		}
	}
	if res.Traffic != 12-6 {
		t.Errorf("the prune removed %d traffic rows; want 6", res.Traffic)
	}
}

// A reader of one account reads only that account's bytes, per program the
// most first, and pages go on where the last one ended.
func TestTrafficPerProgramAndPages(t *testing.T) {
	s := open(t, options(t))
	at := time.Now().Add(-time.Hour)
	addTraffic(t, s,
		Traffic{At: at, Account: "501", Program: curl, Up: 10, Down: 10},
		Traffic{At: at, Account: "501", Program: wget, Up: 50, Down: 0},
		Traffic{At: at, Account: "0", Program: Program{Path: "/usr/sbin/sshd"}, Up: 1 << 30})
	p := trafficPage(t, s, TrafficQuery{Account: "501", ByProgram: true, Since: at.Add(-time.Hour), Limit: 1})
	if p.Bucket != BucketMinute || len(p.Rows) != 1 || p.Rows[0].Key != "/usr/bin/wget" || !p.More {
		t.Fatalf("first page %+v", p)
	}
	p = trafficPage(t, s, TrafficQuery{Account: "501", ByProgram: true, Since: at.Add(-time.Hour), Offset: 1, Limit: 1})
	if len(p.Rows) != 1 || p.Rows[0].Key != "/usr/bin/curl" || p.More {
		t.Fatalf("second page %+v", p)
	}
}

// A row from before schema version 3 has no account. A reader of its own
// account never sees it; a reader of every account does.
func TestRowsWithoutAnAccountAreHiddenFromAnOwnAccountReader(t *testing.T) {
	o := options(t)
	s := open(t, o)
	at := time.Now().Add(-time.Hour)
	addTraffic(t, s, Traffic{At: at, Account: "501", Program: curl, Up: 1, Down: 1})
	db := raw(t, o.Dir)
	do(t, db, `INSERT INTO traffic (bucket_at, bucket, account, program_id, up_bytes, down_bytes)
		SELECT bucket_at, bucket, '', program_id, 1000, 1000 FROM traffic WHERE account = '501'`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	q := TrafficQuery{Since: at.Add(-time.Hour)}
	for _, account := range []string{"501", "0"} {
		q.Account = account
		for _, p := range trafficPage(t, s, q).Rows {
			if p.Up >= 1000 || p.Down >= 1000 {
				t.Errorf("a reader of account %s sees a row with no account: %+v", account, p)
			}
		}
	}
	q.Account = ""
	p := trafficPage(t, s, q)
	if len(p.Rows) != 1 || p.Rows[0].Up != 1001 {
		t.Fatalf("a reader of every account: %+v; want 1001 up", p)
	}
}

func TestBucketForPicksTheFinestKept(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		since time.Time
		want  string
	}{
		{now.Add(-time.Hour), BucketMinute},
		{now.Add(-MinuteSpan), BucketMinute},
		{now.Add(-MinuteSpan - time.Second), BucketHour},
		{now.Add(-HourKeep), BucketHour},
		{now.Add(-HourKeep - time.Second), BucketDay},
		{time.Time{}, BucketDay},
	} {
		if got := BucketFor(c.since, now); got != c.want {
			t.Errorf("BucketFor(%v) = %s; want %s", c.since, got, c.want)
		}
	}
}

func TestTrafficQueryIsChecked(t *testing.T) {
	s := open(t, options(t))
	now := time.Now()
	for _, q := range []TrafficQuery{
		{Limit: -1}, {Limit: MaxConnectionPage + 1}, {Offset: -1}, {Bucket: "week"},
		{Since: now, Until: now.Add(-time.Second)},
	} {
		if _, err := s.TrafficRows(context.Background(), q); err == nil {
			t.Errorf("TrafficRows(%+v) was taken", q)
		}
	}
}
