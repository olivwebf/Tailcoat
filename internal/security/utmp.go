// Package security gathers what an owner looks at to see whether a server
// is being left alone: who is logged in, who logged in lately, failed
// logins, whether a firewall is on, and which ports are listening.
package security

import (
	"encoding/binary"
	"io"
	"os"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// The login records Linux keeps (utmp for who is logged in now, wtmp for
// the history, btmp for failed attempts) share one binary layout: a
// sequence of fixed-size records. On 64-bit Linux a record is 384 bytes.
const (
	utmpRecordSize = 384

	utmpTypeOffset = 0
	utmpLineOffset = 8
	utmpLineLen    = 32
	utmpUserOffset = 44
	utmpUserLen    = 32
	utmpHostOffset = 76
	utmpHostLen    = 256
	utmpTimeOffset = 340

	typeLoginProcess = 6
	typeUserProcess  = 7

	// maxTail is how much of the end of a record file is read. Failed
	// logins on an exposed server can run to many megabytes; the recent
	// ones are what matter.
	maxTail = 2 << 20

	maxText = 128

	// replacement stands in for a character that is not passed on.
	replacement = 0xFFFD
)

// Record is one entry from a login record file.
type Record struct {
	// Type is the record's kind: 7 for a login session, 6 for a login in
	// progress (how failed attempts are recorded), and others for boots
	// and logouts.
	Type int
	User string
	// Line is the terminal: "pts/0", "tty1", or "ssh:notty" for a failed
	// SSH attempt.
	Line string
	// Host is where the login came from, if it was remote.
	Host string
	Time time.Time
}

// ParseRecords reads login records from r. A trailing partial record is
// ignored. Every text field is cut at its first NUL, bounded, and cleaned of
// anything that is not printable: the user name of a failed attempt is
// whatever the other end typed.
func ParseRecords(r io.Reader) []Record {
	var out []Record
	buf := make([]byte, utmpRecordSize)
	for {
		if _, err := io.ReadFull(r, buf); err != nil {
			return out
		}
		secs := binary.LittleEndian.Uint32(buf[utmpTimeOffset:])
		out = append(out, Record{
			Type: int(int16(binary.LittleEndian.Uint16(buf[utmpTypeOffset:]))),
			Line: cString(buf[utmpLineOffset : utmpLineOffset+utmpLineLen]),
			User: cString(buf[utmpUserOffset : utmpUserOffset+utmpUserLen]),
			Host: cString(buf[utmpHostOffset : utmpHostOffset+utmpHostLen]),
			Time: time.Unix(int64(secs), 0).UTC(),
		})
	}
}

// ReadRecordTail reads the records at the end of the file at path: all of
// them if the file is small, otherwise the last maxTail bytes' worth. more
// is true if earlier records were left unread.
func ReadRecordTail(path string) (records []Record, more bool, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, false, os.ErrInvalid
	}
	whole := info.Size() - info.Size()%utmpRecordSize
	start := int64(0)
	if whole > maxTail {
		start = whole - (maxTail - maxTail%utmpRecordSize)
		more = true
	}
	return ParseRecords(io.NewSectionReader(f, start, whole-start)), more, nil
}

// cString returns the text before the first NUL in b, cleaned.
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			b = b[:i]
			break
		}
	}
	return Clean(string(b))
}

// Clean makes a piece of text from a record safe to pass on: valid UTF-8,
// bounded, with no control characters and none of the invisible characters
// that change how the text around them is drawn, such as the ones that
// reverse its direction. A user name or host name has no use for them, and
// in a failed login they are chosen by whoever is at the other end.
func Clean(s string) string {
	out := make([]rune, 0, len(s))
	size := 0
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			r = replacement
		}
		n := utf8.RuneLen(r)
		if size+n > maxText {
			break
		}
		out = append(out, r)
		size += n
	}
	return string(out)
}
