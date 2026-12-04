package sysinfo

import (
	"bufio"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Disk is one mounted filesystem. UsedBytes plus AvailableBytes can be less
// than TotalBytes, because most filesystems reserve space for root.
type Disk struct {
	Mount          string `json:"mount"`
	Device         string `json:"device"`
	FS             string `json:"fs"`
	TotalBytes     uint64 `json:"total_bytes"`
	UsedBytes      uint64 `json:"used_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
}

type mount struct {
	device string
	path   string
	fs     string
}

// statfsFunc reports sizes in bytes for the filesystem holding path.
type statfsFunc func(path string) (total, used, available uint64, err error)

// parseMounts reads /proc/self/mounts.
func parseMounts(r io.Reader) ([]mount, error) {
	var out []mount
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		out = append(out, mount{
			device: unescapeMount(fields[0]),
			path:   unescapeMount(fields[1]),
			fs:     fields[2],
		})
	}
	return out, sc.Err()
}

// unescapeMount decodes the octal escapes the kernel uses in mount tables
// for space, tab, newline and backslash.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		// The first digit is at most 3 so the value fits in one byte.
		if s[i] == '\\' && i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '3' && isOctal(s[i+2]) && isOctal(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }

// diskFilesystems are the filesystem types that live on a disk of the
// machine's own. A mount is reported only if its type is one of these.
//
// Naming the types that are wanted, not the ones that are not, matters
// because the mount table is not all the system's own doing. Where FUSE is
// set up for it, an ordinary user can mount a filesystem of their own
// making and give it any device name they like, "/dev/sda1" included. Asked
// for its size, such a filesystem can answer "full", to set off an alert,
// or never answer, which would stop the sampling of everything else. Its
// type, though, is always "fuse" or "fuse.something", and that is not here.
// ("fuseblk" is: it is how NTFS is usually mounted, and only root can make
// one.)
var diskFilesystems = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "f2fs": true, "bcachefs": true,
	"jfs": true, "reiserfs": true, "nilfs2": true, "vfat": true, "msdos": true, "exfat": true,
	"ntfs": true, "ntfs3": true, "fuseblk": true, "hfs": true, "hfsplus": true, "udf": true, "zfs": true,
}

// maxMountText bounds a mount path or device name. Longer ones exist only
// to be awkward.
const maxMountText = 255

// plainText reports whether s can be shown as it is: valid, of a sensible
// length, and with nothing in it that would break a line or move a cursor.
// A mount path is whatever its owner typed, with escapes undone, and it
// ends up on the page and in the text of an alert.
func plainText(s string) bool {
	if s == "" || len(s) > maxMountText || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// selectMounts keeps the filesystems an owner thinks of as disks.
//
// Kept: filesystems of a kind that lives on a disk, on a block device, and
// ZFS datasets. Left out: kernel and memory filesystems, loop devices and
// squashfs images (snap packages), network filesystems, which can hang a
// size query when the remote end is down, and anything mounted through
// FUSE; see diskFilesystems.
//
// A block device mounted in several places, such as btrfs subvolumes or bind
// mounts, is reported once at its shortest mount path. The result is sorted
// by mount path.
func selectMounts(all []mount) []mount {
	byDevice := map[string]mount{}
	var zfs []mount
	for _, m := range all {
		switch {
		case !diskFilesystems[m.fs] || !plainText(m.path) || !plainText(m.device):
			continue
		case m.fs == "zfs":
			zfs = append(zfs, m)
		case !strings.HasPrefix(m.device, "/dev/"):
			continue
		case strings.HasPrefix(m.device, "/dev/loop"):
			continue
		default:
			if best, ok := byDevice[m.device]; !ok || shorterPath(m.path, best.path) {
				byDevice[m.device] = m
			}
		}
	}
	out := zfs
	for _, m := range byDevice {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

func shorterPath(a, b string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}

// readDisks sizes each selected mount. A mount that cannot be queried, for
// example because the service sandbox hides it, is skipped.
func readDisks(mounts []mount, statfs statfsFunc) []Disk {
	out := make([]Disk, 0, len(mounts))
	for _, m := range mounts {
		total, used, available, err := statfs(m.path)
		if err != nil || total == 0 {
			continue
		}
		out = append(out, Disk{
			Mount:          m.path,
			Device:         m.device,
			FS:             m.fs,
			TotalBytes:     total,
			UsedBytes:      used,
			AvailableBytes: available,
		})
	}
	return out
}
