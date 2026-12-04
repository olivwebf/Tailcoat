package sysinfo

import "syscall"

// statfs sizes the filesystem holding path. Available is what an
// unprivileged user can still write; used matches what df reports.
func statfs(path string) (total, used, available uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, 0, err
	}
	blockSize := uint64(st.Bsize)
	total = st.Blocks * blockSize
	if st.Blocks >= st.Bfree {
		used = (st.Blocks - st.Bfree) * blockSize
	}
	available = st.Bavail * blockSize
	return total, used, available, nil
}
