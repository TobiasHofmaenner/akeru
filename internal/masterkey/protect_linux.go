package masterkey

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// ProtectProcess disables core dumps, denies other processes of the same user access to the memory, and locks the memory
// so that it is not written to swap. It does as much as it can. The error names everything that was not possible, and is
// meant to be logged as a warning.
func ProtectProcess() error {
	var errs []error
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		errs = append(errs, fmt.Errorf("core dumps are not disabled: %w", err))
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		errs = append(errs, fmt.Errorf("the process is not marked as not dumpable: %w", err))
	}
	if err := lockMemory(); err != nil {
		errs = append(errs, fmt.Errorf("memory is not locked: %w", err))
	}
	return errors.Join(errs...)
}

// lockMemory refuses to work with a finite limit. mlockall could succeed at first, but as soon as the process grows
// beyond the limit, the Go runtime would get no more memory and end the process, and with it the key.
func lockMemory() error {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
		return fmt.Errorf("read the limit: %w", err)
	}
	if limit.Cur != unix.RLIM_INFINITY {
		privileged, err := mayExceedLimit()
		if err != nil {
			return fmt.Errorf("read the capabilities: %w", err)
		}
		if !privileged {
			return fmt.Errorf("the limit for locked memory is %d bytes, it has to be unlimited", limit.Cur)
		}
	}
	// MCL_ONFAULT locks only pages that are in use, instead of everything the runtime has reserved.
	return unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE | unix.MCL_ONFAULT)
}

func mayExceedLimit() (bool, error) {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData // version 3 of the call always writes two entries
	if err := unix.Capget(&header, &data[0]); err != nil {
		return false, err
	}
	return data[0].Effective&(1<<unix.CAP_IPC_LOCK) != 0, nil
}
