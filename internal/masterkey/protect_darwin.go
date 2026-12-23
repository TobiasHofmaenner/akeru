package masterkey

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// ProtectProcess disables core dumps and denies debuggers access to the memory. macOS cannot lock the memory of a whole
// process, so there is always an error. It names everything that was not possible, and is meant to be logged as a warning.
func ProtectProcess() error {
	errs := []error{errors.New("memory is not locked: macOS does not support it")}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		errs = append(errs, fmt.Errorf("core dumps are not disabled: %w", err))
	}
	if err := unix.PtraceDenyAttach(); err != nil {
		errs = append(errs, fmt.Errorf("debuggers are not denied: %w", err))
	}
	return errors.Join(errs...)
}
