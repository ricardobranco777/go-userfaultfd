/* SPDX-License-Identifier: BSD-2-Clause */

package userfaultfd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Uffd wraps a userfaultfd file descriptor.
//
// The descriptor is non-blocking and registered with the Go runtime poller,
// so Close may be called concurrently with other methods: a goroutine
// blocked in ReadMsg is woken up and gets an error matching os.ErrClosed.
//
// Avoid calling File.Fd() as it makes deadlines (and thus ReadMsgTimeout)
// stop working. Use Uffd.Fd() or File.SyscallConn() instead.
type Uffd struct {
	File   *os.File
	api    *UffdioApi
	closed atomic.Bool
}

// New creates a new userfaultfd and performs the two-step API handshake.
// Returns an *Uffd or an error.
func New(flags int, features uint64) (*Uffd, error) {
	// The handshake is done on the raw fd, and only then is it wrapped in an
	// os.File. Older kernels report EPOLLERR for a userfaultfd that hasn't
	// completed UFFDIO_API, and if it is registered with the runtime poller
	// before that, the poller latches the error and all later waits fail
	// with "not pollable". This also avoids File.Fd(), which would put the
	// fd back into blocking mode.
	//
	// O_NONBLOCK is forced so os.NewFile registers it with the poller.
	fd, err := openFd(flags | unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}

	api, err := ApiHandshake(fd, 0)
	if err != nil {
		unix.Close(int(fd))
		return nil, err
	}

	if api.Api != UFFD_API {
		unix.Close(int(fd))
		return nil, ErrInvalidApi
	}

	// From UFFDIO_API(2) BUGS section:
	// In order to detect available userfault features and enable some subset of those features
	// the userfaultfd file descriptor must be closed after the first UFFDIO_API operation that
	// queries features availability and reopened before the second UFFDIO_API operation that
	// actually enables the desired features.
	if features != 0 {
		unix.Close(int(fd))
		if api.Features&features != features {
			return nil, ErrUnsupportedFeature
		}
		if fd, err = openFd(flags | unix.O_NONBLOCK); err != nil {
			return nil, err
		}
		if api, err = ApiHandshake(fd, features); err != nil {
			unix.Close(int(fd))
			return nil, err
		}
	}

	return &Uffd{
		File: os.NewFile(fd, "userfaultfd"),
		api:  api,
	}, nil
}

// Close closes the underlying file descriptor, waking up any goroutine
// blocked in ReadMsg. Calling it more than once returns os.ErrClosed.
func (u *Uffd) Close() error {
	u.closed.Store(true)
	return u.File.Close()
}

// Fd returns the underlying file descriptor, or -1 if closed.
// The descriptor is only valid until Close is called.
func (u *Uffd) Fd() int {
	fd := -1
	_ = u.control(func(f uintptr) error {
		fd = int(f)
		return nil
	})
	return fd
}

// mapErr converts the poller's closed-file error to os.ErrClosed.
func (u *Uffd) mapErr(err error) error {
	if err != nil && u.closed.Load() {
		return os.ErrClosed
	}
	return err
}

// control calls fn with the file descriptor while holding a reference to it,
// so it cannot be closed (and the number reused) while fn runs.
func (u *Uffd) control(fn func(fd uintptr) error) error {
	rc, err := u.File.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(fd) }); err != nil {
		return u.mapErr(err)
	}
	return ferr
}

// Features returns the API features.
func (u *Uffd) Features() uint64 {
	return u.api.Features
}

// Return the ioctls.
func (u *Uffd) Ioctls() uint64 {
	return u.api.Ioctls
}

// Returns string representation.
func (u *Uffd) String() string {
	return fmt.Sprintf("uffd(fd=%d, features=%#x, ioctls=%#x)", u.Fd(), u.api.Features, u.api.Ioctls)
}

// Returns true if ioctl is available.
func (u *Uffd) HasIoctl(ioctl int) bool {
	return u.api.Ioctls&ioctlBit(ioctl) != 0
}

// ioctlBit returns the bit for an _UFFDIO_* ioctl number in an Ioctls mask.
// The _UFFDIO_* constants are -1 when the build headers lack them, and a
// constant shift by a negative count does not compile, so always use this
// instead of writing 1<<_UFFDIO_FOO directly.
func ioctlBit(ioctl int) uint64 {
	if ioctl < 0 {
		return 0
	}
	return 1 << ioctl
}

// Continue resolves a minor page fault.
func (u *Uffd) Continue(start uintptr, length int, mode int) error {
	return u.control(func(fd uintptr) error {
		return Continue(fd, start, length, mode)
	})
}

// Copy resolves a page fault by copying from src to dst.
func (u *Uffd) Copy(dst, src uintptr, length int, mode int) (n int64, err error) {
	err = u.control(func(fd uintptr) error {
		n, err = Copy(fd, dst, src, length, mode)
		return err
	})
	return n, err
}

// Move moves pages from src to dst.
func (u *Uffd) Move(dst, src uintptr, length int, mode int) (n int64, err error) {
	err = u.control(func(fd uintptr) error {
		n, err = Move(fd, dst, src, length, mode)
		return err
	})
	return n, err
}

// Poison poisons pages in the given range.
func (u *Uffd) Poison(start uintptr, length int, mode int) (n int64, err error) {
	err = u.control(func(fd uintptr) error {
		n, err = Poison(fd, start, length, mode)
		return err
	})
	return n, err
}

// Register registers a memory range with the given mode.
func (u *Uffd) Register(start uintptr, length int, mode int) (reg *UffdioRegister, err error) {
	err = u.control(func(fd uintptr) error {
		reg, err = Register(fd, start, length, mode)
		return err
	})
	return reg, err
}

// RWProtect enables/disables read-write protection.
func (u *Uffd) RWProtect(start uintptr, length int, mode int) error {
	return u.control(func(fd uintptr) error {
		return RWProtect(fd, start, length, mode)
	})
}

// SetMode toggles asynchronous mode for features at runtime.
func (u *Uffd) SetMode(enable, disable uint64) error {
	return u.control(func(fd uintptr) error {
		return SetMode(fd, enable, disable)
	})
}

// Unregister unregisters a previously registered range.
func (u *Uffd) Unregister(start uintptr, length int) error {
	return u.control(func(fd uintptr) error {
		return Unregister(fd, start, length)
	})
}

// Wake wakes blocked page faults in the given range.
func (u *Uffd) Wake(start uintptr, length int) error {
	return u.control(func(fd uintptr) error {
		return Wake(fd, start, length)
	})
}

// WriteProtect enables/disables write protection.
func (u *Uffd) WriteProtect(start uintptr, length int, mode int) error {
	return u.control(func(fd uintptr) error {
		return WriteProtect(fd, start, length, mode)
	})
}

// Zeropage zero-fills a memory range.
func (u *Uffd) Zeropage(start uintptr, length int, mode int) (n int64, err error) {
	err = u.control(func(fd uintptr) error {
		n, err = Zeropage(fd, start, length, mode)
		return err
	})
	return n, err
}

// ReadMsgTimeout reads one event message from the userfaultfd, waiting up to
// timeout milliseconds for one to arrive. A negative timeout waits forever and
// zero does not wait at all. If no message is available in time, an
// *os.SyscallError wrapping EAGAIN is returned. If the Uffd is closed, an
// error matching os.ErrClosed is returned.
//
// The timeout is implemented with a read deadline on File, so concurrent
// calls with different timeouts affect each other.
func (u *Uffd) ReadMsgTimeout(timeout int) (*UffdMsg, error) {
	// Note: a deadline in the past fails before even trying to read,
	// so timeout == 0 is handled below by not waiting on EAGAIN.
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(time.Duration(timeout) * time.Millisecond)
	}
	if err := u.File.SetReadDeadline(deadline); err != nil {
		return nil, u.mapErr(err)
	}

	rc, err := u.File.SyscallConn()
	if err != nil {
		return nil, err
	}

	var msg UffdMsg
	buf := (*[unsafe.Sizeof(msg)]byte)(unsafe.Pointer(&msg))[:]

	var n int
	var rerr error
	err = rc.Read(func(fd uintptr) bool {
		rerr = retryOnEINTR(func() (err error) {
			n, err = unix.Read(int(fd), buf)
			return err
		})
		// Wait in the poller for readability, unless timeout == 0
		return rerr != unix.EAGAIN || timeout == 0
	})
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, os.NewSyscallError("read", unix.EAGAIN)
		}
		return nil, u.mapErr(err)
	}
	if rerr != nil {
		return nil, os.NewSyscallError("read", rerr)
	}
	if n != len(buf) {
		return nil, fmt.Errorf("truncated read: got %d, expected %d", n, len(buf))
	}

	return &msg, nil
}

// ReadMsg reads a single event message from the userfaultfd, blocking until
// one is available or the Uffd is closed (returning an error matching os.ErrClosed).
func (u *Uffd) ReadMsg() (*UffdMsg, error) {
	return u.ReadMsgTimeout(-1)
}

// Serve runs a pagefault loop and resolves faults using the provided src.
// Blocks until the Uffd is closed (returning nil) or an error occurs.
func (u *Uffd) Serve(start uintptr, src io.ReaderAt) error {
	// Use mmap to get page-aligned memory
	mem, err := unix.Mmap(-1, 0, pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return os.NewSyscallError("mmap", err)
	}
	defer unix.Munmap(mem)

	for {
		msg, err := u.ReadMsg()
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			return err
		}
		if msg.Event != UFFD_EVENT_PAGEFAULT {
			continue
		}

		addr := uintptr(msg.GetPagefault().Address)
		// Byte offset into src
		offset := int64(addr - start)

		// Read from src into memory
		if _, err := src.ReadAt(mem, offset); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("reader error at offset %d: %w", offset, err)
		}

		// Copy or Move to destination
		// TODO Add benchmark for Move vs Copy
		if HaveIoctlMove {
			_, err = u.Move(addr, uintptr(unsafe.Pointer(&mem[0])), pageSize, 0)
		} else {
			_, err = u.Copy(addr, uintptr(unsafe.Pointer(&mem[0])), pageSize, 0)
		}
		if err != nil {
			// Page already mapped
			if errors.Is(err, unix.EEXIST) {
				continue
			}
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			return fmt.Errorf("Move failed at 0x%x offset %d: %w", addr, offset, err)
		}
	}
}
