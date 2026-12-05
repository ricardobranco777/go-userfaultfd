/* SPDX-License-Identifier: BSD-2-Clause */

package userfaultfd

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestNew(t *testing.T) {
	// Try creating a userfaultfd with no special features
	uffd, err := New(flags|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if uffd.Fd() < 0 {
		t.Errorf("invalid fd: %d", uffd.Fd())
	}

	fdFlags, _ := unix.FcntlInt(uintptr(uffd.Fd()), unix.F_GETFD, 0)
	if fdFlags&unix.FD_CLOEXEC == 0 {
		t.Errorf("FD_CLOEXEC not set")
	}

	fl, _ := unix.FcntlInt(uintptr(uffd.Fd()), unix.F_GETFL, 0)
	if fl&unix.O_NONBLOCK == 0 {
		t.Errorf("O_NONBLOCK not set")
	}

	uffd.Close()
	if err := unix.Close(uffd.Fd()); err == nil {
		t.Fatal("Close failed")
	}

	t.Logf("Userfaultfd API: %d, features: 0x%x, ioctls: 0x%x", uffd.api.Api, uffd.Features(), uffd.Ioctls())

	// Test enabling a feature
	features := uint64(UFFD_FEATURE_PAGEFAULT_FLAG_WP)
	uffd, err = New(flags, features)
	if err != nil {
		t.Logf("New with requested features 0x%x skipped: %v", features, err)
	} else {
		uffd.Close()
	}
}

func TestReadMsgNoEvent(t *testing.T) {
	uffd, err := New(flags, 0)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer uffd.Close()

	done := make(chan struct{})
	go func() {
		// ReadMsg blocks forever now, so never returns
		_, _ = uffd.ReadMsg()
		close(done)
	}()

	select {
	case <-done:
		t.Fatalf("ReadMsg returned unexpectedly")
	case <-time.After(50 * time.Millisecond):
		// expected
	}
}

func TestReadMsgNonBlocking(t *testing.T) {
	uffd, err := New(flags, 0)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer uffd.Close()

	// Non-blocking poll attempt
	_, err = uffd.ReadMsgTimeout(0)
	if err == nil {
		t.Fatalf("expected EAGAIN from nonblocking read, got nil")
	}

	var serr *os.SyscallError
	if !errors.As(err, &serr) {
		t.Fatalf("expected *os.SyscallError wrapping EAGAIN, got %T: %v", err, err)
	}

	if !errors.Is(serr.Err, unix.EAGAIN) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHasIoctl(t *testing.T) {
	uffd, err := New(flags, 0)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer uffd.Close()

	tests := []struct {
		ioctl int
		want  bool
	}{
		{_UFFDIO_API, true},
		{_UFFDIO_REGISTER, true},
		{_UFFDIO_UNREGISTER, true},
		{-1, false}, // fallback value for ioctls missing from build headers
	}

	for _, tt := range tests {
		got := uffd.HasIoctl(tt.ioctl)
		if got != tt.want {
			t.Fatalf("HasIoctl(%d) = %v, want %v", tt.ioctl, got, tt.want)
		}
	}
}

func TestReadMsgTimeoutImmediate(t *testing.T) {
	uffd, err := New(flags, 0)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer uffd.Close()

	_, err = uffd.ReadMsgTimeout(0)
	if err == nil {
		t.Fatalf("expected EAGAIN, got nil")
	}
	if !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReadMsgTimeoutShort(t *testing.T) {
	uffd, err := New(flags, 0)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer uffd.Close()

	// 50ms timeout for reasonable CI runtime
	_, err = uffd.ReadMsgTimeout(50)
	if err == nil {
		t.Fatalf("expected timeout EAGAIN, got nil")
	}
	if !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("unexpected error from ReadMsgTimeout(50): %v", err)
	}
}

func TestReadMsgTimeoutTable(t *testing.T) {
	tests := []struct {
		name     string
		flags    int
		timeout  int
		expectFn func(t *testing.T, err error, elapsed time.Duration)
	}{
		{
			name:    "nonblocking-timeout0",
			flags:   flags | unix.O_NONBLOCK,
			timeout: 0,
			expectFn: func(t *testing.T, err error, elapsed time.Duration) {
				if err == nil {
					t.Fatalf("expected EAGAIN, got nil")
				}
				if !errors.Is(err, unix.EAGAIN) {
					t.Fatalf("expected EAGAIN, got %v", err)
				}
				if elapsed > 10*time.Millisecond {
					t.Fatalf("nonblocking timeout=0 should return immediately, took %v", elapsed)
				}
			},
		},
		{
			name:    "nonblocking-timeout-positive",
			flags:   flags | unix.O_NONBLOCK,
			timeout: 50,
			expectFn: func(t *testing.T, err error, elapsed time.Duration) {
				if err == nil {
					t.Fatalf("expected EAGAIN, got nil")
				}
				if !errors.Is(err, unix.EAGAIN) {
					t.Fatalf("expected EAGAIN, got %v", err)
				}
				if elapsed < 45*time.Millisecond {
					t.Fatalf("timeout did not wait long enough: %v", elapsed)
				}
			},
		},
		{
			name:    "nonblocking-timeout-negative",
			flags:   flags | unix.O_NONBLOCK,
			timeout: -1,
			expectFn: func(t *testing.T, err error, elapsed time.Duration) {
				// should block forever -> must not return within test window
				if err != nil {
					t.Fatalf("expected block, got err=%v", err)
				}
				if elapsed < 40*time.Millisecond {
					t.Fatalf("should block indefinitely, returned after %v", elapsed)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uffd, err := New(tt.flags, 0)
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}
			defer uffd.Close()

			done := make(chan error, 1)
			start := time.Now()

			go func() {
				_, err := uffd.ReadMsgTimeout(tt.timeout)
				done <- err
			}()

			var resultErr error

			if tt.timeout < 0 {
				// block indefinitely: expect no result in 40ms
				select {
				case resultErr = <-done:
				case <-time.After(40 * time.Millisecond):
				}
			} else {
				select {
				case resultErr = <-done:
				case <-time.After(time.Duration(tt.timeout+20) * time.Millisecond):
					t.Fatalf("ReadMsgTimeout(%d) hung unexpectedly", tt.timeout)
				}
			}

			tt.expectFn(t, resultErr, time.Since(start))
		})
	}
}

func TestUffdWithLocalFile(t *testing.T) {
	f, err := os.Open("/bin/bash")
	if err != nil {
		t.Skipf("skipping: testdata file missing: %v", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	size := int(info.Size())

	u, err := New(flags, 0)
	if err != nil {
		t.Skipf("skipping: userfaultfd not available: %v", err)
	}
	defer u.Close()

	length := (size + pageSize - 1) &^ (pageSize - 1)

	mem, err := unix.Mmap(-1, 0, length, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("mmap failed: %v", err)
	}
	defer unix.Munmap(mem)

	start := uintptr(unsafe.Pointer(&mem[0]))

	if _, err := u.Register(start, length, UFFDIO_REGISTER_MODE_MISSING); err != nil {
		t.Fatalf("skipping: UFFD register failed: %v", err)
	}

	go func() {
		_ = u.Serve(start, f)
	}()

	// Touch the mapping to trigger faults over the region
	data := mem[:size]

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek failed: %v", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("failed computing reference hash: %v", err)
	}
	expectedHash := h.Sum(nil)

	actualHash := sha256.Sum256(data[:size])

	if !bytes.Equal(expectedHash, actualHash[:]) {
		t.Fatalf("content mismatch: expected %x got %x", expectedHash, actualHash)
	}
}

// setupRWP creates a Uffd with the given features and a populated anonymous
// page registered with UFFDIO_REGISTER_MODE_RWP.
func setupRWP(t *testing.T, features uint64) (*Uffd, []byte) {
	t.Helper()

	if !HaveIoctlRWProtect {
		t.Skip("UFFDIO_RWPROTECT not available")
	}

	u, err := New(flags, features)
	if err != nil {
		if errors.Is(err, ErrUnsupportedFeature) {
			t.Skipf("features 0x%x not supported by kernel", features)
		}
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { u.Close() })

	mem, err := unix.Mmap(-1, 0, pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("mmap failed: %v", err)
	}
	t.Cleanup(func() { unix.Munmap(mem) })

	// Populate the page so protection applies to a present PTE
	mem[0] = 0x42

	addr := uintptr(unsafe.Pointer(&mem[0]))
	reg, err := u.Register(addr, pageSize, UFFDIO_REGISTER_MODE_RWP)
	if err != nil {
		t.Fatalf("Register (RWP) failed: %v", err)
	}
	t.Cleanup(func() { _ = u.Unregister(addr, pageSize) })

	if reg.Ioctls&ioctlBit(_UFFDIO_RWPROTECT) == 0 {
		t.Fatalf("UFFDIO_RWPROTECT not available for registered range: ioctls=%#x", reg.Ioctls)
	}

	return u, mem
}

// startReader reads mem[0] in a goroutine, expecting it to block on a RWP fault.
// A cleanup ensures the goroutine is released before mem is unmapped.
func startReader(t *testing.T, u *Uffd, mem []byte) <-chan byte {
	t.Helper()

	done := make(chan byte, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		done <- mem[0]
	}()
	t.Cleanup(func() {
		_ = u.RWProtect(uintptr(unsafe.Pointer(&mem[0])), pageSize, 0)
		<-finished
	})
	return done
}

func TestRWProtect(t *testing.T) {
	u, mem := setupRWP(t, UFFD_FEATURE_RWP)
	addr := uintptr(unsafe.Pointer(&mem[0]))

	if err := u.RWProtect(addr, pageSize, UFFDIO_RWPROTECT_MODE_RWP); err != nil {
		t.Fatalf("RWProtect (enable) failed: %v", err)
	}

	// A read access must now deliver a RWP fault
	done := startReader(t, u, mem)

	msg, err := u.ReadMsgTimeout(5000)
	if err != nil {
		t.Fatalf("ReadMsgTimeout failed: %v", err)
	}
	if msg.Event != UFFD_EVENT_PAGEFAULT {
		t.Fatalf("unexpected event: %#x", msg.Event)
	}
	pf := msg.GetPagefault()
	if pf.Flags&UFFD_PAGEFAULT_FLAG_RWP == 0 {
		t.Errorf("expected UFFD_PAGEFAULT_FLAG_RWP in flags, got %#x", pf.Flags)
	}
	if pf.Flags&UFFD_PAGEFAULT_FLAG_WRITE != 0 {
		t.Errorf("unexpected UFFD_PAGEFAULT_FLAG_WRITE for read fault: %#x", pf.Flags)
	}
	if uintptr(pf.Address)&^uintptr(pageSize-1) != addr {
		t.Errorf("fault address %#x not in page %#x", pf.Address, addr)
	}

	// Remove protection, which also wakes the faulting thread
	if err := u.RWProtect(addr, pageSize, 0); err != nil {
		t.Fatalf("RWProtect (disable) failed: %v", err)
	}

	select {
	case b := <-done:
		if b != 0x42 {
			t.Errorf("unexpected content after unprotect: got %#x, want 0x42", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("faulting thread was not woken up")
	}
}

func TestRWProtectAsync(t *testing.T) {
	u, mem := setupRWP(t, UFFD_FEATURE_RWP|UFFD_FEATURE_RWP_ASYNC)
	addr := uintptr(unsafe.Pointer(&mem[0]))

	if err := u.RWProtect(addr, pageSize, UFFDIO_RWPROTECT_MODE_RWP); err != nil {
		t.Fatalf("RWProtect (enable) failed: %v", err)
	}

	// In async mode the kernel resolves the fault without notifying us
	if mem[0] != 0x42 {
		t.Errorf("unexpected content: got %#x, want 0x42", mem[0])
	}

	if _, err := u.ReadMsgTimeout(0); !errors.Is(err, unix.EAGAIN) {
		t.Errorf("expected no pending message (EAGAIN), got %v", err)
	}
}

func TestSetMode(t *testing.T) {
	if !HaveIoctlSetMode {
		t.Skip("UFFDIO_SET_MODE not available")
	}

	u, mem := setupRWP(t, UFFD_FEATURE_RWP)
	addr := uintptr(unsafe.Pointer(&mem[0]))

	if !u.HasIoctl(_UFFDIO_SET_MODE) {
		t.Fatalf("UFFDIO_SET_MODE not advertised: ioctls=%#x", u.Ioctls())
	}

	// Setting the same bit in both enable and disable is invalid
	if err := u.SetMode(UFFD_FEATURE_RWP_ASYNC, UFFD_FEATURE_RWP_ASYNC); !errors.Is(err, unix.EINVAL) {
		t.Errorf("SetMode(enable&disable) expected EINVAL, got %v", err)
	}

	// Switch to async: access to protected page resolves without a message
	if err := u.SetMode(UFFD_FEATURE_RWP_ASYNC, 0); err != nil {
		t.Fatalf("SetMode (enable async) failed: %v", err)
	}
	if err := u.RWProtect(addr, pageSize, UFFDIO_RWPROTECT_MODE_RWP); err != nil {
		t.Fatalf("RWProtect failed: %v", err)
	}
	if mem[0] != 0x42 {
		t.Errorf("unexpected content: got %#x, want 0x42", mem[0])
	}
	if _, err := u.ReadMsgTimeout(0); !errors.Is(err, unix.EAGAIN) {
		t.Errorf("expected no pending message (EAGAIN), got %v", err)
	}

	// Switch back to sync: access to protected page delivers a message
	if err := u.SetMode(0, UFFD_FEATURE_RWP_ASYNC); err != nil {
		t.Fatalf("SetMode (disable async) failed: %v", err)
	}
	if err := u.RWProtect(addr, pageSize, UFFDIO_RWPROTECT_MODE_RWP); err != nil {
		t.Fatalf("RWProtect failed: %v", err)
	}

	done := startReader(t, u, mem)

	msg, err := u.ReadMsgTimeout(5000)
	if err != nil {
		t.Fatalf("ReadMsgTimeout failed: %v", err)
	}
	if msg.Event != UFFD_EVENT_PAGEFAULT || msg.GetPagefault().Flags&UFFD_PAGEFAULT_FLAG_RWP == 0 {
		t.Errorf("expected RWP pagefault, got event %#x flags %#x", msg.Event, msg.GetPagefault().Flags)
	}

	if err := u.RWProtect(addr, pageSize, 0); err != nil {
		t.Fatalf("RWProtect (disable) failed: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("faulting thread was not woken up")
	}
}

func TestCloseWakesReader(t *testing.T) {
	u, err := New(flags, 0)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := u.ReadMsg()
		done <- err
	}()

	// Give the reader time to block in the poller
	time.Sleep(20 * time.Millisecond)
	if err := u.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	select {
	case err := <-done:
		if !errors.Is(err, os.ErrClosed) {
			t.Errorf("expected os.ErrClosed, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reader still blocked after Close")
	}
}

func TestUseAfterClose(t *testing.T) {
	u, err := New(flags, 0)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if err := u.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if err := u.Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("second Close: expected os.ErrClosed, got %v", err)
	}
	if fd := u.Fd(); fd != -1 {
		t.Errorf("Fd after Close: expected -1, got %d", fd)
	}
	if _, err := u.ReadMsgTimeout(0); !errors.Is(err, os.ErrClosed) {
		t.Errorf("ReadMsgTimeout after Close: expected os.ErrClosed, got %v", err)
	}
	if err := u.Wake(0, pageSize); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Wake after Close: expected os.ErrClosed, got %v", err)
	}
}

func TestReadMsgTimeoutZeroPending(t *testing.T) {
	u, err := New(flags, 0)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer u.Close()

	mem, err := unix.Mmap(-1, 0, pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("mmap failed: %v", err)
	}
	defer unix.Munmap(mem)

	addr := uintptr(unsafe.Pointer(&mem[0]))
	if _, err := u.Register(addr, pageSize, UFFDIO_REGISTER_MODE_MISSING); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	defer u.Unregister(addr, pageSize)

	// Trigger a missing fault; resolved by Zeropage below
	done := make(chan byte, 1)
	go func() {
		done <- mem[0]
	}()
	defer func() {
		// Ensure the reader is released before unmapping
		_, _ = u.Zeropage(addr, pageSize, 0)
		<-done
	}()

	// A non-blocking read must return the pending message
	var msg *UffdMsg
	for range 100 {
		if msg, err = u.ReadMsgTimeout(0); !errors.Is(err, unix.EAGAIN) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("ReadMsgTimeout(0) failed: %v", err)
	}
	if msg.Event != UFFD_EVENT_PAGEFAULT {
		t.Errorf("unexpected event: %#x", msg.Event)
	}
}
