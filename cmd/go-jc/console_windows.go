package main

import (
	"os"
	"syscall"
)

// Enable ANSI output only for a console handle. Starting a shell here can
// consume redirected stdin before the parser gets to read it.
func consoleMode(file *os.File) (bool, func()) {
	h := syscall.Handle(file.Fd())
	var mode uint32
	if syscall.GetConsoleMode(h, &mode) != nil {
		return false, func() {}
	}
	const virtualTerminal = 4
	if mode&virtualTerminal != 0 {
		return true, func() {}
	}
	set := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
	if ok, _, _ := set.Call(uintptr(h), uintptr(mode|virtualTerminal)); ok == 0 {
		return false, func() {}
	}
	return true, func() { set.Call(uintptr(h), uintptr(mode)) }
}
