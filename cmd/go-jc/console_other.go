//go:build !windows

package main

import "os"

func consoleMode(file *os.File) (bool, func()) {
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0, func() {}
}
