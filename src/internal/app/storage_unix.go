//go:build !windows

package app

import "os"

func protectStorageDirectory(path string) error { return os.Chmod(path, 0700) }
func privateProfileFile(info os.FileInfo) bool  { return info.Mode().Perm()&0077 == 0 }
