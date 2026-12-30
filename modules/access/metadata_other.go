//go:build !windows

package access

import "os"

func openPrivateJSON(path string) (*os.File, error) { return os.Open(path) }
func replacePrivateJSON(source, path string) error  { return os.Rename(source, path) }
